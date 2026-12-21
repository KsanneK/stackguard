from __future__ import annotations

import ast
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from pydantic import BaseModel, ValidationError

from stackguard.core.redactor import redact_data

T = TypeVar("T", bound=BaseModel)


class RateLimitError(Exception):
    """Simulated or real HTTP 429 from an LLM provider."""


class GatewayExhaustedError(Exception):
    """All providers in the failover chain failed."""


@dataclass
class ProviderResult:
    provider: str
    payload: dict[str, Any]
    attempts: int
    failover_used: bool
    repaired: bool = False
    failover_reason: str | None = None


class LangChainProvider:
    """Calls an OpenAI-compatible LLM endpoint via LangChain."""

    def __init__(
        self,
        name: str,
        model: str,
        base_url: str,
        api_key: str,
        timeout: float = 90.0,
        disable_thinking: bool = False,
    ) -> None:
        self.name = name
        kwargs: dict[str, Any] = {
            "model": model,
            "base_url": base_url,
            "api_key": api_key,
            "temperature": 0.0,
            "timeout": timeout,
            "max_retries": 0,
        }
        if disable_thinking:
            kwargs["extra_body"] = {"think": False}
        self.llm = ChatOpenAI(**kwargs)

    def __call__(self, prompt_context: dict[str, Any]) -> dict[str, Any]:
        system_prompt, user_prompt = _build_prompts(prompt_context)
        try:
            response = self.llm.invoke([
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt),
            ])
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code == 429 or "429" in str(exc) or "rate limit" in str(exc).lower():
                raise RateLimitError(str(exc)) from exc
            raise

        raw_text = str(response.content or "").strip()
        if not raw_text:
            reasoning = str((getattr(response, "additional_kwargs", None) or {}).get("reasoning_content") or "").strip()
            if "{" in reasoning and "}" in reasoning:
                raw_text = reasoning
            else:
                raise ValueError("Model returned empty response content.")
        return _extract_json(raw_text)


def extract_json_object(text: str) -> dict[str, Any]:
    """Strip reasoning blocks/fences and parse a JSON object with safe syntax repairs."""
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    if "</think>" in cleaned:
        cleaned = cleaned.split("</think>", 1)[-1].strip()
    if cleaned.startswith("```"):
        lines = [line for line in cleaned.splitlines() if not line.strip().startswith("```")]
        cleaned = "\n".join(lines).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    candidate = cleaned[start : end + 1] if start != -1 and end > start else cleaned
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        repaired = re.sub(r",\s*([}\]])", r"\1", candidate)
        repaired = re.sub(r'([{\[,]\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:)', r'\1"\2"\3', repaired)
        try:
            return json.loads(repaired)
        except json.JSONDecodeError:
            pass
        try:
            literal = ast.literal_eval(candidate)
            if isinstance(literal, dict):
                return literal
        except (ValueError, SyntaxError):
            pass
        raise


_extract_json = extract_json_object


def _trim_incident_for_prompt(incident: dict[str, Any]) -> dict[str, Any]:
    """Keep prompts compact by bounding evidence snippets and large list fields in facts."""
    trimmed = dict(incident)
    evidence = trimmed.get("evidence")
    if isinstance(evidence, list):
        compact_evidence = []
        for item in evidence[-10:]:
            if isinstance(item, dict):
                copy = dict(item)
                if "content" in copy:
                    copy["content"] = str(copy["content"])[:200]
                compact_evidence.append(copy)
            else:
                compact_evidence.append(str(item)[:200])
        trimmed["evidence"] = compact_evidence

    facts = trimmed.get("facts")
    if isinstance(facts, dict):
        compact_facts: dict[str, Any] = {}
        for key, value in facts.items():
            if isinstance(value, list) and len(value) > 10:
                compact_facts[key] = value[:10]
            else:
                compact_facts[key] = value
        trimmed["facts"] = compact_facts
    return trimmed


def _build_prompts(ctx: dict[str, Any]) -> tuple[str, str]:
    role = ctx.get("role")
    incident = _trim_incident_for_prompt(ctx.get("incident", {}))
    repair_error = ctx.get("repair_error")
    available_actions = ctx.get("available_actions") or [
        "apply_update",
        "restart_service",
        "reload_config",
        "inspect_target",
        "read_logs",
        "healthcheck",
    ]
    actions_expr = "|".join(available_actions)

    if role == "triage":
        system = (
            "You are a service-agnostic SRE Triage Agent. Do NOT output <think> tags or prose. "
            "Focus on the normalized incident summary, event_type, priority, and attached evidence. "
            "Respond ONLY with a valid JSON object matching this schema:\n"
            '{"category": "update|outage|degradation|noise", '
            '"severity": "critical|high|medium|low", '
            '"root_cause_hypothesis": "string", '
            '"affected_services": ["string"]}'
        )
    elif role == "planner":
        system = (
            "You are a service-agnostic SRE Action Planner. Propose ONE safe, minimal PlanProposal. "
            "Use ONLY facts and evidence present in the incident context; never invent resource IDs or shell commands. "
            "Avoid proposing read_logs if diagnostic evidence is already attached. "
            "Do NOT output <think> tags or prose. "
            "Respond ONLY with a valid JSON object matching this schema:\n"
            f'{{"action_type": "{actions_expr}", '
            '"target_service_id": "string", '
            '"target_kind": "service", '
            '"parameters": {}, '
            '"risk_tier": "low|medium|high", '
            '"rollback_strategy": "string", '
            '"rationale": "string"}'
        )
    else:
        raise ValueError(f"Unknown role: {role}")

    user = f"Context:\n{json.dumps(incident, ensure_ascii=False)}"
    if "triage" in ctx:
        user += f"\n\nTriage:\n{json.dumps(ctx['triage'], ensure_ascii=False)}"
    if repair_error:
        user += f"\n\nYour previous JSON failed validation with error:\n{repair_error}\nFix it and return ONLY valid JSON."
    return system, user


class ModelGateway:
    """Resilient LLM gateway with pre-egress redaction, retries/backoff, 429 circuit breaker, and schema repair."""

    def __init__(
        self,
        primary_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        fallback_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        primary_name: str = "primary_provider",
        fallback_name: str = "fallback_provider",
        cooldown_seconds: float = 60.0,
        max_retries: int = 1,
        backoff_base_seconds: float = 0.0,
    ) -> None:
        self.primary_name = primary_name
        self.fallback_name = fallback_name
        self.primary_fn = primary_fn or self._default_mock_primary
        self.fallback_fn = fallback_fn or self._default_mock_fallback
        self.cooldown_seconds = cooldown_seconds
        self.max_retries = max(0, max_retries)
        self.backoff_base_seconds = max(0.0, backoff_base_seconds)
        self.circuit_open = False
        self._circuit_opened_at: float | None = None
        self._last_failover_reason: str | None = None

    @classmethod
    def from_env(cls) -> ModelGateway:
        """Build ModelGateway from generic environment variables."""
        mode = os.getenv("STACKGUARD_MODE", "mock").lower()
        if mode == "mock":
            return cls(primary_name="mock_primary", fallback_name="mock_fallback")

        primary_key = os.getenv("OPENROUTER_API_KEY", "") or os.getenv("LLM_API_KEY", "")
        primary_url = os.getenv("OPENROUTER_BASE_URL", os.getenv("LLM_BASE_URL", "https://openrouter.ai/api/v1"))
        primary_model = os.getenv("OPENROUTER_MODEL", os.getenv("LLM_MODEL", "gpt-4o-mini"))

        local_url = os.getenv("LOCAL_LLM_BASE_URL", "http://localhost:11434/v1")
        local_key = os.getenv("LOCAL_LLM_API_KEY", "local")
        local_model = os.getenv("LOCAL_LLM_MODEL", "local-model")

        max_retries = int(os.getenv("STACKGUARD_LLM_MAX_RETRIES", "1"))
        backoff_base = float(os.getenv("STACKGUARD_LLM_BACKOFF_SECONDS", "0.5"))

        local_provider = LangChainProvider(
            name=f"local:{local_model}",
            model=local_model,
            base_url=local_url,
            api_key=local_key,
            disable_thinking=True,
        )

        if primary_key:
            primary_provider = LangChainProvider(
                name=f"remote:{primary_model}",
                model=primary_model,
                base_url=primary_url,
                api_key=primary_key,
            )
            return cls(
                primary_fn=primary_provider,
                fallback_fn=local_provider,
                primary_name=primary_provider.name,
                fallback_name=local_provider.name,
                max_retries=max_retries,
                backoff_base_seconds=backoff_base,
            )

        return cls(
            primary_fn=local_provider,
            fallback_fn=cls._default_mock_fallback,
            primary_name=local_provider.name,
            fallback_name="mock_fallback",
            max_retries=max_retries,
            backoff_base_seconds=backoff_base,
        )

    def invoke(self, prompt_context: dict[str, Any], schema: type[T] | None = None) -> ProviderResult:
        """Redact context before egress, invoke primary provider with failover & schema repair."""
        safe_context = redact_data(prompt_context)
        attempts = 0
        failover_used = False
        provider_name = self.primary_name

        def _call_with_repair(fn: Callable[[dict[str, Any]], dict[str, Any]], ctx: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            last_err: Exception | None = None
            for retry_idx in range(self.max_retries + 1):
                try:
                    raw = fn(ctx)
                    if schema is None:
                        return raw, False
                    validated = schema.model_validate(raw)
                    return validated.model_dump(mode="json"), False
                except RateLimitError:
                    raise
                except (ValidationError, json.JSONDecodeError, ValueError) as err:
                    last_err = err
                    repair_ctx = {**ctx, "repair_error": str(err)}
                    repaired_raw = fn(repair_ctx)
                    if schema is None:
                        return repaired_raw, True
                    validated = schema.model_validate(repaired_raw)
                    return validated.model_dump(mode="json"), True
                except Exception as exc:
                    last_err = exc
                    if retry_idx < self.max_retries and self.backoff_base_seconds > 0:
                        time.sleep(self.backoff_base_seconds * (2 ** retry_idx))
            assert last_err is not None
            raise last_err

        if self.circuit_open and self._circuit_opened_at is not None:
            if time.monotonic() - self._circuit_opened_at >= self.cooldown_seconds:
                self.circuit_open = False
                self._circuit_opened_at = None
                self._last_failover_reason = None

        if not self.circuit_open:
            attempts += 1
            try:
                payload, repaired = _call_with_repair(self.primary_fn, safe_context)
                return ProviderResult(
                    provider=provider_name,
                    payload=payload,
                    attempts=attempts,
                    failover_used=False,
                    repaired=repaired,
                )
            except RateLimitError as exc:
                self.circuit_open = True
                self._circuit_opened_at = time.monotonic()
                self._last_failover_reason = str(exc)
                failover_used = True
            except Exception as exc:
                self._last_failover_reason = f"{type(exc).__name__}: {exc}"
                failover_used = True
        else:
            failover_used = True

        attempts += 1
        provider_name = self.fallback_name
        try:
            payload, repaired = _call_with_repair(self.fallback_fn, safe_context)
            return ProviderResult(
                provider=provider_name,
                payload=payload,
                attempts=attempts,
                failover_used=failover_used,
                repaired=repaired,
                failover_reason=self._last_failover_reason or "circuit_open",
            )
        except Exception as exc:
            raise GatewayExhaustedError(f"All providers failed: {exc}") from exc

    @staticmethod
    def _default_mock_primary(ctx: dict[str, Any]) -> dict[str, Any]:
        return ModelGateway._build_mock_response(ctx)

    @staticmethod
    def _default_mock_fallback(ctx: dict[str, Any]) -> dict[str, Any]:
        return ModelGateway._build_mock_response(ctx)

    @staticmethod
    def _build_mock_response(ctx: dict[str, Any]) -> dict[str, Any]:
        role = ctx.get("role")
        incident = ctx.get("incident", {})
        service_id = incident.get("service_id", "demo-service")
        service_kind = incident.get("service_kind", "service")
        event_type = incident.get("event_type", "update_available")
        facts = incident.get("facts") or {}

        if role == "triage":
            is_update = "update" in event_type
            return {
                "category": "update" if is_update else "outage",
                "severity": "medium" if is_update else "high",
                "root_cause_hypothesis": f"Detected {event_type} on {service_id}",
                "affected_services": [service_id],
            }

        if role == "planner":
            if "update" in event_type:
                params: dict[str, Any] = {}
                if facts.get("target_version"):
                    params["target_version"] = facts["target_version"]
                return {
                    "action_type": "apply_update",
                    "target_service_id": service_id,
                    "target_kind": service_kind,
                    "parameters": params,
                    "risk_tier": "medium",
                    "rollback_strategy": "Revert to previous version/snapshot if post-update health verification fails.",
                    "rationale": f"Update available for {service_id}; requires HITL approval.",
                }
            return {
                "action_type": "restart_service",
                "target_service_id": service_id,
                "target_kind": service_kind,
                "parameters": {},
                "risk_tier": "high" if incident.get("risk_tier") == "critical" else "medium",
                "rollback_strategy": "Escalate to human operator if post-restart verification fails.",
                "rationale": f"Service {service_id} reported {event_type}.",
            }

        raise ValueError(f"Unknown role: {role}")
