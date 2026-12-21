from __future__ import annotations

import os
import time
import uuid
from typing import Any

import httpx

from stackguard.adapters.docker.adapter import DockerAdapter
from stackguard.adapters.home_assistant.collector import (
    collect_ha_facts,
    derive_ha_base_url,
    sort_pending_updates,
)
from stackguard.core.interfaces import AdapterCapabilities, ServiceConfig, ServiceStatus
from stackguard.core.models import (
    ActionPlan,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    RedactedSnippet,
    ValidationFinding,
    utc_now,
)


class HomeAssistantAdapter:
    """Optional Home Assistant plugin encapsulating all HA REST/WS logic, prioritization, and execution.

    Priority order enforced by this plugin (0 = highest):
      0  - Home Assistant Core version update (delegated to DockerAdapter for container installs)
      10 - Integration/custom-component updates (update.* via /api/services/update/install)
      20 - Repairs & persistent notifications
      30 - Error log entries
      90 - Unavailable / disconnected entities (lowest priority)
    """

    capabilities = AdapterCapabilities(
        adapter_id="home_assistant",
        supported_service_kinds=["home_assistant", "smart_home", "container", "generic"],
        supported_target_kinds=["home_assistant", "integration", "container", "service", "generic"],
        supported_action_types=[
            "apply_update",
            "restart_service",
            "reload_config",
            "inspect_target",
            "read_logs",
            "healthcheck",
        ],
        supports_snapshots=False,
        supports_health_verify=True,
    )

    def __init__(self, mode: str | None = None) -> None:
        self.mode = (mode or os.getenv("STACKGUARD_EXECUTOR_MODE", "dry_run")).lower()
        self._docker = DockerAdapter(mode=self.mode)

    def _base_url(self, service: ServiceConfig) -> str | None:
        return derive_ha_base_url(service.config.get("healthcheck_url") or service.config.get("url"))

    def _token(self, service: ServiceConfig) -> str:
        env_name = str(service.config.get("auth_token_env", "HA_TOKEN"))
        return os.getenv(env_name, "").strip()

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
        url = service.config.get("healthcheck_url") or (
            f"{self._base_url(service)}/api/" if self._base_url(service) else None
        )
        if not url:
            return ServiceStatus(
                service_id=service.service_id,
                service_kind=service.service_kind,
                adapter=self.capabilities.adapter_id,
                risk_tier=service.risk_tier,
                status="unknown",
                error="missing_ha_url",
                checked_at=utc_now(),
            )
        headers: dict[str, str] = {}
        token = self._token(service)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        verify_ssl = bool(service.config.get("verify_ssl", False))
        start = time.perf_counter()
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, verify=verify_ssl) as client:
                resp = client.get(str(url), headers=headers)
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            is_up = resp.status_code < 500
            return ServiceStatus(
                service_id=service.service_id,
                service_kind=service.service_kind,
                adapter=self.capabilities.adapter_id,
                risk_tier=service.risk_tier,
                status="up" if is_up else "down",
                latency_ms=latency_ms,
                error=None if is_up else f"HTTP {resp.status_code}",
                details={"http_status": resp.status_code},
                checked_at=utc_now(),
            )
        except Exception as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            return ServiceStatus(
                service_id=service.service_id,
                service_kind=service.service_kind,
                adapter=self.capabilities.adapter_id,
                risk_tier=service.risk_tier,
                status="down",
                latency_ms=latency_ms,
                error=type(exc).__name__,
                checked_at=utc_now(),
            )

    def _build_incidents_from_facts(self, service: ServiceConfig, ha_facts: dict[str, Any]) -> list[IncidentEvent]:
        if not ha_facts.get("available"):
            return []

        pending_updates = sort_pending_updates(ha_facts.get("pending_updates") or [])
        repairs = ha_facts.get("repairs") or []
        notifications = ha_facts.get("notifications") or []
        error_log_tail = ha_facts.get("error_log_tail") or []
        unavailable_count = int(ha_facts.get("unavailable_count") or 0)
        has_log_errors = any("ERROR" in line for line in error_log_tail)

        # Keep evidence compact and prioritized so small LLMs stay focused on the highest-priority issue
        has_higher_priority = bool(pending_updates or repairs or notifications)
        trimmed_facts = dict(ha_facts)
        if has_higher_priority:
            trimmed_facts["unavailable_entities"] = []
            trimmed_facts["error_log_tail"] = error_log_tail[-5:]

        evidence: list[RedactedSnippet] = []
        if not has_higher_priority and error_log_tail:
            evidence = [
                RedactedSnippet(source="home_assistant:error_log", kind="error", content=line[:200])
                for line in error_log_tail[-5:]
            ]

        events: list[IncidentEvent] = []
        # Priority 0: Home Assistant Core version update
        core_updates = [u for u in pending_updates if u.get("entity_id") == "update.home_assistant_core_update"]
        if core_updates:
            first_core = core_updates[0]
            events.append(
                IncidentEvent(
                    event_id=f"ha-{str(uuid.uuid4())[:6]}",
                    service_id=service.service_id,
                    service_kind=service.service_kind,
                    risk_tier=service.risk_tier,
                    event_type="core_update_available",
                    summary=(
                        f"Home Assistant Core update available "
                        f"({first_core.get('installed_version')} -> {first_core.get('latest_version')})"
                    ),
                    facts={**trimmed_facts, "target_version": first_core.get("latest_version")},
                    evidence=evidence,
                    priority=0,
                )
            )
            return events

        # Priority 10: Other integration updates
        if pending_updates:
            first_upd = pending_updates[0]
            events.append(
                IncidentEvent(
                    event_id=f"ha-{str(uuid.uuid4())[:6]}",
                    service_id=service.service_id,
                    service_kind=service.service_kind,
                    risk_tier=service.risk_tier,
                    event_type="integration_update_available",
                    summary=(
                        f"Integration update available: {first_upd.get('title')} "
                        f"({first_upd.get('installed_version')} -> {first_upd.get('latest_version')})"
                    ),
                    facts=trimmed_facts,
                    evidence=evidence,
                    priority=10,
                )
            )
            return events

        # Priority 20: Repairs & notifications
        if repairs or notifications:
            if repairs:
                first_rep = repairs[0]
                label = first_rep.get("translation_key") or first_rep.get("issue_id")
                summary = f"Home Assistant repair issue: {first_rep.get('domain')} ({label})"
            else:
                summary = f"Home Assistant has {len(notifications)} active notifications"
            events.append(
                IncidentEvent(
                    event_id=f"ha-{str(uuid.uuid4())[:6]}",
                    service_id=service.service_id,
                    service_kind=service.service_kind,
                    risk_tier=service.risk_tier,
                    event_type="repair_required",
                    summary=summary,
                    facts=trimmed_facts,
                    evidence=evidence,
                    priority=20,
                )
            )
            return events

        # Priority 30: Error log entries
        if has_log_errors:
            events.append(
                IncidentEvent(
                    event_id=f"ha-{str(uuid.uuid4())[:6]}",
                    service_id=service.service_id,
                    service_kind=service.service_kind,
                    risk_tier=service.risk_tier,
                    event_type="degradation",
                    summary=f"Home Assistant error log has {len(error_log_tail)} recent entries",
                    facts=trimmed_facts,
                    evidence=evidence,
                    priority=30,
                )
            )
            return events

        # Priority 90 (lowest): Unavailable entities
        if unavailable_count > 0:
            events.append(
                IncidentEvent(
                    event_id=f"ha-{str(uuid.uuid4())[:6]}",
                    service_id=service.service_id,
                    service_kind=service.service_kind,
                    risk_tier=service.risk_tier,
                    event_type="entity_unavailable",
                    summary=f"Home Assistant has {unavailable_count} unavailable entities",
                    facts=trimmed_facts,
                    evidence=[
                        RedactedSnippet(source="home_assistant:states", kind="event", content=eid)
                        for eid in (ha_facts.get("unavailable_entities") or [])[:10]
                    ],
                    priority=90,
                )
            )
        return events

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
        ha_facts = collect_ha_facts(
            base_url=self._base_url(service),
            token=self._token(service) or None,
            ignore_patterns=service.config.get("ignore_unavailable_patterns") or [],
            verify_ssl=bool(service.config.get("verify_ssl", False)),
        )
        return self._build_incidents_from_facts(service, ha_facts)

    def inspect_context(self, service: ServiceConfig) -> dict[str, Any]:
        return collect_ha_facts(
            base_url=self._base_url(service),
            token=self._token(service) or None,
            ignore_patterns=service.config.get("ignore_unavailable_patterns") or [],
            verify_ssl=bool(service.config.get("verify_ssl", False)),
        )

    @staticmethod
    def _extract_integration_entities(parameters: dict[str, Any]) -> list[str]:
        entities: list[str] = []
        for key in ("resource_ids", "update_entities", "pending_updates", "entity_ids", "entity_id"):
            val = parameters.get(key)
            if isinstance(val, str) and val.startswith("update.") and val != "update.home_assistant_core_update":
                if val not in entities:
                    entities.append(val)
            elif isinstance(val, list):
                for item in val:
                    if (
                        isinstance(item, str)
                        and item.startswith("update.")
                        and item != "update.home_assistant_core_update"
                        and item not in entities
                    ):
                        entities.append(item)
        return entities

    def normalize_plan(self, service: ServiceConfig, plan: ActionPlan, incident: IncidentEvent) -> ActionPlan:
        """Enforce HA domain invariants exclusively inside the plugin, never in core."""
        facts = incident.facts or {}
        pending_updates = facts.get("pending_updates") or []
        repairs = facts.get("repairs") or []
        valid_update_ids = {
            u["entity_id"]
            for u in pending_updates
            if isinstance(u, dict) and isinstance(u.get("entity_id"), str)
        }
        has_restart_repair = any(
            isinstance(r, dict)
            and (r.get("translation_key") == "restart_required" or "restart_required" in str(r.get("issue_id", "")))
            for r in repairs
        )

        # Repair requiring restart with no pending updates must always restart, never update hallucinated entities
        if incident.event_type == "repair_required" and has_restart_repair and not pending_updates:
            return plan.model_copy(
                update={
                    "action_type": "restart_service",
                    "parameters": {},
                }
            )

        if plan.action_type != "apply_update":
            return plan

        params = dict(plan.parameters)
        if incident.event_type == "core_update_available":
            core_upd = next(
                (u for u in pending_updates if isinstance(u, dict) and u.get("entity_id") == "update.home_assistant_core_update"),
                None,
            )
            tag = params.get("target_version") or (core_upd or {}).get("latest_version") or facts.get("target_version")
            if tag:
                params["target_version"] = str(tag)
            for k in ("resource_ids", "update_entities", "pending_updates", "entity_ids", "entity_id"):
                params.pop(k, None)
            return plan.model_copy(update={"parameters": params})

        # Filter out hallucinated entity IDs not actually present in pending_updates
        for k in ("resource_ids", "update_entities", "pending_updates", "entity_ids", "entity_id"):
            if k in params:
                val = params[k]
                if isinstance(val, list):
                    params[k] = [x for x in val if x in valid_update_ids and x != "update.home_assistant_core_update"]
                elif isinstance(val, str) and (val not in valid_update_ids or val == "update.home_assistant_core_update"):
                    del params[k]

        if not self._extract_integration_entities(params) and incident.event_type == "integration_update_available":
            integ_ids = [
                u["entity_id"]
                for u in pending_updates
                if isinstance(u, dict)
                and isinstance(u.get("entity_id"), str)
                and u["entity_id"].startswith("update.")
                and u["entity_id"] != "update.home_assistant_core_update"
            ]
            if integ_ids:
                params["resource_ids"] = integ_ids

        return plan.model_copy(update={"parameters": params})

    def validate_plan(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        if plan.action_type == "apply_update":
            entities = self._extract_integration_entities(plan.parameters)
            if entities and not self._token(service):
                findings.append(
                    ValidationFinding(
                        severity="error",
                        code="missing_ha_token",
                        message="HA_TOKEN is required to call /api/services/update/install.",
                    )
                )
            if entities and not self._base_url(service):
                findings.append(
                    ValidationFinding(
                        severity="error",
                        code="missing_ha_url",
                        message="Home Assistant base URL is not configured for update.install.",
                    )
                )
            if incident and entities:
                valid_ids = {
                    u.get("entity_id")
                    for u in (incident.facts.get("pending_updates") or [])
                    if isinstance(u, dict)
                }
                invalid = [eid for eid in entities if eid not in valid_ids]
                if invalid:
                    findings.append(
                        ValidationFinding(
                            severity="warning",
                            code="unknown_update_entity",
                            message=f"Update entities not found in pending_updates: {', '.join(invalid)}",
                        )
                    )
            if not entities and not plan.parameters.get("target_version"):
                findings.append(
                    ValidationFinding(
                        severity="warning",
                        code="no_update_target",
                        message="No integration resource_ids or Core target_version specified.",
                    )
                )
        return findings

    def preview(self, service: ServiceConfig, plan: ActionPlan) -> list[str]:
        entities = self._extract_integration_entities(plan.parameters)
        if plan.action_type == "apply_update" and entities and not plan.parameters.get("target_version"):
            base_url = self._base_url(service) or "http://home-assistant"
            prefix = "[dry-run] " if self.mode != "live" else ""
            cmds = [f"{prefix}POST {base_url}/api/services/update/install entity_id={eid}" for eid in entities]
            if service.config.get("healthcheck_url"):
                cmds.append(f"{prefix}GET {service.config['healthcheck_url']}")
            return cmds
        return self._docker.preview(service, plan)

    def verify(self, service: ServiceConfig) -> bool:
        return self.probe(service).status == "up"

    def execute(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> ExecutionResult:
        entities = self._extract_integration_entities(plan.parameters)
        if plan.action_type == "apply_update" and entities and not plan.parameters.get("target_version"):
            if self.mode != "live":
                cmds = self.preview(service, plan)
                return ExecutionResult(
                    success=True,
                    steps=[
                        ExecutionStepResult(
                            step_name="snapshot",
                            status="skipped",
                            detail="Dry-run mode; no snapshot created.",
                        ),
                        ExecutionStepResult(
                            step_name="apply:update_install",
                            status="skipped",
                            detail=f"Dry-run mode; would install {len(entities)} integration updates.",
                        ),
                    ],
                    commands_executed=cmds,
                )

            base_url = self._base_url(service)
            token = self._token(service)
            if not base_url or not token:
                return ExecutionResult(
                    success=False,
                    steps=[
                        ExecutionStepResult(
                            step_name="auth_check",
                            status="failed",
                            detail="Missing Home Assistant base URL or auth token.",
                        )
                    ],
                    error="Missing HA_URL or HA_TOKEN for update.install.",
                )

            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            verify_ssl = bool(service.config.get("verify_ssl", False))
            steps: list[ExecutionStepResult] = [
                ExecutionStepResult(
                    step_name="snapshot",
                    status="skipped",
                    detail="No snapshot provider configured for Home Assistant integration updates.",
                )
            ]
            commands_executed: list[str] = []
            failures: list[str] = []

            for entity_id in entities:
                req_label = f"POST {base_url}/api/services/update/install entity_id={entity_id}"
                commands_executed.append(req_label)
                try:
                    resp = httpx.post(
                        f"{base_url}/api/services/update/install",
                        headers=headers,
                        json={"entity_id": entity_id},
                        timeout=60.0,
                        verify=verify_ssl,
                    )
                    status_code = getattr(resp, "status_code", 200)
                    if status_code >= 400:
                        detail = (getattr(resp, "text", "") or "").strip()[:200]
                        steps.append(
                            ExecutionStepResult(
                                step_name=f"update_install:{entity_id}",
                                status="failed",
                                command_or_request=req_label,
                                detail=f"HTTP {status_code}{': ' + detail if detail else ''}",
                            )
                        )
                        failures.append(f"{entity_id} (HTTP {status_code}{': ' + detail if detail else ''})")
                    else:
                        steps.append(
                            ExecutionStepResult(
                                step_name=f"update_install:{entity_id}",
                                status="executed",
                                command_or_request=req_label,
                            )
                        )
                except Exception as exc:
                    steps.append(
                        ExecutionStepResult(
                            step_name=f"update_install:{entity_id}",
                            status="failed",
                            command_or_request=req_label,
                            detail=f"{type(exc).__name__}: {exc}",
                        )
                    )
                    failures.append(f"{entity_id} ({type(exc).__name__}: {exc})")

            if failures:
                return ExecutionResult(
                    success=False,
                    steps=steps,
                    commands_executed=commands_executed,
                    rolled_back=False,
                    error=f"update.install failed for: {'; '.join(failures)}",
                )

            return ExecutionResult(
                success=True,
                steps=steps,
                commands_executed=commands_executed,
                rolled_back=False,
            )

        # Core container updates and restarts delegate to the generic DockerAdapter
        return self._docker.execute(service, plan, incident)
