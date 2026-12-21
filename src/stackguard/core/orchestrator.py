from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Callable

from stackguard.core.gateway import ModelGateway
from stackguard.core.graph import build_stackguard_graph
from stackguard.core.interfaces import AdapterRegistry, ServiceConfig
from stackguard.core.models import (
    ActionPlan,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    PolicyDecision,
    PolicyVerdict,
    ReplayEvent,
    RunState,
    RunStatus,
    TriageResult,
    ValidationFinding,
    utc_now,
)
from stackguard.core.policy import PolicyEngine
from stackguard.core.redactor import redact_data


class Orchestrator:
    """Service-agnostic state machine coordinating triage, planning, validation, policy, HITL, and replay."""

    def __init__(
        self,
        gateway: ModelGateway,
        policy: PolicyEngine,
        registry: AdapterRegistry,
        service_lookup: Callable[[str], ServiceConfig | None] | None = None,
        replay_dir: Path | None = None,
    ) -> None:
        self.gateway = gateway
        self.policy = policy
        self.registry = registry
        self.service_lookup = service_lookup or (lambda _sid: None)
        self.replay_dir = replay_dir
        self.graph = build_stackguard_graph(
            gateway=gateway,
            policy=policy,
            execute_fn=self._execute_plan,
            prepare_plan_fn=self._prepare_plan,
            available_actions_fn=self._available_actions,
        )
        self.runs: dict[str, RunState] = {}

    def _resolve_service(self, service_id: str) -> ServiceConfig | None:
        return self.service_lookup(service_id)

    def _available_actions(self, incident: IncidentEvent) -> list[str]:
        svc = self._resolve_service(incident.service_id)
        executor = self.registry.resolve_executor(svc, target_kind=incident.service_kind)
        if executor is None:
            return []
        return list(executor.capabilities.supported_action_types)

    def _prepare_plan(self, plan: ActionPlan, incident: IncidentEvent) -> ActionPlan:
        svc = self._resolve_service(plan.target.service_id) or self._resolve_service(incident.service_id)
        executor = self.registry.resolve_executor(svc, target_kind=plan.target.target_kind, action_type=plan.action_type)
        if executor is not None:
            plan = plan.model_copy(
                update={
                    "target": plan.target.model_copy(update={"adapter_id": executor.capabilities.adapter_id}),
                }
            )
            if svc is not None:
                plan = executor.normalize_plan(svc, plan, incident)
        return plan

    def _validate_plan(self, plan: ActionPlan, incident: IncidentEvent) -> tuple[list[ValidationFinding], list[str]]:
        findings: list[ValidationFinding] = []
        preview: list[str] = []
        svc = self._resolve_service(plan.target.service_id)
        if svc is None:
            findings.append(
                ValidationFinding(
                    severity="warning",
                    code="unknown_service",
                    message=f"Service '{plan.target.service_id}' is not registered in inventory.",
                )
            )
        executor = self.registry.resolve_executor(svc, target_kind=plan.target.target_kind, action_type=plan.action_type)
        if executor is None:
            findings.append(
                ValidationFinding(
                    severity="error",
                    code="no_executor",
                    message=f"No executor adapter supports action '{plan.action_type}' on target_kind '{plan.target.target_kind}'.",
                )
            )
            return findings, preview

        caps = executor.capabilities
        if "*" not in caps.supported_action_types and plan.action_type not in caps.supported_action_types:
            findings.append(
                ValidationFinding(
                    severity="error",
                    code="unsupported_action",
                    message=f"Adapter '{caps.adapter_id}' does not support action_type '{plan.action_type}'.",
                )
            )
        if "*" not in caps.supported_target_kinds and plan.target.target_kind not in caps.supported_target_kinds:
            findings.append(
                ValidationFinding(
                    severity="warning",
                    code="unsupported_target_kind",
                    message=f"Adapter '{caps.adapter_id}' does not declare target_kind '{plan.target.target_kind}'.",
                )
            )

        effective_svc = svc or ServiceConfig(service_id=plan.target.service_id, service_kind=plan.target.target_kind, adapter=caps.adapter_id)
        findings.extend(executor.validate_plan(effective_svc, plan, incident))
        preview = redact_data(executor.preview(effective_svc, plan))
        return findings, preview

    def _execute_plan(self, plan: ActionPlan, incident: IncidentEvent) -> ExecutionResult:
        svc = self._resolve_service(plan.target.service_id)
        executor = self.registry.resolve_executor(svc, target_kind=plan.target.target_kind, action_type=plan.action_type)
        if executor is None:
            return ExecutionResult(
                success=False,
                steps=[
                    ExecutionStepResult(
                        step_name="resolve_executor",
                        status="unsupported",
                        detail=f"No executor adapter registered for action '{plan.action_type}' on '{plan.target.target_kind}'.",
                    )
                ],
                error=f"Unsupported action/target: {plan.action_type} ({plan.target.target_kind})",
            )

        caps = executor.capabilities
        if "*" not in caps.supported_action_types and plan.action_type not in caps.supported_action_types:
            return ExecutionResult(
                success=False,
                steps=[
                    ExecutionStepResult(
                        step_name="capability_check",
                        status="unsupported",
                        detail=f"Adapter '{caps.adapter_id}' does not support action_type '{plan.action_type}'.",
                    )
                ],
                error=f"Adapter '{caps.adapter_id}' does not support '{plan.action_type}'.",
            )

        effective_svc = svc or ServiceConfig(service_id=plan.target.service_id, service_kind=plan.target.target_kind, adapter=caps.adapter_id)
        return executor.execute(effective_svc, plan, incident)

    def start_run(self, incident: IncidentEvent, max_hops: int = 6) -> RunState:
        run_id = str(uuid.uuid4())[:8]
        redacted_incident = IncidentEvent.model_validate(redact_data(incident.model_dump(mode="json")))
        state = RunState(run_id=run_id, status=RunStatus.RUNNING, max_hops=max_hops, incident=redacted_incident)
        self.runs[run_id] = state

        self._record(state, "collector", "ingest_incident", output_data=redacted_incident.model_dump(mode="json"))

        config = {"configurable": {"thread_id": run_id}}
        try:
            graph_out = self.graph.invoke(
                {
                    "run_id": run_id,
                    "incident": redacted_incident.model_dump(mode="json"),
                    "hops": 0,
                    "max_hops": max_hops,
                    "events": [],
                },
                config=config,
            )
            self._sync_from_graph(state, graph_out)

            if state.policy_decision and state.policy_decision.verdict == PolicyVerdict.ALLOW:
                graph_out = self.graph.invoke(None, config=config)
                self._sync_from_graph(state, graph_out)
        except Exception as exc:
            state.status = RunStatus.FAILED
            state.updated_at = utc_now()
            self._record(state, "orchestrator", "run_failed", output_data={"error": f"{type(exc).__name__}: {exc}"})

        self._persist_replay(state)
        return state

    def approve_run(self, run_id: str, approver: str = "human_operator") -> RunState:
        state = self._get_waiting_run(run_id)
        state.status = RunStatus.RUNNING
        state.updated_at = utc_now()
        self._record(state, "hitl", "approve", metadata={"approver": approver})
        config = {"configurable": {"thread_id": run_id}}
        try:
            if state.action_plan is not None:
                self.graph.update_state(config, {"action_plan": state.action_plan.model_dump(mode="json")})
            snapshot = self.graph.get_state(config)
            if snapshot and snapshot.next:
                graph_out = self.graph.invoke(None, config=config)
                self._sync_from_graph(state, graph_out)
            elif state.action_plan is not None:
                result = self._execute_plan(state.action_plan, state.incident)
                state.execution_result = result
                state.status = RunStatus.COMPLETED if result.success else (RunStatus.ROLLED_BACK if result.rolled_back else RunStatus.FAILED)
                self._record(
                    state,
                    actor="executor",
                    action="execute_action_plan",
                    input_data=state.action_plan.model_dump(mode="json"),
                    output_data=result.model_dump(mode="json"),
                )
        except Exception as exc:
            state.status = RunStatus.FAILED
            state.updated_at = utc_now()
            self._record(state, "orchestrator", "run_failed", output_data={"error": f"{type(exc).__name__}: {exc}"})
        state.updated_at = utc_now()
        self._persist_replay(state)
        return state

    def reject_run(self, run_id: str, approver: str = "human_operator", reason: str = "Rejected by human") -> RunState:
        state = self._get_waiting_run(run_id)
        state.status = RunStatus.CANCELLED_BY_HUMAN
        state.updated_at = utc_now()
        self._record(state, "hitl", "reject", metadata={"approver": approver, "reason": reason})
        self._persist_replay(state)
        return state

    def _sync_from_graph(self, state: RunState, graph_out: dict[str, Any]) -> None:
        if "hops" in graph_out:
            state.hops = graph_out["hops"]
        if "triage" in graph_out:
            state.triage = TriageResult.model_validate(graph_out["triage"])
        if "action_plan" in graph_out:
            plan = ActionPlan.model_validate(graph_out["action_plan"])
            state.action_plan = plan
            findings, preview = self._validate_plan(plan, state.incident)
            state.validation_findings = findings
            state.planned_commands = preview
        if "policy_decision" in graph_out:
            state.policy_decision = PolicyDecision.model_validate(graph_out["policy_decision"])
        if "execution_result" in graph_out:
            state.execution_result = ExecutionResult.model_validate(graph_out["execution_result"])
        if "status" in graph_out:
            state.status = RunStatus(graph_out["status"])

        events = graph_out.get("events", [])
        already_recorded = sum(1 for s in state.replay_log if s.actor not in ("collector", "hitl"))
        for ev in events[already_recorded:]:
            self._record(
                state,
                actor=ev["actor"],
                action=ev["action"],
                input_data=ev.get("input_data"),
                output_data=ev.get("output_data"),
                metadata=ev.get("metadata"),
            )
        state.updated_at = utc_now()

    def _get_waiting_run(self, run_id: str) -> RunState:
        if run_id not in self.runs:
            raise KeyError(f"Run '{run_id}' not found.")
        state = self.runs[run_id]
        if state.status != RunStatus.WAITING_FOR_APPROVAL:
            raise ValueError(f"Run '{run_id}' is in state '{state.status}', not waiting_for_approval.")
        return state

    def _record(
        self,
        state: RunState,
        actor: str,
        action: str,
        input_data: dict[str, Any] | None = None,
        output_data: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        event = ReplayEvent(
            step_index=len(state.replay_log),
            actor=actor,
            action=action,
            input_data=redact_data(input_data or {}),
            output_data=redact_data(output_data or {}),
            metadata=redact_data(metadata or {}),
        )
        state.replay_log.append(event)

    def _persist_replay(self, state: RunState) -> None:
        if not self.replay_dir:
            return
        self.replay_dir.mkdir(parents=True, exist_ok=True)
        path = self.replay_dir / f"replay_{state.run_id}.jsonl"
        lines = [step.model_dump_json() for step in state.replay_log]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
