from __future__ import annotations

from typing import Callable

from stackguard.core.interfaces import AdapterCapabilities, ServiceConfig, ServiceStatus
from stackguard.core.models import (
    ActionPlan,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    ValidationFinding,
    utc_now,
)


class MockAdapter:
    """Offline mock collector/executor for CI, tests, and safe dry-run demonstrations."""

    capabilities = AdapterCapabilities(
        adapter_id="mock",
        supported_service_kinds=["generic", "service", "mock", "container", "http_service"],
        supported_target_kinds=["generic", "service", "mock", "container", "http_service"],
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

    def __init__(
        self,
        health_verifier: Callable[[str], bool] | None = None,
    ) -> None:
        self.health_verifier = health_verifier

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
        healthy = self.health_verifier(service.service_id) if self.health_verifier else True
        return ServiceStatus(
            service_id=service.service_id,
            service_kind=service.service_kind,
            adapter=self.capabilities.adapter_id,
            risk_tier=service.risk_tier,
            status="up" if healthy else "down",
            latency_ms=1.0,
            error=None if healthy else "simulated_unhealthy",
            checked_at=utc_now(),
        )

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
        return []

    def inspect_context(self, service: ServiceConfig) -> dict:
        return {"adapter": "mock", "service_id": service.service_id}

    def normalize_plan(self, service: ServiceConfig, plan: ActionPlan, incident: IncidentEvent) -> ActionPlan:
        return plan

    def validate_plan(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> list[ValidationFinding]:
        return [
            ValidationFinding(
                severity="info",
                code="mock_mode",
                message="Mock adapter will simulate execution without touching real infrastructure.",
            )
        ]

    def preview(self, service: ServiceConfig, plan: ActionPlan) -> list[str]:
        return [f"[mock] {plan.action_type} target={service.service_id}"]

    def verify(self, service: ServiceConfig) -> bool:
        return self.health_verifier(service.service_id) if self.health_verifier else True

    def execute(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> ExecutionResult:
        cmd = f"[mock] {plan.action_type} target={service.service_id}"
        steps = [
            ExecutionStepResult(
                step_name="snapshot",
                status="skipped",
                detail="No snapshot provider configured for mock adapter.",
            ),
            ExecutionStepResult(
                step_name=f"apply:{plan.action_type}",
                status="executed",
                command_or_request=cmd,
                detail="Simulated execution completed.",
            ),
        ]
        healthy = self.verify(service)
        if healthy:
            steps.append(
                ExecutionStepResult(
                    step_name="health_verify",
                    status="executed",
                    detail="Simulated health verification passed.",
                )
            )
            return ExecutionResult(
                success=True,
                steps=steps,
                commands_executed=[cmd],
                rolled_back=False,
            )

        steps.append(
            ExecutionStepResult(
                step_name="health_verify",
                status="failed",
                detail="Simulated health verification failed.",
            )
        )
        steps.append(
            ExecutionStepResult(
                step_name="rollback",
                status="executed",
                detail="Simulated rollback completed.",
            )
        )
        return ExecutionResult(
            success=False,
            steps=steps,
            commands_executed=[cmd],
            rolled_back=True,
            error=f"Health verification failed for '{service.service_id}'; rolled back (simulated).",
        )
