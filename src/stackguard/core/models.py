from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ServiceTier(str, Enum):
    CRITICAL = "critical"
    STANDARD = "standard"
    LOW = "low"


class RunStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    CANCELLED_BY_HUMAN = "cancelled_by_human"


class PolicyVerdict(str, Enum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


StepStatus = Literal["executed", "skipped", "failed", "unsupported"]


class RedactedSnippet(BaseModel):
    """Normalized, redacted piece of diagnostic evidence attached to an incident."""

    source: str
    kind: Literal["log", "metric", "event", "config", "error", "other"] = "log"
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentEvent(BaseModel):
    """Service-agnostic normalized incident emitted by collector adapters."""

    event_id: str
    service_id: str
    service_kind: str = "generic"
    risk_tier: ServiceTier = ServiceTier.STANDARD
    event_type: str  # e.g., "update_available", "service_down", "degradation", "repair_required"
    summary: str
    facts: dict[str, Any] = Field(default_factory=dict)
    evidence: list[RedactedSnippet] = Field(default_factory=list)
    priority: int = 50  # 0 = highest, 100 = lowest (assigned by collector adapter)
    timestamp: datetime = Field(default_factory=utc_now)


class TriageResult(BaseModel):
    """Structured output from the triage agent."""

    category: Literal["update", "outage", "degradation", "noise"]
    severity: Literal["critical", "high", "medium", "low"]
    root_cause_hypothesis: str
    affected_services: list[str]


class TargetRef(BaseModel):
    """Generic reference to an execution target."""

    service_id: str
    target_kind: str = "service"
    resource_id: str | None = None
    adapter_id: str | None = None


class ActionStep(BaseModel):
    """Single deterministic step inside an ActionPlan."""

    step_id: str
    action_type: str
    target: TargetRef
    params: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


class PlanProposal(BaseModel):
    """Compact LLM-facing remediation proposal validated before ActionPlan construction."""

    action_type: str
    target_service_id: str
    target_kind: str = "service"
    parameters: dict[str, Any] = Field(default_factory=dict)
    risk_tier: Literal["low", "medium", "high"] = "medium"
    rollback_strategy: str = ""
    rationale: str = ""


class ActionPlan(BaseModel):
    """Generic structured remediation plan. Never executed directly without policy evaluation."""

    action_type: str
    target: TargetRef
    steps: list[ActionStep] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)
    risk_tier: Literal["low", "medium", "high"] = "medium"
    capabilities_required: list[str] = Field(default_factory=list)
    rollback_strategy: str = ""
    rationale: str = ""


class ActionRequest(BaseModel):
    """Strictly service-agnostic input evaluated by PolicyEngine."""

    action_type: str
    target_ref: TargetRef
    risk_tier: Literal["low", "medium", "high"] = "medium"
    capabilities: list[str] = Field(default_factory=list)
    context_facts: dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    verdict: PolicyVerdict
    reason: str


class ValidationFinding(BaseModel):
    """Pre-HITL validation warning or error surfaced before human approval."""

    severity: Literal["info", "warning", "error"]
    code: str
    message: str


class ExecutionStepResult(BaseModel):
    """Honest per-step execution record. Never fabricated."""

    step_name: str
    status: StepStatus
    command_or_request: str | None = None
    detail: str | None = None


class ExecutionResult(BaseModel):
    """Honest outcome reported by an ExecutorAdapter."""

    success: bool
    steps: list[ExecutionStepResult] = Field(default_factory=list)
    commands_executed: list[str] = Field(default_factory=list)
    rolled_back: bool = False
    error: str | None = None


class ReplayEvent(BaseModel):
    """Normalized, redacted record written to replay JSONL traces."""

    step_index: int
    timestamp: datetime = Field(default_factory=utc_now)
    actor: str
    action: str
    input_data: dict[str, Any] = Field(default_factory=dict)
    output_data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RunState(BaseModel):
    run_id: str
    status: RunStatus = RunStatus.PENDING
    hops: int = 0
    max_hops: int = 6
    incident: IncidentEvent
    triage: TriageResult | None = None
    action_plan: ActionPlan | None = None
    planned_commands: list[str] = Field(default_factory=list)
    validation_findings: list[ValidationFinding] = Field(default_factory=list)
    policy_decision: PolicyDecision | None = None
    execution_result: ExecutionResult | None = None
    replay_log: list[ReplayEvent] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
