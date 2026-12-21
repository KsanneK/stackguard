from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field

from stackguard.core.models import (
    ActionPlan,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    ServiceTier,
    ValidationFinding,
)


class ServiceConfig(BaseModel):
    """Generic service definition loaded from inventory YAML.

    Adapter-specific settings (URLs, paths, credentials refs, filter rules, etc.)
    live inside ``config`` and are interpreted exclusively by the adapter.
    """

    service_id: str
    service_kind: str = "generic"
    adapter: str = "mock"
    executor: str | None = None
    risk_tier: ServiceTier = ServiceTier.STANDARD
    config: dict[str, Any] = Field(default_factory=dict)


class ServiceStatus(BaseModel):
    service_id: str
    service_kind: str = "generic"
    adapter: str
    risk_tier: ServiceTier = ServiceTier.STANDARD
    status: Literal["up", "down", "unknown"] = "unknown"
    latency_ms: float | None = None
    error: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    checked_at: datetime | None = None


class AdapterCapabilities(BaseModel):
    """Explicit capability declaration used for discovery and pre-HITL validation."""

    adapter_id: str
    supported_service_kinds: list[str] = Field(default_factory=list)
    supported_target_kinds: list[str] = Field(default_factory=list)
    supported_action_types: list[str] = Field(default_factory=list)
    supports_snapshots: bool = False
    supports_health_verify: bool = False


@runtime_checkable
class CollectorAdapter(Protocol):
    capabilities: AdapterCapabilities

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus: ...

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]: ...

    def inspect_context(self, service: ServiceConfig) -> dict[str, Any]: ...


@runtime_checkable
class ExecutorAdapter(Protocol):
    capabilities: AdapterCapabilities

    def normalize_plan(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent,
    ) -> ActionPlan: ...

    def validate_plan(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> list[ValidationFinding]: ...

    def preview(self, service: ServiceConfig, plan: ActionPlan) -> list[str]: ...

    def execute(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> ExecutionResult: ...


@runtime_checkable
class HealthVerifier(Protocol):
    def verify(self, service: ServiceConfig) -> bool: ...


@runtime_checkable
class SnapshotProvider(Protocol):
    def create_snapshot(self, service: ServiceConfig) -> ExecutionStepResult: ...

    def restore_snapshot(self, service: ServiceConfig, snapshot_ref: str) -> ExecutionStepResult: ...


class AdapterRegistry:
    """Service-agnostic registry mapping adapter IDs to pluggable implementations."""

    def __init__(self) -> None:
        self._collectors: dict[str, CollectorAdapter] = {}
        self._executors: dict[str, ExecutorAdapter] = {}
        self._health_verifiers: dict[str, HealthVerifier] = {}
        self._snapshot_providers: dict[str, SnapshotProvider] = {}

    def register_collector(self, adapter: CollectorAdapter) -> None:
        self._collectors[adapter.capabilities.adapter_id] = adapter

    def register_executor(self, adapter: ExecutorAdapter) -> None:
        self._executors[adapter.capabilities.adapter_id] = adapter

    def register_health_verifier(self, adapter_id: str, verifier: HealthVerifier) -> None:
        self._health_verifiers[adapter_id] = verifier

    def register_snapshot_provider(self, adapter_id: str, provider: SnapshotProvider) -> None:
        self._snapshot_providers[adapter_id] = provider

    def register(self, adapter: Any) -> None:
        """Convenience method registering an adapter under every protocol it implements."""
        adapter_id = adapter.capabilities.adapter_id
        if isinstance(adapter, CollectorAdapter):
            self.register_collector(adapter)
        if isinstance(adapter, ExecutorAdapter):
            self.register_executor(adapter)
        if isinstance(adapter, HealthVerifier):
            self.register_health_verifier(adapter_id, adapter)
        if isinstance(adapter, SnapshotProvider):
            self.register_snapshot_provider(adapter_id, adapter)

    def get_collector(self, adapter_id: str) -> CollectorAdapter | None:
        return self._collectors.get(adapter_id)

    def get_executor(self, adapter_id: str) -> ExecutorAdapter | None:
        return self._executors.get(adapter_id)

    def get_health_verifier(self, adapter_id: str) -> HealthVerifier | None:
        return self._health_verifiers.get(adapter_id)

    def get_snapshot_provider(self, adapter_id: str) -> SnapshotProvider | None:
        return self._snapshot_providers.get(adapter_id)

    def resolve_executor(self, service: ServiceConfig | None, target_kind: str | None = None, action_type: str | None = None) -> ExecutorAdapter | None:
        """Resolve the executor for a service, falling back to capability negotiation."""
        if service is not None:
            for candidate_id in (service.executor, service.adapter):
                if candidate_id and candidate_id in self._executors:
                    return self._executors[candidate_id]
        if target_kind or action_type:
            for adapter in self._executors.values():
                caps = adapter.capabilities
                kind_ok = (not target_kind) or ("*" in caps.supported_target_kinds) or (target_kind in caps.supported_target_kinds)
                action_ok = (not action_type) or ("*" in caps.supported_action_types) or (action_type in caps.supported_action_types)
                if kind_ok and action_ok:
                    return adapter
        return None

    def list_capabilities(self) -> list[AdapterCapabilities]:
        seen: dict[str, AdapterCapabilities] = {}
        for adapter in self._collectors.values():
            seen[adapter.capabilities.adapter_id] = adapter.capabilities
        for adapter in self._executors.values():
            seen[adapter.capabilities.adapter_id] = adapter.capabilities
        return list(seen.values())
