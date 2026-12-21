from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from stackguard.adapters.mock import MockAdapter
from stackguard.api import DEFAULT_POLICIES_PATH, create_app
from stackguard.core.gateway import ModelGateway, RateLimitError, extract_json_object
from stackguard.core.interfaces import (
    AdapterCapabilities,
    AdapterRegistry,
    ServiceConfig,
    ServiceStatus,
)
from stackguard.core.models import (
    ActionPlan,
    ActionRequest,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    RunStatus,
    TargetRef,
    TriageResult,
    utc_now,
)
from stackguard.core.orchestrator import Orchestrator
from stackguard.core.policy import PolicyEngine


def _make_client(
    tmp_path: Path,
    healthy: bool = True,
    simulate_429: bool = False,
    services: list[ServiceConfig] | None = None,
) -> TestClient:
    registry = AdapterRegistry()
    registry.register(MockAdapter(health_verifier=lambda _sid: healthy))

    def primary_429(_ctx: dict) -> dict:
        raise RateLimitError("429 Too Many Requests")

    gateway = ModelGateway(
        primary_fn=primary_429 if simulate_429 else None,
        fallback_name="local_fallback_provider",
    )
    policy = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)
    svc_map = {s.service_id: s for s in (services or [])}
    orchestrator = Orchestrator(
        gateway=gateway,
        policy=policy,
        registry=registry,
        service_lookup=lambda sid: svc_map.get(sid),
        replay_dir=tmp_path,
    )
    return TestClient(create_app(orchestrator=orchestrator, registry=registry))


def test_update_hitl_approve_honest_steps_and_replay(tmp_path: Path) -> None:
    svc = ServiceConfig(service_id="app-service", service_kind="container", adapter="mock", executor="mock", risk_tier="critical")
    client = _make_client(tmp_path, healthy=True, services=[svc])

    resp = client.post(
        "/runs",
        json={
            "event_id": "evt-1",
            "service_id": "app-service",
            "service_kind": "container",
            "risk_tier": "critical",
            "event_type": "update_available",
            "summary": "Release 2.4.0 available",
            "facts": {"target_version": "2.4.0"},
        },
    )
    assert resp.status_code == 200
    run = resp.json()
    assert run["status"] == RunStatus.WAITING_FOR_APPROVAL.value
    assert run["action_plan"]["action_type"] == "apply_update"
    assert run["planned_commands"]

    approve = client.post(f"/runs/{run['run_id']}/approve", json={"approver": "operator_a"}).json()
    assert approve["status"] == RunStatus.COMPLETED.value
    step_map = {s["step_name"]: s["status"] for s in approve["execution_result"]["steps"]}
    assert step_map["snapshot"] == "skipped"
    assert step_map["apply:apply_update"] == "executed"
    assert step_map["health_verify"] == "executed"
    assert (tmp_path / f"replay_{run['run_id']}.jsonl").exists()


def test_update_hitl_reject(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    run = client.post(
        "/runs",
        json={
            "event_id": "evt-2",
            "service_id": "app-service",
            "event_type": "update_available",
            "summary": "Release available",
        },
    ).json()
    rejected = client.post(f"/runs/{run['run_id']}/reject", json={"approver": "operator_a", "reason": "Deferred"}).json()
    assert rejected["status"] == RunStatus.CANCELLED_BY_HUMAN.value


def test_rollback_on_health_verification_failure(tmp_path: Path) -> None:
    client = _make_client(tmp_path, healthy=False)
    run = client.post(
        "/runs",
        json={
            "event_id": "evt-3",
            "service_id": "app-service",
            "event_type": "update_available",
            "summary": "Release available",
        },
    ).json()
    approved = client.post(f"/runs/{run['run_id']}/approve").json()
    assert approved["status"] == RunStatus.ROLLED_BACK.value
    assert approved["execution_result"]["rolled_back"] is True
    step_map = {s["step_name"]: s["status"] for s in approved["execution_result"]["steps"]}
    assert step_map["health_verify"] == "failed"
    assert step_map["rollback"] == "executed"


def test_gateway_429_failover_and_pre_egress_redaction(tmp_path: Path) -> None:
    seen_contexts: list[dict] = []

    def capture_fallback(ctx: dict) -> dict:
        seen_contexts.append(ctx)
        return ModelGateway._build_mock_response(ctx)

    gw = ModelGateway(
        primary_fn=lambda _ctx: (_ for _ in ()).throw(RateLimitError("429 Too Many Requests")),
        fallback_fn=capture_fallback,
        fallback_name="local_fallback_provider",
    )
    registry = AdapterRegistry()
    registry.register(MockAdapter())
    orch = Orchestrator(gateway=gw, policy=PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH), registry=registry, replay_dir=tmp_path)
    client = TestClient(create_app(orchestrator=orch, registry=registry))

    run = client.post(
        "/runs",
        json={
            "event_id": "evt-4",
            "service_id": "gateway-service",
            "risk_tier": "critical",
            "event_type": "service_down",
            "summary": "502 from 192.168.1.50 with Bearer supersecret123 and postgres://user:pass@db.local/app",
            "facts": {"api_key": "must-never-leak"},
        },
    ).json()
    assert run["status"] == RunStatus.WAITING_FOR_APPROVAL.value
    assert seen_contexts
    raw_prompt_ctx = str(seen_contexts[0])
    assert "supersecret123" not in raw_prompt_ctx
    assert "192.168.1.50" not in raw_prompt_ctx
    assert "user:pass" not in raw_prompt_ctx
    assert "must-never-leak" not in raw_prompt_ctx
    triage_step = next(s for s in run["replay_log"] if s["actor"] == "triage_agent")
    assert triage_step["metadata"]["failover_used"] is True
    assert triage_step["metadata"]["provider"] == "local_fallback_provider"


def test_gateway_schema_repair_and_json_parser() -> None:
    attempts = {"count": 0}

    def flaky_primary(_ctx: dict) -> dict:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return {"category": "invalid_category"}
        return {
            "category": "outage",
            "severity": "high",
            "root_cause_hypothesis": "Timeout",
            "affected_services": ["svc-a"],
        }

    gw = ModelGateway(primary_fn=flaky_primary)
    res = gw.invoke({"role": "triage", "incident": {"service_id": "svc-a"}}, schema=TriageResult)
    assert res.repaired is True
    assert res.payload["category"] == "outage"

    assert extract_json_object("{'category': 'update', 'severity': 'low'}")["category"] == "update"
    assert extract_json_object('{category: "update", severity: "low",}')["category"] == "update"
    assert extract_json_object("<think>reasoning</think>\n```json\n{\"category\": \"noise\"}\n```")["category"] == "noise"


def test_policy_engine_denies_forbidden_and_pre_hitl_flags_unsupported(tmp_path: Path) -> None:
    policy = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)
    deny_res = policy.evaluate(ActionRequest(action_type="raw_shell", target_ref=TargetRef(service_id="svc-a")))
    assert deny_res.verdict.value == "deny"

    # Executor supports only read_logs, while planner proposes restart_service
    class ReadOnlyExecutor:
        capabilities = AdapterCapabilities(
            adapter_id="readonly",
            supported_service_kinds=["service"],
            supported_target_kinds=["service"],
            supported_action_types=["read_logs"],
        )

        def normalize_plan(self, _s, plan, _i):
            return plan

        def validate_plan(self, _s, _p, _i=None):
            return []

        def preview(self, _s, _p):
            return []

        def execute(self, _s, _p, _i=None):
            return ExecutionResult(success=False, steps=[ExecutionStepResult(step_name="noop", status="unsupported")])

    registry = AdapterRegistry()
    registry.register_executor(ReadOnlyExecutor())
    gw = ModelGateway(
        primary_fn=lambda ctx: (
            {"category": "outage", "severity": "high", "root_cause_hypothesis": "down", "affected_services": ["svc-a"]}
            if ctx["role"] == "triage"
            else {"action_type": "restart_service", "target_service_id": "svc-a", "target_kind": "service", "risk_tier": "high"}
        )
    )
    svc = ServiceConfig(service_id="svc-a", service_kind="service", adapter="readonly", executor="readonly")
    orch = Orchestrator(gateway=gw, policy=policy, registry=registry, service_lookup=lambda sid: svc if sid == "svc-a" else None, replay_dir=tmp_path)
    client = TestClient(create_app(orchestrator=orch, registry=registry))

    run = client.post(
        "/runs",
        json={"event_id": "evt-unsup", "service_id": "svc-a", "event_type": "service_down", "summary": "down"},
    ).json()
    assert run["status"] == RunStatus.WAITING_FOR_APPROVAL.value
    assert any(f["code"] == "unsupported_action" for f in run["validation_findings"])

    approved = client.post(f"/runs/{run['run_id']}/approve").json()
    assert approved["status"] == RunStatus.FAILED.value
    assert approved["execution_result"]["steps"][0]["status"] == "unsupported"


def test_monitor_priority_and_cooldown(tmp_path: Path) -> None:
    class FakeCollector:
        capabilities = AdapterCapabilities(adapter_id="fake_col", supported_service_kinds=["generic"])

        def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
            return ServiceStatus(service_id=service.service_id, service_kind=service.service_kind, adapter="fake_col", status="up", checked_at=utc_now())

        def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
            return [
                IncidentEvent(event_id="low", service_id=service.service_id, event_type="noise", summary="low prio", priority=90),
                IncidentEvent(event_id="high", service_id=service.service_id, event_type="update_available", summary="high prio", priority=0),
            ]

        def inspect_context(self, service: ServiceConfig) -> dict:
            return {"ok": True}

    inv_file = tmp_path / "inventory.yaml"
    inv_file.write_text("services:\n  svc-1:\n    adapter: fake_col\n    executor: mock\n", encoding="utf-8")

    registry = AdapterRegistry()
    registry.register_collector(FakeCollector())
    registry.register(MockAdapter())
    gw = ModelGateway(
        primary_fn=lambda ctx: (
            {"category": "update", "severity": "low", "root_cause_hypothesis": "upd", "affected_services": ["svc-1"]}
            if ctx["role"] == "triage"
            else {"action_type": "healthcheck", "target_service_id": "svc-1", "risk_tier": "low"}
        )
    )
    orch = Orchestrator(
        gateway=gw,
        policy=PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH),
        registry=registry,
        replay_dir=tmp_path,
    )
    client = TestClient(create_app(orchestrator=orch, registry=registry, inventory_path=inv_file))

    s1 = client.post("/monitor/scan").json()
    assert len(s1["triggered_runs"]) == 1
    run = client.get(f"/runs/{s1['triggered_runs'][0]}").json()
    assert run["incident"]["event_id"] == "high"

    # Cooldown prevents immediately re-triggering the same incident
    s2 = client.post("/monitor/scan").json()
    assert len(s2["triggered_runs"]) == 0


def test_adapters_discovery_and_demo_scenarios_api(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    adapters = client.get("/adapters").json()
    assert any(a["adapter_id"] == "mock" for a in adapters)

    scenarios = client.get("/demo/scenarios").json()
    ids = {s["id"] for s in scenarios}
    assert {"service_update_hitl", "outage_429_failover", "rollback_on_failure"}.issubset(ids)
    steps = client.get("/demo/scenarios/service_update_hitl").json()
    assert len(steps) >= 5
