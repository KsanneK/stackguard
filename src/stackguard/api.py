from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from stackguard.adapters import build_default_registry
from stackguard.core.gateway import ModelGateway
from stackguard.core.interfaces import AdapterCapabilities, AdapterRegistry, ServiceConfig, ServiceStatus
from stackguard.core.inventory import load_inventory, probe_inventory, resolve_config_path
from stackguard.core.models import IncidentEvent, ReplayEvent, RunState
from stackguard.core.monitor import BackgroundMonitor
from stackguard.core.orchestrator import Orchestrator
from stackguard.core.policy import PolicyEngine

load_dotenv()
DEFAULT_POLICIES_PATH = resolve_config_path("policies.yaml", "policies.example.yaml")
STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"
DEMO_REPLAYS_DIR = Path(__file__).resolve().parents[2] / "replays" / "demo"


class ApprovalRequest(BaseModel):
    approver: str = "human_operator"
    reason: str = ""


class TriageTriggerRequest(BaseModel):
    event_type: str = "service_degradation"
    summary: str = ""
    facts: dict[str, Any] = {}


def create_app(
    orchestrator: Orchestrator | None = None,
    registry: AdapterRegistry | None = None,
    inventory_path: Path | None = None,
    demo_dir: Path | None = None,
) -> FastAPI:
    def _lookup_service(service_id: str) -> ServiceConfig | None:
        return next((s for s in load_inventory(inventory_path) if s.service_id == service_id), None)

    active_registry = registry or (orchestrator.registry if orchestrator is not None else build_default_registry())

    if orchestrator is None:
        policy = PolicyEngine.from_yaml(DEFAULT_POLICIES_PATH)
        orchestrator = Orchestrator(
            gateway=ModelGateway.from_env(),
            policy=policy,
            registry=active_registry,
            service_lookup=_lookup_service,
            replay_dir=Path("replays"),
        )

    app_mode = os.getenv("STACKGUARD_MODE", "mock").lower()
    env_monitor = os.getenv("STACKGUARD_MONITOR_ENABLED")
    monitor_enabled = (env_monitor.lower() == "true") if env_monitor is not None else (app_mode == "live")
    monitor_interval = float(os.getenv("STACKGUARD_MONITOR_INTERVAL_SECONDS", "60"))
    cooldown_seconds = float(os.getenv("STACKGUARD_INCIDENT_COOLDOWN_SECONDS", "1800"))
    monitor = BackgroundMonitor(
        orchestrator=orchestrator,
        registry=active_registry,
        inventory_path=inventory_path,
        interval_seconds=monitor_interval,
        enabled=monitor_enabled,
        incident_cooldown_seconds=cooldown_seconds,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        monitor.start()
        try:
            yield
        finally:
            await monitor.stop()

    app = FastAPI(
        title="StackGuard Control Plane",
        version="0.2.0",
        description="Service-agnostic AI SRE control plane with pluggable adapters, PolicyEngine, HITL, and honest replay.",
        lifespan=lifespan,
    )

    app.state.orchestrator = orchestrator
    app.state.registry = active_registry
    app.state.inventory_path = inventory_path
    app.state.monitor = monitor
    app.state.demo_dir = demo_dir or DEMO_REPLAYS_DIR

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> HTMLResponse:
        if not STATIC_INDEX_PATH.exists():
            return HTMLResponse("<h1>StackGuard Dashboard not found</h1>", status_code=404)
        return HTMLResponse(STATIC_INDEX_PATH.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/adapters", response_model=list[AdapterCapabilities])
    def list_adapters() -> list[AdapterCapabilities]:
        return app.state.registry.list_capabilities()

    @app.get("/monitor/status")
    def monitor_status() -> dict[str, Any]:
        mode = os.getenv("STACKGUARD_MODE", "mock").lower()
        return {
            **app.state.monitor.status(),
            "mode": mode,
            "demo_mode": mode == "mock",
        }

    @app.post("/monitor/scan")
    async def monitor_scan() -> dict[str, Any]:
        return await app.state.monitor.scan_once()

    @app.get("/inventory", response_model=list[ServiceStatus])
    def get_inventory(probe: bool = Query(default=True)) -> list[ServiceStatus]:
        services = load_inventory(app.state.inventory_path)
        if probe:
            return probe_inventory(services, app.state.registry)
        return [
            ServiceStatus(
                service_id=svc.service_id,
                service_kind=svc.service_kind,
                adapter=svc.adapter,
                risk_tier=svc.risk_tier,
            )
            for svc in services
        ]

    @app.get("/inventory/{service_id}/facts")
    def get_service_facts(service_id: str) -> dict[str, Any]:
        svc = _lookup_service(service_id)
        if not svc:
            raise HTTPException(status_code=404, detail=f"Service '{service_id}' not found in inventory")
        collector = app.state.registry.get_collector(svc.adapter)
        if not collector:
            raise HTTPException(status_code=404, detail=f"No collector adapter registered for '{svc.adapter}'")
        return collector.inspect_context(svc)

    @app.post("/inventory/{service_id}/triage", response_model=RunState)
    def trigger_service_triage(service_id: str, req: TriageTriggerRequest | None = None) -> RunState:
        svc = _lookup_service(service_id)
        if not svc:
            raise HTTPException(status_code=404, detail=f"Service '{service_id}' not found in inventory")

        body = req or TriageTriggerRequest()
        summary = body.summary or f"Manual triage triggered for '{service_id}' ({body.event_type})"
        facts = dict(body.facts)
        if not facts:
            collector = app.state.registry.get_collector(svc.adapter)
            if collector is not None:
                facts = collector.inspect_context(svc)

        incident = IncidentEvent(
            event_id=f"evt-{str(uuid.uuid4())[:6]}",
            service_id=svc.service_id,
            service_kind=svc.service_kind,
            risk_tier=svc.risk_tier,
            event_type=body.event_type,
            summary=summary,
            facts=facts,
        )
        return app.state.orchestrator.start_run(incident)

    @app.get("/runs", response_model=list[RunState])
    def list_runs() -> list[RunState]:
        runs = list(app.state.orchestrator.runs.values())
        return sorted(runs, key=lambda r: r.created_at, reverse=True)

    @app.post("/runs", response_model=RunState)
    def create_run(incident: IncidentEvent) -> RunState:
        return app.state.orchestrator.start_run(incident)

    @app.get("/runs/{run_id}", response_model=RunState)
    def get_run(run_id: str) -> RunState:
        run = app.state.orchestrator.runs.get(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        return run

    @app.post("/runs/{run_id}/approve", response_model=RunState)
    def approve_run(run_id: str, req: ApprovalRequest | None = None) -> RunState:
        approver = req.approver if req else "human_operator"
        try:
            return app.state.orchestrator.approve_run(run_id, approver=approver)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/runs/{run_id}/reject", response_model=RunState)
    def reject_run(run_id: str, req: ApprovalRequest | None = None) -> RunState:
        approver = req.approver if req else "human_operator"
        reason = req.reason if req and req.reason else "Rejected by human"
        try:
            return app.state.orchestrator.reject_run(run_id, approver=approver, reason=reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/runs/{run_id}/replay", response_model=list[ReplayEvent])
    def get_replay(run_id: str) -> list[ReplayEvent]:
        run = app.state.orchestrator.runs.get(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        return run.replay_log

    @app.get("/demo/scenarios")
    def list_demo_scenarios() -> list[dict[str, str]]:
        d = app.state.demo_dir
        if not d.exists():
            return []
        return [
            {"id": p.stem, "title": p.stem.replace("_", " ").title()}
            for p in sorted(d.glob("*.jsonl"))
        ]

    @app.get("/demo/scenarios/{scenario_id}", response_model=list[ReplayEvent])
    def get_demo_scenario(scenario_id: str) -> list[ReplayEvent]:
        path = app.state.demo_dir / f"{scenario_id}.jsonl"
        if not path.exists():
            raise HTTPException(status_code=404, detail=f"Demo scenario '{scenario_id}' not found")
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [ReplayEvent.model_validate_json(line) for line in lines]

    return app


app = create_app()
