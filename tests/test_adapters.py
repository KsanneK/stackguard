from __future__ import annotations

from pathlib import Path

import httpx

from stackguard.adapters.docker import DockerAdapter, strip_docker_log_headers
from stackguard.adapters.home_assistant import HomeAssistantAdapter, collect_ha_facts
from stackguard.adapters.log_tail import LogTailAdapter
from stackguard.core.interfaces import ServiceConfig
from stackguard.core.models import ActionPlan, IncidentEvent, TargetRef


def test_log_tail_adapter_redacts_and_collects(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text("INFO started\nERROR failed connecting to 10.0.0.5 with token=secret123\n", encoding="utf-8")

    svc = ServiceConfig(
        service_id="worker",
        service_kind="log_source",
        adapter="log_tail",
        config={"log_path": str(log_file), "error_pattern": "ERROR"},
    )
    adapter = LogTailAdapter()
    events = adapter.collect(svc)
    assert len(events) == 1
    assert "secret123" not in events[0].evidence[0].content
    assert "10.0.0.5" not in events[0].evidence[0].content


def test_docker_adapter_stream_strip_dry_run_and_compose_update(monkeypatch) -> None:
    payload1 = b"first line\n"
    payload2 = b"second line\n"
    frame1 = bytes([1, 0, 0, 0]) + len(payload1).to_bytes(4, "big") + payload1
    frame2 = bytes([2, 0, 0, 0]) + len(payload2).to_bytes(4, "big") + payload2
    assert strip_docker_log_headers(frame1 + frame2) == "first line\nsecond line\n"

    svc = ServiceConfig(
        service_id="app-container",
        service_kind="container",
        adapter="docker",
        config={
            "container": "app-container",
            "image": "ghcr.io/example/app",
            "healthcheck_url": "http://127.0.0.1:8080/health",
        },
    )
    plan = ActionPlan(
        action_type="apply_update",
        target=TargetRef(service_id="app-container", target_kind="container"),
        parameters={"target_version": "2.0.0"},
    )

    # Dry-run honestly records skipped steps instead of fabricating executed backup/apply
    dry_adapter = DockerAdapter(mode="dry_run")
    dry_res = dry_adapter.execute(svc, plan)
    assert dry_res.success is True
    assert all(s.status == "skipped" for s in dry_res.steps)

    # Live mode detects compose labels and runs pull + up -d
    live_adapter = DockerAdapter(mode="live")
    docker_calls: list[list[str]] = []

    def fake_run(args: list[str], **_kw):
        docker_calls.append(args)
        if args[:2] == ["docker", "inspect"] and "Config.Labels" in args[3]:
            return type("Proc", (), {"stdout": "/srv/app/compose.yaml|app\n"})()
        return type("Proc", (), {"stdout": "ghcr.io/example/app:1.0.0\n"})()

    monkeypatch.setattr(live_adapter, "_run_docker", fake_run)
    monkeypatch.setattr(live_adapter, "_probe_url_with_retries", lambda *_a, **_kw: True)

    live_res = live_adapter.execute(svc, plan)
    assert live_res.success is True
    assert ["docker", "compose", "-f", "/srv/app/compose.yaml", "pull", "app"] in docker_calls
    assert ["docker", "compose", "-f", "/srv/app/compose.yaml", "up", "-d", "app"] in docker_calls
    step_map = {s.step_name: s.status for s in live_res.steps}
    assert step_map["snapshot"] == "skipped"
    assert step_map["apply:compose_update"] == "executed"
    assert step_map["health_verify"] == "executed"


def test_home_assistant_plugin_prioritization_and_core_check(monkeypatch) -> None:
    def fake_transport(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/config":
            return httpx.Response(200, json={"version": "2026.10.1", "state": "RUNNING", "components": []})
        if request.url.path == "/api/states":
            return httpx.Response(200, json=[
                {"entity_id": "update.sample_addon_update", "state": "on", "attributes": {"title": "Sample Addon", "installed_version": "1.0", "latest_version": "2.0"}},
                {"entity_id": "sensor.noisy_temp", "state": "unavailable", "attributes": {}},
                {"entity_id": "sensor.kept_temp", "state": "unavailable", "attributes": {}},
            ])
        if request.url.path == "/api/error_log":
            return httpx.Response(200, text="ERROR [noisy] ignore me\nERROR [core] real error")
        return httpx.Response(404)

    orig_client = httpx.Client
    monkeypatch.setattr(
        "stackguard.adapters.home_assistant.collector.httpx.Client",
        lambda **kwargs: orig_client(transport=httpx.MockTransport(fake_transport)),
    )
    monkeypatch.setattr(
        "stackguard.adapters.home_assistant.collector.fetch_latest_ha_core_version",
        lambda **_kw: "2026.12.1",
    )

    facts = collect_ha_facts("http://127.0.0.1:8123", token="tok", ignore_patterns=["noisy"])
    assert facts["unavailable_entities"] == ["sensor.kept_temp"]
    assert len(facts["error_log_tail"]) == 1
    assert facts["pending_updates"][0]["entity_id"] == "update.home_assistant_core_update"

    svc = ServiceConfig(
        service_id="smart-home-hub",
        service_kind="home_assistant",
        adapter="home_assistant",
        config={"healthcheck_url": "http://127.0.0.1:8123/api/"},
    )
    plugin = HomeAssistantAdapter(mode="dry_run")

    # 1. Core update beats integration updates, repairs, errors, and unavailable entities
    ev_core = plugin._build_incidents_from_facts(svc, facts)
    assert ev_core[0].event_type == "core_update_available"
    assert ev_core[0].priority == 0

    # 2. Integration update beats repairs, errors, and unavailable entities
    ev_integ = plugin._build_incidents_from_facts(svc, {
        **facts,
        "pending_updates": [{"entity_id": "update.sample_addon_update", "title": "Sample", "installed_version": "1.0", "latest_version": "2.0"}],
        "repairs": [{"domain": "sys", "issue_id": "i1", "translation_key": "restart_required"}],
    })
    assert ev_integ[0].event_type == "integration_update_available"
    assert ev_integ[0].priority == 10

    # 3. Repairs beat errors and unavailable entities
    ev_rep = plugin._build_incidents_from_facts(svc, {
        **facts,
        "pending_updates": [],
        "repairs": [{"domain": "sys", "issue_id": "i1", "translation_key": "restart_required"}],
    })
    assert ev_rep[0].event_type == "repair_required"
    assert ev_rep[0].priority == 20

    # 4. Error logs beat unavailable entities
    ev_err = plugin._build_incidents_from_facts(svc, {**facts, "pending_updates": [], "repairs": []})
    assert ev_err[0].event_type == "degradation"
    assert ev_err[0].priority == 30

    # 5. Unavailable entities have lowest priority
    ev_ent = plugin._build_incidents_from_facts(svc, {**facts, "pending_updates": [], "repairs": [], "error_log_tail": []})
    assert ev_ent[0].event_type == "entity_unavailable"
    assert ev_ent[0].priority == 90


def test_home_assistant_plugin_normalization_and_honest_update_errors(monkeypatch) -> None:
    svc = ServiceConfig(
        service_id="smart-home-hub",
        service_kind="home_assistant",
        adapter="home_assistant",
        config={"healthcheck_url": "http://127.0.0.1:8123/api/"},
    )
    plugin = HomeAssistantAdapter(mode="live")

    # restart_required repair overrides hallucinated unavailable update.* entities
    repair_incident = IncidentEvent(
        event_id="evt-rep",
        service_id="smart-home-hub",
        service_kind="home_assistant",
        event_type="repair_required",
        summary="restart required",
        facts={
            "repairs": [{"domain": "integration", "translation_key": "restart_required"}],
            "pending_updates": [],
            "unavailable_entities": ["update.offline_switch_fw"],
        },
    )
    hallucinated = ActionPlan(
        action_type="apply_update",
        target=TargetRef(service_id="smart-home-hub", target_kind="home_assistant"),
        parameters={"resource_ids": ["update.offline_switch_fw"]},
    )
    normalized = plugin.normalize_plan(svc, hallucinated, repair_incident)
    assert normalized.action_type == "restart_service"
    assert normalized.parameters == {}

    # Per-entity HTTP 500 error reporting on update.install
    def fake_post(url: str, **kwargs):
        eid = kwargs.get("json", {}).get("entity_id")
        if eid == "update.failing_addon":
            return type("Resp", (), {"status_code": 500, "text": "upstream dependency error"})()
        return type("Resp", (), {"status_code": 200, "text": "[]"})()

    monkeypatch.setattr("stackguard.adapters.home_assistant.adapter.httpx.post", fake_post)
    monkeypatch.setenv("HA_TOKEN", "fake-token")

    upd_plan = ActionPlan(
        action_type="apply_update",
        target=TargetRef(service_id="smart-home-hub", target_kind="home_assistant"),
        parameters={"resource_ids": ["update.ok_addon", "update.failing_addon"]},
    )
    res = plugin.execute(svc, upd_plan)
    assert res.success is False
    step_map = {s.step_name: s.status for s in res.steps}
    assert step_map["snapshot"] == "skipped"
    assert step_map["update_install:update.ok_addon"] == "executed"
    assert step_map["update_install:update.failing_addon"] == "failed"
    assert "upstream dependency error" in (res.error or "")
