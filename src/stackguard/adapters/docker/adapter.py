from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from typing import Any

import httpx

from stackguard.core.interfaces import AdapterCapabilities, ServiceConfig, ServiceStatus
from stackguard.core.models import (
    ActionPlan,
    ExecutionResult,
    ExecutionStepResult,
    IncidentEvent,
    ValidationFinding,
    utc_now,
)
from stackguard.core.redactor import redact_data


def strip_docker_log_headers(raw: bytes) -> str:
    """Strip 8-byte Docker multiplexed stream headers (stdout/stderr) if present."""
    if not raw:
        return ""
    out: list[bytes] = []
    idx = 0
    length = len(raw)
    while idx + 8 <= length and raw[idx] in (0, 1, 2) and raw[idx + 1 : idx + 4] == b"\x00\x00\x00":
        frame_size = int.from_bytes(raw[idx + 4 : idx + 8], "big")
        idx += 8
        out.append(raw[idx : idx + frame_size])
        idx += frame_size
    if out:
        return b"".join(out).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _format_cmd(remote_args: list[str], ssh_target: str | None = None) -> str:
    if ssh_target:
        remote_cmd = " ".join(shlex.quote(arg) for arg in remote_args)
        return f"ssh {ssh_target} {shlex.quote(remote_cmd)}"
    return " ".join(shlex.quote(arg) for arg in remote_args)


class DockerAdapter:
    """Generic Docker container collector and executor supporting local CLI, SSH, or Docker HTTP API."""

    capabilities = AdapterCapabilities(
        adapter_id="docker",
        supported_service_kinds=["container", "generic", "service"],
        supported_target_kinds=["container", "service", "generic"],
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

    def _resolve_target(self, service: ServiceConfig) -> tuple[str, str | None, str]:
        container = str(service.config.get("container") or service.service_id).strip()
        host = str(service.config.get("docker_host") or os.getenv("STACKGUARD_DOCKER_HOST", "")).strip()
        ssh_target = host.removeprefix("ssh://") if host.startswith("ssh://") else None
        return container, ssh_target, host

    def _run_docker(
        self,
        remote_args: list[str],
        ssh_target: str | None = None,
        timeout: float = 15.0,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if ssh_target:
            remote_cmd = " ".join(shlex.quote(arg) for arg in remote_args)
            cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", ssh_target, remote_cmd]
        else:
            cmd = remote_args
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=check)

    def _probe_url_with_retries(self, url: str | None, attempts: int = 3, delay: float = 2.0, verify_ssl: bool = True) -> bool:
        if not url:
            return True
        for i in range(attempts):
            try:
                resp = httpx.get(url, timeout=3.0, follow_redirects=True, verify=verify_ssl)
                if resp.status_code < 500:
                    return True
            except Exception:
                pass
            if i < attempts - 1:
                time.sleep(delay)
        return False

    def collect_facts(self, service: ServiceConfig, tail: int = 50, timeout: float = 4.0) -> dict[str, Any]:
        container, ssh_target, host = self._resolve_target(service)
        if not container:
            return {"available": False, "reason": "no_container_configured"}
        try:
            if host.startswith(("http://", "https://", "tcp://")):
                base_url = host.replace("tcp://", "http://", 1).rstrip("/")
                raw = self._collect_via_http(base_url, container, tail=tail, timeout=timeout)
            else:
                raw = self._collect_via_cli(container, ssh_target=ssh_target, tail=tail, timeout=timeout)
            return redact_data(raw)
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or str(exc)).strip()
            return {"available": False, "container": container, "error": f"CalledProcessError ({exc.returncode}): {detail}"}
        except Exception as exc:
            return {"available": False, "container": container, "error": f"{type(exc).__name__}: {exc}"}

    def _collect_via_http(self, base_url: str, container: str, tail: int, timeout: float) -> dict[str, Any]:
        with httpx.Client(timeout=timeout) as client:
            inspect_resp = client.get(f"{base_url}/containers/{container}/json")
            inspect_resp.raise_for_status()
            info = inspect_resp.json()
            state = info.get("State", {})
            logs_resp = client.get(
                f"{base_url}/containers/{container}/logs",
                params={"stdout": "true", "stderr": "true", "tail": str(tail)},
            )
            logs_resp.raise_for_status()
            logs_text = strip_docker_log_headers(logs_resp.content)
        return {
            "available": True,
            "source": "docker_http_api",
            "container": container,
            "state": {
                "status": state.get("Status"),
                "running": state.get("Running"),
                "oom_killed": state.get("OOMKilled"),
                "exit_code": state.get("ExitCode"),
                "error": state.get("Error"),
                "restart_count": info.get("RestartCount"),
            },
            "log_tail": logs_text.splitlines()[-tail:],
        }

    def _collect_via_cli(self, container: str, ssh_target: str | None, tail: int, timeout: float) -> dict[str, Any]:
        inspect_proc = self._run_docker(["docker", "inspect", "--format", "{{json .State}}", container], ssh_target=ssh_target, timeout=timeout, check=True)
        raw_state = json.loads(inspect_proc.stdout.strip())
        logs_proc = self._run_docker(["docker", "logs", "--tail", str(tail), container], ssh_target=ssh_target, timeout=timeout, check=False)
        combined = (logs_proc.stdout + "\n" + logs_proc.stderr).strip()
        return {
            "available": True,
            "source": "docker_ssh_cli" if ssh_target else "docker_local_cli",
            "container": container,
            "state": {
                "status": raw_state.get("Status"),
                "running": raw_state.get("Running"),
                "oom_killed": raw_state.get("OOMKilled"),
                "exit_code": raw_state.get("ExitCode"),
                "error": raw_state.get("Error"),
            },
            "log_tail": combined.splitlines()[-tail:] if combined else [],
        }

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
        facts = self.collect_facts(service, tail=5, timeout=timeout)
        if not facts.get("available"):
            return ServiceStatus(
                service_id=service.service_id,
                service_kind=service.service_kind,
                adapter=self.capabilities.adapter_id,
                risk_tier=service.risk_tier,
                status="unknown",
                error=facts.get("error") or facts.get("reason"),
                checked_at=utc_now(),
            )
        running = bool((facts.get("state") or {}).get("running"))
        return ServiceStatus(
            service_id=service.service_id,
            service_kind=service.service_kind,
            adapter=self.capabilities.adapter_id,
            risk_tier=service.risk_tier,
            status="up" if running else "down",
            details=facts.get("state") or {},
            checked_at=utc_now(),
        )

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
        return []

    def inspect_context(self, service: ServiceConfig) -> dict[str, Any]:
        return self.collect_facts(service)

    def normalize_plan(self, service: ServiceConfig, plan: ActionPlan, incident: IncidentEvent) -> ActionPlan:
        params = dict(plan.parameters)
        if plan.action_type == "apply_update" and not params.get("target_version"):
            fact_ver = incident.facts.get("target_version") or incident.facts.get("latest_version")
            if fact_ver:
                params["target_version"] = str(fact_ver)
        return plan.model_copy(update={"parameters": params})

    def validate_plan(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> list[ValidationFinding]:
        findings: list[ValidationFinding] = []
        container = service.config.get("container")
        if not container:
            findings.append(
                ValidationFinding(
                    severity="warning",
                    code="missing_container",
                    message=f"No explicit container configured for '{service.service_id}'; service_id will be used.",
                )
            )
        if self.mode != "live":
            findings.append(
                ValidationFinding(
                    severity="info",
                    code="dry_run_mode",
                    message="Docker adapter is in dry_run mode; commands will be previewed only.",
                )
            )
        return findings

    def preview(self, service: ServiceConfig, plan: ActionPlan) -> list[str]:
        container, ssh_target, _host = self._resolve_target(service)
        image = service.config.get("image")
        healthcheck_url = service.config.get("healthcheck_url")
        prefix = "[dry-run] " if self.mode != "live" else ""

        cmds: list[str] = [
            prefix + _format_cmd(["docker", "inspect", "--format", "{{.Config.Image}}", container], ssh_target)
        ]
        if plan.action_type in ("restart_service", "reload_config"):
            cmds.append(prefix + _format_cmd(["docker", "restart", container], ssh_target))
        elif plan.action_type == "apply_update":
            target_tag = str(plan.parameters.get("target_version") or plan.parameters.get("target_tag") or "").strip()
            if image and target_tag:
                cmds.append(prefix + _format_cmd(["docker", "pull", f"{image}:{target_tag}"], ssh_target))
            cmds.append(prefix + _format_cmd(["docker", "compose", "pull / up -d (if compose labels exist, else docker restart)", container], ssh_target))
        elif plan.action_type == "read_logs":
            cmds.append(prefix + _format_cmd(["docker", "logs", "--tail", "50", container], ssh_target))

        if healthcheck_url:
            cmds.append(f"{prefix}GET {healthcheck_url}")
        return cmds

    def verify(self, service: ServiceConfig) -> bool:
        url = service.config.get("healthcheck_url")
        if url:
            return self._probe_url_with_retries(str(url), verify_ssl=bool(service.config.get("verify_ssl", True)))
        return self.probe(service).status == "up"

    def execute(
        self,
        service: ServiceConfig,
        plan: ActionPlan,
        incident: IncidentEvent | None = None,
    ) -> ExecutionResult:
        if plan.action_type not in self.capabilities.supported_action_types:
            return ExecutionResult(
                success=False,
                steps=[
                    ExecutionStepResult(
                        step_name="capability_check",
                        status="unsupported",
                        detail=f"DockerAdapter does not support action_type '{plan.action_type}'.",
                    )
                ],
                error=f"Unsupported action_type: {plan.action_type}",
            )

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
                        step_name=f"apply:{plan.action_type}",
                        status="skipped",
                        command_or_request=cmds[1] if len(cmds) > 1 else cmds[0],
                        detail="Dry-run mode; live command not executed.",
                    ),
                ],
                commands_executed=cmds,
                rolled_back=False,
            )

        container, ssh_target, _host = self._resolve_target(service)
        image = service.config.get("image")
        healthcheck_url = service.config.get("healthcheck_url")
        steps: list[ExecutionStepResult] = []
        commands_executed: list[str] = []

        def _exec_docker(remote_args: list[str], timeout: float = 15.0, check: bool = True) -> subprocess.CompletedProcess[str]:
            cmd_str = _format_cmd(remote_args, ssh_target)
            commands_executed.append(cmd_str)
            return self._run_docker(remote_args, ssh_target=ssh_target, timeout=timeout, check=check)

        try:
            inspect_args = ["docker", "inspect", "--format", "{{.Config.Image}}", container]
            img_proc = _exec_docker(inspect_args)
            previous_image = (getattr(img_proc, "stdout", "") or "").strip()
            steps.append(
                ExecutionStepResult(
                    step_name="inspect_image",
                    status="executed",
                    command_or_request=_format_cmd(inspect_args, ssh_target),
                    detail=f"Current image: {previous_image}" if previous_image else None,
                )
            )
            steps.append(
                ExecutionStepResult(
                    step_name="snapshot",
                    status="skipped",
                    detail="No external snapshot provider configured; recorded current image tag only.",
                )
            )

            if plan.action_type in ("restart_service", "reload_config"):
                restart_args = ["docker", "restart", container]
                _exec_docker(restart_args, timeout=30.0)
                steps.append(
                    ExecutionStepResult(
                        step_name=f"apply:{plan.action_type}",
                        status="executed",
                        command_or_request=_format_cmd(restart_args, ssh_target),
                    )
                )
            elif plan.action_type == "apply_update":
                target_tag = str(plan.parameters.get("target_version") or plan.parameters.get("target_tag") or "").strip()
                compose_proc = _exec_docker(
                    [
                        "docker",
                        "inspect",
                        "--format",
                        '{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}',
                        container,
                    ],
                    check=False,
                )
                compose_raw = (getattr(compose_proc, "stdout", "") or "").strip()
                compose_files, _, compose_service = compose_raw.partition("|")
                first_compose_file = compose_files.split(",")[0].strip() if compose_files else ""
                compose_service = compose_service.strip()

                if first_compose_file and compose_service:
                    pull_args = ["docker", "compose", "-f", first_compose_file, "pull", compose_service]
                    up_args = ["docker", "compose", "-f", first_compose_file, "up", "-d", compose_service]
                    _exec_docker(pull_args, timeout=120.0)
                    _exec_docker(up_args, timeout=60.0)
                    steps.append(
                        ExecutionStepResult(
                            step_name="apply:compose_update",
                            status="executed",
                            command_or_request=_format_cmd(up_args, ssh_target),
                        )
                    )
                else:
                    if image and target_tag:
                        pull_args = ["docker", "pull", f"{image}:{target_tag}"]
                        _exec_docker(pull_args, timeout=120.0)
                    restart_args = ["docker", "restart", container]
                    _exec_docker(restart_args, timeout=30.0)
                    steps.append(
                        ExecutionStepResult(
                            step_name="apply:container_restart",
                            status="executed",
                            command_or_request=_format_cmd(restart_args, ssh_target),
                            detail="No docker-compose labels found; restarted existing container.",
                        )
                    )
            elif plan.action_type == "read_logs":
                logs_args = ["docker", "logs", "--tail", "50", container]
                _exec_docker(logs_args, timeout=15.0)
                steps.append(
                    ExecutionStepResult(
                        step_name="apply:read_logs",
                        status="executed",
                        command_or_request=_format_cmd(logs_args, ssh_target),
                    )
                )
            elif plan.action_type in ("inspect_target", "healthcheck"):
                steps.append(
                    ExecutionStepResult(
                        step_name=f"apply:{plan.action_type}",
                        status="executed",
                        detail="Read-only check completed.",
                    )
                )

            if healthcheck_url:
                commands_executed.append(f"GET {healthcheck_url}")
                healthy = self._probe_url_with_retries(
                    str(healthcheck_url),
                    verify_ssl=bool(service.config.get("verify_ssl", True)),
                )
                steps.append(
                    ExecutionStepResult(
                        step_name="health_verify",
                        status="executed" if healthy else "failed",
                        command_or_request=f"GET {healthcheck_url}",
                    )
                )
                if not healthy:
                    if plan.action_type in ("restart_service", "apply_update"):
                        stop_args = ["docker", "stop", container]
                        _exec_docker(stop_args, timeout=20.0, check=False)
                        steps.append(
                            ExecutionStepResult(
                                step_name="rollback:stop_container",
                                status="executed",
                                command_or_request=_format_cmd(stop_args, ssh_target),
                                detail="Stopped unhealthy container.",
                            )
                        )
                        return ExecutionResult(
                            success=False,
                            steps=steps,
                            commands_executed=commands_executed,
                            rolled_back=True,
                            error=f"Health verification failed for '{service.service_id}' after {plan.action_type}; container stopped.",
                        )
                    return ExecutionResult(
                        success=False,
                        steps=steps,
                        commands_executed=commands_executed,
                        rolled_back=False,
                        error=f"Health verification failed for '{service.service_id}'.",
                    )

            return ExecutionResult(
                success=True,
                steps=steps,
                commands_executed=commands_executed,
                rolled_back=False,
            )
        except Exception as exc:
            steps.append(
                ExecutionStepResult(
                    step_name="execution_error",
                    status="failed",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            )
            return ExecutionResult(
                success=False,
                steps=steps,
                commands_executed=commands_executed,
                rolled_back=False,
                error=f"{type(exc).__name__}: {exc}",
            )
