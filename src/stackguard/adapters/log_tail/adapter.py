from __future__ import annotations

from pathlib import Path
from typing import Any

from stackguard.core.interfaces import AdapterCapabilities, ServiceConfig, ServiceStatus
from stackguard.core.models import IncidentEvent, RedactedSnippet, utc_now
from stackguard.core.redactor import redact_text


class LogTailAdapter:
    """Generic file-based log tail collector adapter."""

    capabilities = AdapterCapabilities(
        adapter_id="log_tail",
        supported_service_kinds=["generic", "service", "log_source"],
        supported_target_kinds=[],
        supported_action_types=[],
        supports_snapshots=False,
        supports_health_verify=False,
    )

    def _read_tail(self, service: ServiceConfig) -> tuple[list[str], str | None]:
        log_path = service.config.get("log_path")
        if not log_path:
            return [], "missing_log_path"
        path = Path(str(log_path))
        if not path.exists() or not path.is_file():
            return [], f"log_file_not_found:{path}"
        tail_lines = int(service.config.get("tail_lines", 50))
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-tail_lines:]
        return [redact_text(line) for line in lines], None

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
        lines, err = self._read_tail(service)
        return ServiceStatus(
            service_id=service.service_id,
            service_kind=service.service_kind,
            adapter=self.capabilities.adapter_id,
            risk_tier=service.risk_tier,
            status="up" if err is None else "unknown",
            error=err,
            details={"line_count": len(lines)},
            checked_at=utc_now(),
        )

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
        lines, err = self._read_tail(service)
        if err is not None:
            return []
        error_token = str(service.config.get("error_pattern", "ERROR"))
        matches = [line for line in lines if error_token in line]
        if not matches:
            return []
        return [
            IncidentEvent(
                event_id=f"log-{service.service_id}",
                service_id=service.service_id,
                service_kind=service.service_kind,
                risk_tier=service.risk_tier,
                event_type="degradation",
                summary=f"Detected {len(matches)} matching log entries for '{service.service_id}'",
                facts={"match_count": len(matches)},
                evidence=[
                    RedactedSnippet(source="log_tail", kind="error", content=line[:240])
                    for line in matches[-10:]
                ],
                priority=40,
            )
        ]

    def inspect_context(self, service: ServiceConfig) -> dict[str, Any]:
        lines, err = self._read_tail(service)
        if err is not None:
            return {"available": False, "error": err}
        return {"available": True, "source": "log_tail", "log_tail": lines}
