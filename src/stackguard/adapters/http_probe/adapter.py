from __future__ import annotations

import os
import time
from typing import Any

import httpx

from stackguard.core.interfaces import AdapterCapabilities, ServiceConfig, ServiceStatus
from stackguard.core.models import IncidentEvent, utc_now


class HttpProbeAdapter:
    """Generic HTTP/HTTPS probe implementing CollectorAdapter and HealthVerifier."""

    capabilities = AdapterCapabilities(
        adapter_id="http_probe",
        supported_service_kinds=["http_service", "generic", "service"],
        supported_target_kinds=[],
        supported_action_types=[],
        supports_snapshots=False,
        supports_health_verify=True,
    )

    def _build_headers(self, service: ServiceConfig) -> dict[str, str]:
        headers: dict[str, str] = {}
        token_env = service.config.get("auth_token_env")
        if token_env:
            token = os.getenv(str(token_env), "").strip()
            if token:
                scheme = str(service.config.get("auth_scheme", "Bearer"))
                headers["Authorization"] = f"{scheme} {token}" if scheme else token
        return headers

    def _verify_ssl(self, service: ServiceConfig) -> bool:
        return bool(service.config.get("verify_ssl", True))

    def probe(self, service: ServiceConfig, timeout: float = 2.5) -> ServiceStatus:
        url = service.config.get("healthcheck_url")
        if not url:
            return ServiceStatus(
                service_id=service.service_id,
                service_kind=service.service_kind,
                adapter=self.capabilities.adapter_id,
                risk_tier=service.risk_tier,
                status="unknown",
                error="missing_healthcheck_url",
                checked_at=utc_now(),
            )

        headers = self._build_headers(service)
        verify = self._verify_ssl(service)
        start = time.perf_counter()
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True, verify=verify) as client:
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

    def collect(self, service: ServiceConfig) -> list[IncidentEvent]:
        return []

    def inspect_context(self, service: ServiceConfig) -> dict[str, Any]:
        status = self.probe(service)
        return status.model_dump(mode="json")

    def verify(self, service: ServiceConfig) -> bool:
        return self.probe(service).status == "up"
