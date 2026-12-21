from __future__ import annotations

import asyncio
import contextlib
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from stackguard.core.interfaces import AdapterRegistry
from stackguard.core.inventory import load_inventory, probe_inventory
from stackguard.core.models import IncidentEvent, RunStatus, utc_now
from stackguard.core.orchestrator import Orchestrator


class BackgroundMonitor:
    """Service-agnostic monitor delegating probes and incident collection to registered CollectorAdapters."""

    def __init__(
        self,
        orchestrator: Orchestrator,
        registry: AdapterRegistry,
        inventory_path: Path | None = None,
        interval_seconds: float = 60.0,
        enabled: bool = False,
        incident_cooldown_seconds: float = 1800.0,
    ) -> None:
        self.orchestrator = orchestrator
        self.registry = registry
        self.inventory_path = inventory_path
        self.interval_seconds = interval_seconds
        self.enabled = enabled
        self.incident_cooldown_seconds = incident_cooldown_seconds
        self.last_scan_at: datetime | None = None
        self.last_down_services: list[str] = []
        self._task: asyncio.Task[None] | None = None
        self._scan_lock = asyncio.Lock()
        self._last_fingerprints: dict[str, datetime] = {}

    def start(self) -> None:
        if self.enabled and self._task is None:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self) -> None:
        while True:
            with contextlib.suppress(Exception):
                await self.scan_once()
            await asyncio.sleep(self.interval_seconds)

    async def scan_once(self) -> dict[str, Any]:
        async with self._scan_lock:
            return await self._scan_once_locked()

    def _should_trigger(self, incident: IncidentEvent) -> bool:
        fp = f"{incident.service_id}:{incident.event_type}:{incident.summary}"
        last = self._last_fingerprints.get(fp)
        now = utc_now()
        if last is not None and (now - last) < timedelta(seconds=self.incident_cooldown_seconds):
            return False
        self._last_fingerprints[fp] = now
        return True

    async def _scan_once_locked(self) -> dict[str, Any]:
        services = load_inventory(self.inventory_path)
        statuses = await asyncio.to_thread(probe_inventory, services, self.registry)
        self.last_scan_at = utc_now()

        self.last_down_services = [s.service_id for s in statuses if s.status == "down"]
        triggered_runs: list[str] = []
        active_services = {
            r.incident.service_id
            for r in self.orchestrator.runs.values()
            if r.status in (RunStatus.RUNNING, RunStatus.WAITING_FOR_APPROVAL)
        }

        for svc, status in zip(services, statuses):
            if svc.service_id in active_services:
                continue
            collector = self.registry.get_collector(svc.adapter)
            if collector is None:
                continue

            candidates: list[IncidentEvent] = []
            if status.status == "down":
                candidates.append(
                    IncidentEvent(
                        event_id=f"mon-{str(uuid.uuid4())[:6]}",
                        service_id=svc.service_id,
                        service_kind=svc.service_kind,
                        risk_tier=svc.risk_tier,
                        event_type="service_down",
                        summary=f"Service '{svc.service_id}' is down ({status.error or 'unreachable'})",
                        facts={"status": status.status, "error": status.error, **status.details},
                        priority=0,
                    )
                )
            else:
                candidates = await asyncio.to_thread(collector.collect, svc)

            if not candidates:
                continue

            # Deterministic ordering by collector-assigned priority (0 = highest)
            candidates.sort(key=lambda ev: ev.priority)
            chosen = candidates[0]
            if not self._should_trigger(chosen):
                continue

            run = await asyncio.to_thread(self.orchestrator.start_run, chosen)
            triggered_runs.append(run.run_id)
            active_services.add(svc.service_id)

        return {
            "scanned": len(statuses),
            "down_services": self.last_down_services,
            "triggered_runs": triggered_runs,
            "last_scan_at": self.last_scan_at.isoformat() if self.last_scan_at else None,
        }

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "interval_seconds": self.interval_seconds,
            "running": self._task is not None and not self._task.done(),
            "last_scan_at": self.last_scan_at.isoformat() if self.last_scan_at else None,
            "last_down_services": self.last_down_services,
        }
