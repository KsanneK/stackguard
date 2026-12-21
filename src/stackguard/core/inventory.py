from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from stackguard.core.interfaces import AdapterRegistry, ServiceConfig, ServiceStatus
from stackguard.core.models import ServiceTier, utc_now

CONFIG_DIR = Path(__file__).resolve().parents[3] / "config"


def resolve_config_path(primary_name: str, example_name: str) -> Path:
    primary = CONFIG_DIR / primary_name
    if primary.exists():
        return primary
    return CONFIG_DIR / example_name


def load_inventory(path: Path | None = None) -> list[ServiceConfig]:
    """Load generic ServiceConfig definitions from YAML without interpreting adapter keys."""
    target = path or resolve_config_path("inventory.yaml", "inventory.example.yaml")
    if not target.exists():
        return []
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    services_dict = raw.get("services", {})
    result: list[ServiceConfig] = []
    for service_id, entry in services_dict.items():
        entry = entry or {}
        if not isinstance(entry, dict):
            continue
        config_bag: dict[str, Any] = dict(entry.get("config") or {})
        # Keep top-level adapter-specific keys inside opaque config bag for ease of use
        reserved = {"service_kind", "adapter", "executor", "risk_tier", "tier", "config"}
        for key, value in entry.items():
            if key not in reserved and key not in config_bag:
                config_bag[key] = value
        tier_raw = entry.get("risk_tier") or entry.get("tier") or "standard"
        result.append(
            ServiceConfig(
                service_id=service_id,
                service_kind=str(entry.get("service_kind", "generic")),
                adapter=str(entry.get("adapter", "mock")),
                executor=entry.get("executor"),
                risk_tier=ServiceTier(tier_raw),
                config=config_bag,
            )
        )
    return result


def probe_service(
    service: ServiceConfig,
    registry: AdapterRegistry,
    timeout: float = 2.5,
) -> ServiceStatus:
    collector = registry.get_collector(service.adapter)
    if collector is None:
        return ServiceStatus(
            service_id=service.service_id,
            service_kind=service.service_kind,
            adapter=service.adapter,
            risk_tier=service.risk_tier,
            status="unknown",
            error=f"No collector adapter registered for '{service.adapter}'",
            checked_at=utc_now(),
        )
    return collector.probe(service, timeout=timeout)


def probe_inventory(
    services: list[ServiceConfig],
    registry: AdapterRegistry,
    timeout: float = 2.5,
) -> list[ServiceStatus]:
    return [probe_service(svc, registry, timeout=timeout) for svc in services]
