"""Pluggable collector and executor adapters for StackGuard."""

from __future__ import annotations

from stackguard.adapters.docker import DockerAdapter
from stackguard.adapters.http_probe import HttpProbeAdapter
from stackguard.adapters.log_tail import LogTailAdapter
from stackguard.adapters.mock import MockAdapter
from stackguard.core.interfaces import AdapterRegistry


def build_default_registry(
    executor_mode: str | None = None,
    include_optional_plugins: bool = True,
) -> AdapterRegistry:
    """Create an AdapterRegistry populated with generic adapters and optional installed plugins."""
    registry = AdapterRegistry()
    registry.register(MockAdapter())
    registry.register(HttpProbeAdapter())
    registry.register(LogTailAdapter())
    registry.register(DockerAdapter(mode=executor_mode))

    if include_optional_plugins:
        try:
            from stackguard.adapters.home_assistant import HomeAssistantAdapter

            registry.register(HomeAssistantAdapter(mode=executor_mode))
        except ImportError:
            pass

    return registry


__all__ = ["build_default_registry"]
