from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlparse

import httpx

from stackguard.core.redactor import redact_data

try:
    from websockets.sync.client import connect as ws_connect
except ImportError:  # pragma: no cover - optional dependency
    ws_connect = None  # type: ignore[assignment]


def derive_ha_base_url(healthcheck_url: str | None) -> str | None:
    """Derive Home Assistant base URL from healthcheck_url, falling back to HA_URL."""
    if healthcheck_url:
        parsed = urlparse(healthcheck_url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    env_url = os.getenv("HA_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    return None


def _version_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in str(ver).lstrip("v").split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if digits:
            parts.append(int(digits))
    return tuple(parts)


def fetch_latest_ha_core_version(timeout: float = 2.5) -> str | None:
    """Fetch latest stable Home Assistant Core version for Docker deployments."""
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get("https://version.home-assistant.io/stable.json")
            if resp.status_code != 200:
                return None
            data = resp.json()
            latest = (data.get("homeassistant") or {}).get("default")
            return str(latest).strip() if latest else None
    except Exception:
        return None


def _fetch_repairs_ws(base_url: str, token: str, timeout: float = 3.0) -> list[dict[str, Any]]:
    """Fetch active (non-ignored) Home Assistant Repairs issues via WebSocket API."""
    if ws_connect is None:
        return []
    ws_url = base_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/api/websocket"
    try:
        with ws_connect(ws_url, open_timeout=timeout, close_timeout=2.0) as ws:
            ws.recv(timeout=timeout)  # auth_required
            ws.send(json.dumps({"type": "auth", "access_token": token}))
            auth_res = json.loads(ws.recv(timeout=timeout))
            if auth_res.get("type") != "auth_ok":
                return []
            ws.send(json.dumps({"id": 1, "type": "repairs/list_issues"}))
            res = json.loads(ws.recv(timeout=timeout))
            issues = (res.get("result") or {}).get("issues", [])
            return [
                {
                    "domain": item.get("domain"),
                    "issue_id": item.get("issue_id"),
                    "severity": item.get("severity"),
                    "translation_key": item.get("translation_key"),
                    "is_fixable": item.get("is_fixable"),
                }
                for item in issues
                if not item.get("ignored", False)
            ]
    except Exception:
        return []


def sort_pending_updates(pending_updates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ensure Home Assistant Core updates always precede integration updates."""
    return sorted(
        pending_updates,
        key=lambda u: (
            0 if u.get("entity_id") == "update.home_assistant_core_update"
            else 1 if str(u.get("entity_id", "")).startswith("update.home_assistant_")
            else 2
        ),
    )


def collect_ha_facts(
    base_url: str | None,
    token: str | None = None,
    timeout: float = 5.0,
    ignore_patterns: list[str] | None = None,
    verify_ssl: bool = False,
) -> dict[str, Any]:
    """Deterministically collect Home Assistant config, updates, repairs, notifications, logs, and entity states."""
    ha_token = (token if token is not None else os.getenv("HA_TOKEN", "")).strip()
    if not ha_token:
        return {"available": False, "reason": "missing_ha_token"}
    if not base_url:
        return {"available": False, "reason": "missing_ha_url"}

    headers = {"Authorization": f"Bearer {ha_token}", "Content-Type": "application/json"}
    try:
        with httpx.Client(timeout=timeout, verify=verify_ssl) as client:
            cfg_resp = client.get(f"{base_url}/api/config", headers=headers)
            cfg_resp.raise_for_status()
            cfg = cfg_resp.json()

            states_resp = client.get(f"{base_url}/api/states", headers=headers)
            states_resp.raise_for_status()
            states = states_resp.json()

            err_resp = client.get(f"{base_url}/api/error_log", headers=headers)
            error_lines = (
                [line for line in err_resp.text.splitlines() if line.strip()][-25:]
                if err_resp.status_code == 200
                else []
            )

        patterns = [p.lower() for p in (ignore_patterns or []) if p]
        if patterns:
            error_lines = [line for line in error_lines if not any(p in line.lower() for p in patterns)]

        pending_updates: list[dict[str, Any]] = []
        unavailable_entities: list[str] = []
        notifications: list[dict[str, Any]] = []

        for item in states:
            entity_id = str(item.get("entity_id", ""))
            state_val = str(item.get("state", ""))
            attrs = item.get("attributes", {}) or {}

            if entity_id.startswith("update.") and state_val == "on":
                pending_updates.append({
                    "entity_id": entity_id,
                    "title": attrs.get("title") or entity_id,
                    "installed_version": attrs.get("installed_version"),
                    "latest_version": attrs.get("latest_version"),
                })
            elif entity_id.startswith("persistent_notification.") and state_val == "notifying":
                notifications.append({
                    "entity_id": entity_id,
                    "title": attrs.get("title") or entity_id,
                    "message": str(attrs.get("message", ""))[:300],
                })
            elif state_val == "unavailable":
                if not any(p in entity_id.lower() for p in patterns):
                    unavailable_entities.append(entity_id)

        repairs = _fetch_repairs_ws(base_url, ha_token, timeout=min(timeout, 3.0))

        installed_version = str(cfg.get("version") or "").strip()
        has_core_update = any(u.get("entity_id") == "update.home_assistant_core_update" for u in pending_updates)
        if installed_version and not has_core_update:
            latest_core = fetch_latest_ha_core_version(timeout=min(timeout, 2.5))
            if latest_core and _version_tuple(latest_core) > _version_tuple(installed_version):
                pending_updates.insert(0, {
                    "entity_id": "update.home_assistant_core_update",
                    "title": "Home Assistant Core",
                    "installed_version": installed_version,
                    "latest_version": latest_core,
                })

        pending_updates = sort_pending_updates(pending_updates)

        facts = {
            "available": True,
            "version": cfg.get("version"),
            "state": cfg.get("state"),
            "components_count": len(cfg.get("components", [])),
            "repairs": repairs,
            "pending_updates": pending_updates,
            "notifications": notifications,
            "unavailable_count": len(unavailable_entities),
            "unavailable_entities": unavailable_entities[:30],
            "error_log_tail": error_lines,
        }
        return redact_data(facts)
    except Exception as exc:
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}
