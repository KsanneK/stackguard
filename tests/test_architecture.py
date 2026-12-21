from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = REPO_ROOT / "src" / "stackguard" / "core"

FORBIDDEN_IMPORT_PREFIXES = (
    "stackguard.adapters",
    "stackguard.collectors",
    "httpx",
    "websockets",
    "subprocess",
    "shlex",
)

FORBIDDEN_TERMS_IN_CORE = (
    "home_assistant",
    "homeassistant",
    "ha_token",
    "ha_url",
    "unavailable_entities",
    "update_entities",
    "pending_updates",
    "restart_required",
    "marketplace",
    "docker_host",
    "docker compose",
    "docker restart",
    "ssh://",
    "192.168.",
    "rx6700",
    "jellyfin",
    "nextcloud",
    "adguard",
)


def test_core_has_no_adapter_or_infra_imports() -> None:
    core_files = sorted(CORE_DIR.rglob("*.py"))
    assert core_files, "Expected Python modules under src/stackguard/core/"

    violations: list[str] = []
    for path in core_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(REPO_ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith(FORBIDDEN_IMPORT_PREFIXES):
                        violations.append(f"{rel}:{node.lineno} imports '{alias.name}'")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith(FORBIDDEN_IMPORT_PREFIXES):
                    violations.append(f"{rel}:{node.lineno} imports from '{node.module}'")

    assert not violations, "Core architectural boundary violations:\n" + "\n".join(violations)


def test_core_has_no_service_specific_or_personal_terms() -> None:
    violations: list[str] = []
    for path in sorted(CORE_DIR.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT)
        lower_text = path.read_text(encoding="utf-8").lower()
        for term in FORBIDDEN_TERMS_IN_CORE:
            if term in lower_text:
                violations.append(f"{rel} contains forbidden term '{term}'")

    assert not violations, "Service-specific leakage detected in core/:\n" + "\n".join(violations)


def test_default_example_configs_are_generic() -> None:
    inv_example = (REPO_ROOT / "config" / "inventory.example.yaml").read_text(encoding="utf-8").lower()
    for term in ("home-assistant", "home_assistant", "jellyfin", "nextcloud", "adguard", "192.168.", "ssh://"):
        assert term not in inv_example, f"config/inventory.example.yaml must stay generic (found '{term}')"
