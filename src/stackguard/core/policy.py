from __future__ import annotations

from pathlib import Path
import yaml

from stackguard.core.models import ActionRequest, PolicyDecision, PolicyVerdict


class PolicyEngine:
    """Evaluates generic ActionRequest objects against declarative allow/approval/deny rules."""

    def __init__(
        self,
        allow_auto: list[str],
        require_approval: list[str],
        deny: list[str],
    ) -> None:
        self.allow_auto = set(allow_auto)
        self.require_approval = set(require_approval)
        self.deny = set(deny)

    @classmethod
    def from_yaml(cls, path: Path) -> PolicyEngine:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        policies = data.get("policies", {})
        return cls(
            allow_auto=policies.get("allow_auto", []),
            require_approval=policies.get("require_approval", []),
            deny=policies.get("deny", []),
        )

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        action = request.action_type
        if action in self.deny:
            return PolicyDecision(
                verdict=PolicyVerdict.DENY,
                reason=f"Action '{action}' is explicitly denied by policy.",
            )
        if action in self.require_approval:
            return PolicyDecision(
                verdict=PolicyVerdict.REQUIRE_APPROVAL,
                reason=f"Action '{action}' requires Human-in-the-Loop approval.",
            )
        if action in self.allow_auto and request.risk_tier == "low":
            return PolicyDecision(
                verdict=PolicyVerdict.ALLOW,
                reason=f"Low-risk action '{action}' is allowed automatically.",
            )
        if action in self.allow_auto:
            return PolicyDecision(
                verdict=PolicyVerdict.ALLOW,
                reason=f"Action '{action}' is allowed automatically.",
            )
        return PolicyDecision(
            verdict=PolicyVerdict.REQUIRE_APPROVAL,
            reason=f"Action '{action}' is not in allow_auto; defaulting to HITL approval.",
        )
