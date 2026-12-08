from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from inspect import iscoroutine
from types import MappingProxyType
from typing import Any, Callable, Literal, Mapping

from .guardrails import GuardrailViolation


class ActionDenied(GuardrailViolation):
    """A policy rejection with a stable machine-readable reason."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ToolAction:
    tool_name: str
    arguments: Mapping[str, Any]
    principal: Any
    organization_id: str
    environment: str
    agent_id: str


# A policy returns normally to allow the action, or raises ActionDenied.
ActionPolicy = Callable[[ToolAction], None]


def _apply_action_policy(action: ToolAction, policy: ActionPolicy) -> None:
    isolated = replace(action, arguments=MappingProxyType(deepcopy(dict(action.arguments))))
    outcome = policy(isolated)
    if outcome is not None:
        if iscoroutine(outcome):
            outcome.close()
        raise TypeError("An action policy must return None or raise ActionDenied")


@dataclass(frozen=True)
class ActionPolicyDecision:
    """Portable result of evaluating an argument policy without dispatching a tool."""

    policy_version: str
    verdict: Literal["allow", "deny", "error"]
    code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scope": "argument_policy",
            "policy_version": self.policy_version,
            "verdict": self.verdict,
            "code": self.code,
        }


def evaluate_action_policy(
    action: ToolAction, policy: ActionPolicy, *, policy_version: str
) -> ActionPolicyDecision:
    """Evaluate a trusted policy for preview or replay.

    The policy should be read-only. This evaluates its argument rules only.
    The runtime still performs its own checks at execution time.
    """
    if not policy_version.strip():
        raise ValueError("An action policy requires a version")
    try:
        _apply_action_policy(action, policy)
    except ActionDenied as exc:
        return ActionPolicyDecision(policy_version, "deny", exc.code)
    except Exception:
        return ActionPolicyDecision(policy_version, "error", "policy_evaluation_failed")
    return ActionPolicyDecision(policy_version, "allow")
