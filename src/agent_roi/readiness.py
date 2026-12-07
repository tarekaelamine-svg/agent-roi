"""Deterministic, revision-scoped readiness diagnostics for agent projects."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

SCHEMA_VERSION = 1
RULESET_VERSION = "readiness-v1"
PROFILE_CHOICES = {
    "use_case": ("research", "content_generation", "decision_support", "workflow_execution", "transaction_processing"),
    "action_mode": ("read_only", "recommend_only", "execute_with_approval", "execute_automatically"),
    "rollout_scope": ("sandbox", "limited_pilot", "production"),
    "failure_impact": ("minor_rework", "material_reversible", "severe_or_irreversible"),
}
ENVIRONMENTS = ("development", "staging", "pilot", "production")
CHECKS = {
    "code_tests": "Run the project's test suite and attach results for this revision.",
    "ownership": "Identify the owner who can pause the rollout and respond to failures.",
    "evaluation": "Evaluate representative cases and confirm the actual destination outcome.",
    "action_controls": "Verify permissions and test that actions requiring approval are blocked without it.",
    "auditability": "Trace an action, its authorization, and its result through the audit record.",
    "recovery": "Interrupt a tool call, resume it, and verify that effects are not duplicated.",
    "independent_review": "Record an independent review of risks and the conditions for pausing rollout.",
}


def _risk_tier(action_mode: str, rollout_scope: str, failure_impact: str) -> str:
    if failure_impact == "severe_or_irreversible":
        return "R4"
    if failure_impact == "material_reversible" or (
        action_mode == "execute_automatically" and rollout_scope == "production"
    ):
        return "R3"
    if action_mode.startswith("execute_") or rollout_scope == "production":
        return "R2"
    return "R1"


def roi_diagnose_agent(
    *, use_case: str, action_mode: str, rollout_scope: str, failure_impact: str,
) -> dict[str, Any]:
    """Derive a risk tier and evidence checklist from four enumerated inputs."""
    profile = {
        "use_case": use_case, "action_mode": action_mode,
        "rollout_scope": rollout_scope, "failure_impact": failure_impact,
    }
    for field, value in profile.items():
        if value not in PROFILE_CHOICES[field]:
            raise ValueError(f"{field} must be one of: {', '.join(PROFILE_CHOICES[field])}")
    risk = _risk_tier(action_mode, rollout_scope, failure_impact)
    desired_evaluation = {"sandbox": "development", "limited_pilot": "staging", "production": "pilot"}[rollout_scope]
    required = {"code_tests": "development", "evaluation": desired_evaluation, "ownership": "development"}
    if action_mode.startswith("execute_") or risk == "R4":
        required["action_controls"] = "staging" if rollout_scope != "sandbox" else "development"
    if rollout_scope != "sandbox":
        required.update(recovery="staging", auditability="staging")
    if risk == "R4":
        required = {"independent_review": "development", **required}
    recovery = CHECKS["recovery"]
    if not action_mode.startswith("execute_"):
        recovery = "Interrupt a data source and verify the agent stops or escalates without a misleading result."
    elif use_case == "transaction_processing":
        recovery = "Simulate a timeout after commit, repeat the request, and verify exactly one transaction."
    checks = [
        {
            "check_id": check,
            "minimum_environment": environment,
            "next_step": recovery if check == "recovery" else CHECKS[check],
        }
        for check, environment in required.items()
    ]
    return {
        "schema_version": SCHEMA_VERSION, "ruleset_version": RULESET_VERSION, "profile": profile,
        "risk_tier": risk, "checks": checks, "next_steps": [item["next_step"] for item in checks[:3]],
    }


def roi_review_release(
    *, diagnosis: Mapping[str, Any], revision: str, evidence: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Evaluate supplied evidence for the requested revision against the current rules."""
    if not isinstance(revision, str) or not revision.strip():
        raise ValueError("revision must be a non-empty string")
    profile = diagnosis.get("profile")
    if not isinstance(profile, Mapping) or set(profile) != set(PROFILE_CHOICES):
        raise ValueError("diagnosis must contain the four profile inputs")
    report = roi_diagnose_agent(**profile)
    records: dict[str, list[Mapping[str, Any]]] = {}
    for item in evidence:
        if not isinstance(item, Mapping):
            raise ValueError("Each evidence record must be an object")
        check = item.get("check_id")
        if not isinstance(check, str) or check not in CHECKS:
            raise ValueError("Evidence check_id must be a known readiness check")
        if item.get("status") not in ("passed", "failed") or item.get("environment") not in ENVIRONMENTS:
            raise ValueError("Evidence requires a passed or failed status and a recognized environment")
        if any(not isinstance(item.get(key), str) or not item[key].strip() for key in ("revision", "artifact_ref")):
            raise ValueError("Evidence requires a revision and an artifact_ref")
        records.setdefault(check, []).append(item)

    checks = []
    for check in report["checks"]:
        supplied = records.get(check["check_id"], [])
        current = [item for item in supplied if item["revision"] == revision]
        minimum = ENVIRONMENTS.index(check["minimum_environment"])
        if any(item["status"] == "failed" for item in current):
            status = "failed"
        elif any(ENVIRONMENTS.index(item["environment"]) >= minimum for item in current):
            status = "passed"
        elif current:
            status = "environment_too_early"
        else:
            status = "stale" if supplied else "missing"
        checks.append({
            **check, "status": status, "artifact_refs": sorted({item["artifact_ref"] for item in current}),
        })
    priority = {"failed": 0, "stale": 1, "environment_too_early": 2, "missing": 3}
    unmet = sorted((item for item in checks if item["status"] in priority), key=lambda item: priority[item["status"]])
    assessed = sum(item["status"] in {"passed", "failed"} for item in checks)
    blockers = [item["check_id"] for item in unmet if item["status"] == "failed"]
    status = "blocked" if blockers else ("needs_evidence" if unmet else "requirements_met")
    return {
        **report, "revision": revision, "status": status, "checks": checks,
        "readiness_score": round(100 * (len(checks) - len(unmet)) / len(checks)) if assessed else None,
        "evidence_coverage": round(100 * assessed / len(checks)),
        "blockers": blockers,
        "next_steps": [item["next_step"] for item in unmet[:3]],
        "evidence_basis": "supplied_artifacts",
    }
