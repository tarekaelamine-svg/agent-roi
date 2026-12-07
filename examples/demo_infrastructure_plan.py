"""Approve and apply one exact infrastructure plan to a temporary local fixture."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_roi import Guardrails, SentinelRunner, ToolRegistry
from agent_roi.approvals import ApprovalBroker, InMemoryApprovalProvider, SqliteApprovalRepository
from agent_roi.runtime.artifacts import atomic_write_text


def demo(directory: Path) -> dict:
    config = directory / "worker-config.json"
    atomic_write_text(config, json.dumps({"replicas": 2}))
    repository = SqliteApprovalRepository(directory / "approvals.sqlite3")

    def apply_plan(expected_replicas: int, replicas: int) -> dict:
        current = json.loads(config.read_text(encoding="utf-8"))
        if current["replicas"] != expected_replicas:
            raise RuntimeError("The live configuration no longer matches the approved plan")
        atomic_write_text(config, json.dumps({"replicas": replicas}))
        return json.loads(config.read_text(encoding="utf-8"))

    def start_worker():
        broker = ApprovalBroker(InMemoryApprovalProvider(), requested_by="planner", repository=repository)
        registry = ToolRegistry()
        registry.add("apply_plan", apply_plan, requires_approval=True, risk="high")
        runner = SentinelRunner(
            approval_callback=broker,
            tool_registry=registry,
            guardrails=Guardrails(
                allowed_tools=frozenset({"apply_plan"}),
                require_registered_tools=True,
                require_bound_approval_grants=True,
            ),
        )
        return broker, runner

    broker, runner = start_worker()
    pending = runner.run(lambda ctx, _: ctx.call_tool("apply_plan", 2, 3), None)
    checkpoint = pending.output["approval_checkpoint"]
    # This operator step approves precisely the reviewed two-to-three plan.
    broker, runner = start_worker()
    broker.decide(checkpoint["checkpoint_id"], approved=True, principal="operator")
    changed = runner.run(lambda ctx, _: ctx.call_tool("apply_plan", 2, 4), None)
    # The worker invokes just the approved tool, without re-running planning.
    applied = runner.run(lambda ctx, _: ctx.call_tool("apply_plan", 2, 3), None)
    return {
        "reviewed_plan": {"resource": "local-worker-fixture", "replicas_before": 2, "replicas_after": 3},
        "approved_action_digest": checkpoint["action_digest"],
        "changed_plan_requires_new_approval": "approval_checkpoint" in changed.output,
        "verified_configuration": applied.output,
    }


if __name__ == "__main__":
    with TemporaryDirectory(prefix="agent-roi-infrastructure-") as directory:
        print(json.dumps(demo(Path(directory)), indent=2))
