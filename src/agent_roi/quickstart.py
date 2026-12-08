"""Low-setup entry points for the offline refund simulator."""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

def _format_demo(result: dict[str, Any]) -> str:
    proposal = result["proposal"]
    receipt = result["replay_receipt"]
    approval = result["approval"]
    return "\n".join([
        "Agent-ROI demo (simulated refunds)",
        *(f"Blocked  {action['message']}" for action in result["blocked_actions"]),
        f"Pending  {proposal['order_id']} refund of ${proposal['amount_cents'] / 100:.2f} to original payment method",
        f"Approved by {approval['reviewer']} after reopening the database",
        f"Verified ${receipt['verified_refund_cents'] / 100:.2f} in the simulated processor",
        f"Replay   {receipt['processor_attempts']} attempts, {receipt['verified_refund_count']} refund",
        f"Cost     ${receipt['processor_cost_per_completed_task_cents'] / 100:.2f} in simulated fees per completed refund",
        f"Audit    {result['audit_events_verified']} proposal events verified",
    ])


def demo() -> str:
    """Run the offline simulator and return a short, readable summary."""
    from .refunds import run_refund_demo

    return _format_demo(run_refund_demo())


def preview_refund(
    amount_cents: int, *, candidate_limit_cents: int | None = None,
) -> dict[str, Any]:
    """Preview a refund on the demo order, using only an amount in integer cents."""
    from .refunds import RefundWorkflow

    with TemporaryDirectory(prefix="agent-roi-preview-") as directory:
        workflow = RefundWorkflow(Path(directory) / "refunds.sqlite3")
        return workflow.check_policy(
            "ORDER-1042", amount_cents, "original_payment_method",
            candidate_limit_cents=candidate_limit_cents,
        )
