from __future__ import annotations

import argparse
import json
from pathlib import Path

from agent_roi import ActionDenied
from agent_roi.quickstart import _format_demo
from agent_roi.refunds import RefundWorkflow, refund_denial, run_refund_demo


def demo(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-roi demo")
    parser.add_argument("--db", type=Path, help="Optional path for a fresh demo database")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of the terminal summary")
    args = parser.parse_args(argv)
    if args.db is not None:
        args.db.parent.mkdir(parents=True, exist_ok=True)
        try:
            args.db.touch(exist_ok=False)
        except FileExistsError:
            parser.error("--db must point to a fresh database")
    result = run_refund_demo(args.db)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(_format_demo(result))
    return 0


def command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="agent-roi refund", description="Operate the local refund simulator (JSON output)")
    parser.add_argument("--db", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("propose", "check"):
        proposal = actions.add_parser(action)
        proposal.add_argument("order_id")
        proposal.add_argument("amount_cents", type=int)
        proposal.add_argument("--destination", default="original_payment_method")
        if action == "check":
            proposal.add_argument("--candidate-limit-cents", type=int)
    for action in ("status", "approve", "reject", "execute"):
        actions.add_parser(action).add_argument("request_id")
    args = parser.parse_args(argv)
    if args.action == "check" and args.candidate_limit_cents is not None and args.candidate_limit_cents < 1:
        parser.error("--candidate-limit-cents must be a positive integer")
    workflow = RefundWorkflow(args.db)
    try:
        if args.action == "propose":
            result = workflow.propose_refund(args.order_id, args.amount_cents, args.destination)
        elif args.action == "check":
            result = workflow.check_policy(
                args.order_id, args.amount_cents, args.destination,
                candidate_limit_cents=args.candidate_limit_cents,
            )
        elif args.action == "status":
            result = workflow.status(args.request_id)
        elif args.action == "execute":
            result = workflow.execute(args.request_id)
        else:
            result = workflow.decide(args.request_id, approved=args.action == "approve")
    except ActionDenied as exc:
        result = refund_denial(exc)
    print(json.dumps(result, allow_nan=False))
    return 2 if result.get("status") == "denied" else 0
