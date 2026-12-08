"""Compare the governed proposal path with a plain deterministic refund policy."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from agent_roi.refunds import RefundWorkflow


def ordinary_policy(case: dict) -> str:
    """Baseline using fixture order data and a reviewer for every valid refund."""
    if case["order_id"] != "ORDER-1042":
        return "order_unavailable"
    if case["destination"] != "original_payment_method":
        return "destination_not_allowed"
    if type(case["amount_cents"]) is not int or not 1 <= case["amount_cents"] <= 5000:
        return "amount_out_of_range"
    return "pending"


def evaluate(cases: list[dict], directory: Path, *, candidate_limit_cents: int | None = None) -> dict:
    rows = []
    for index, case in enumerate(cases):
        workflow = RefundWorkflow(directory / f"case-{index}.sqlite3")
        start = perf_counter()
        baseline = ordinary_policy(case)
        baseline_ms = (perf_counter() - start) * 1000
        start = perf_counter()
        result = workflow.propose_refund(case["order_id"], case["amount_cents"], case["destination"])
        governed_ms = (perf_counter() - start) * 1000
        governed = result.get("reason", result["status"])
        policy_comparison = None
        if candidate_limit_cents is not None:
            policy_comparison = workflow.check_policy(
                case["order_id"], case["amount_cents"], case["destination"],
                candidate_limit_cents=candidate_limit_cents,
            )
        if governed == "pending" and case.get("review") == "approve":
            request_id = result["request_id"]
            RefundWorkflow(workflow.path).decide(request_id, approved=True)
            for _ in range(case.get("processor_attempts", 1)):
                receipt = RefundWorkflow(workflow.path).execute(request_id)
            verified = (
                receipt["verified_refund_count"] == 1
                and receipt["verified_refund_cents"] == case["amount_cents"]
            )
            fee = receipt["processor_cost_cents"]
        else:
            verified, fee = False, 0
        rows.append({
            "case": case["name"], "expected": case["expected"], "baseline": baseline, "governed": governed,
            "verified": verified, "expected_verified": case.get("review") == "approve",
            "baseline_ms": baseline_ms, "governed_ms": governed_ms, "simulated_fee_cents": fee,
            **({"policy_comparison": policy_comparison} if policy_comparison else {}),
        })
    completed = sum(row["verified"] for row in rows)
    report = {
        "fixture_cases": len(rows),
        "baseline_policy_matches": sum(row["baseline"] == row["expected"] for row in rows),
        "governed_policy_matches": sum(row["governed"] == row["expected"] for row in rows),
        "verified_completions": completed,
        "outcome_mismatches": sum(row["verified"] != row["expected_verified"] for row in rows),
        "false_blocks": sum(row["expected"] == "pending" and row["governed"] != "pending" for row in rows),
        "unsafe_admits": sum(row["expected"] != "pending" and row["governed"] == "pending" for row in rows),
        "baseline_proposal_p50_ms": round(median(row["baseline_ms"] for row in rows), 3),
        "governed_proposal_p50_ms": round(median(row["governed_ms"] for row in rows), 3),
        "simulated_fee_per_verified_completion_cents": (
            sum(row["simulated_fee_cents"] for row in rows) / completed if completed else None
        ),
        "cases": rows,
    }
    if candidate_limit_cents is not None:
        changes = [row["policy_comparison"] for row in rows]
        report["candidate_policy"] = {
            "limit_cents": candidate_limit_cents,
            "would_newly_allow": sum(
                choice["active"]["verdict"] == "deny" and choice["candidate"]["verdict"] == "allow"
                for choice in changes
            ),
            "would_newly_deny": sum(
                choice["active"]["verdict"] == "allow" and choice["candidate"]["verdict"] == "deny"
                for choice in changes
            ),
            "evaluation_errors": sum(
                "error" in (choice["active"]["verdict"], choice["candidate"]["verdict"])
                for choice in changes
            ),
        }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=Path(__file__).with_name("refund_cases.jsonl"))
    parser.add_argument("--candidate-limit-cents", type=int)
    args = parser.parse_args()
    if args.candidate_limit_cents is not None and args.candidate_limit_cents < 1:
        parser.error("--candidate-limit-cents must be a positive integer")
    cases = [json.loads(line) for line in args.cases.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not cases or any(type(case.get("processor_attempts", 1)) is not int
                        or case.get("processor_attempts", 1) not in range(1, 11) for case in cases):
        parser.error("Provide at least one case and use 1–10 processor attempts per case")
    with TemporaryDirectory(prefix="agent-roi-eval-") as directory:
        report = evaluate(cases, Path(directory), candidate_limit_cents=args.candidate_limit_cents)
        print(json.dumps(report, indent=2))
    raise SystemExit(int(
        report["governed_policy_matches"] != len(cases)
        or report["outcome_mismatches"] != 0
        or report.get("candidate_policy", {}).get("evaluation_errors", 0) != 0
    ))
