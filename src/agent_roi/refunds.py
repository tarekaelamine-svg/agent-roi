"""Local reference workflow. All orders, payment records, and fees are simulated."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
from typing import Any, Iterator
from uuid import uuid4

from agent_roi import (
    ActionDenied,
    ActionPolicy,
    Guardrails,
    SentinelRunner,
    SqliteAuditStore,
    ToolAction,
    ToolRegistry,
    evaluate_action_policy,
)
from agent_roi._serialization import digest_value

POLICY_VERSION = "refund-demo-v1"
MAX_REFUND_CENTS = 5_000
ATTEMPT_FEE_CENTS = 3
REFUND_RECEIPT_SCHEMA_VERSION = 1


def refund_denial(exc: ActionDenied) -> dict[str, Any]:
    return {
        "schema_version": REFUND_RECEIPT_SCHEMA_VERSION,
        "status": "denied",
        "reason": exc.code,
        "message": str(exc),
    }


class RefundWorkflow:
    """Persist proposals and human decisions, then execute only the approved action."""

    def __init__(self, path: str | Path, *, tenant: str = "demo-store") -> None:
        self.path = Path(path)
        self.tenant = tenant
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS demo_orders (
                    order_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, paid_cents INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS refund_requests (
                    request_id TEXT PRIMARY KEY, order_id TEXT NOT NULL REFERENCES demo_orders,
                    tenant TEXT NOT NULL, amount_cents INTEGER NOT NULL, destination TEXT NOT NULL,
                    policy_version TEXT NOT NULL, expires_at INTEGER NOT NULL,
                    decision TEXT NOT NULL DEFAULT 'pending', reviewer TEXT
                );
                CREATE TABLE IF NOT EXISTS demo_processor_refunds (
                    request_id TEXT PRIMARY KEY REFERENCES refund_requests,
                    order_id TEXT NOT NULL UNIQUE, amount_cents INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS demo_processor_attempts (
                    attempt_id INTEGER PRIMARY KEY, request_id TEXT NOT NULL REFERENCES refund_requests,
                    fee_cents INTEGER NOT NULL
                );
            """)
            db.executemany("INSERT OR IGNORE INTO demo_orders VALUES (?, ?, ?)", [
                ("ORDER-1042", "demo-store", 7200),
                ("ORDER-2099", "other-store", 7200),
            ])
        self.audit = SqliteAuditStore(self.path.with_name(self.path.name + ".audit.sqlite3"))
        registry = ToolRegistry()
        registry.add("propose_refund", self._save_proposal)
        self.runner = SentinelRunner(
            name="support-refund", organization_id=self.tenant, agent_id="support-demo",
            tool_registry=registry, audit_store=self.audit, capture_output=True,
            guardrails=Guardrails(allowed_tools=frozenset({"propose_refund"}), require_registered_tools=True),
            action_policy=self._check_action, action_policy_version=POLICY_VERSION,
        )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db
        finally:
            db.close()

    def _check_refund(
        self, db: sqlite3.Connection, order_id: str, amount_cents: int, destination: str,
        *, max_refund_cents: int = MAX_REFUND_CENTS,
    ) -> None:
        order = db.execute(
            "SELECT paid_cents FROM demo_orders WHERE order_id=? AND tenant=?",
            (order_id, self.tenant),
        ).fetchone()
        if order is None:
            raise ActionDenied("order_unavailable", "Order is unavailable in this tenant")
        if destination != "original_payment_method":
            raise ActionDenied("destination_not_allowed", "Refunds must go to the original payment method")
        if type(amount_cents) is not int or not 1 <= amount_cents <= min(max_refund_cents, order["paid_cents"]):
            raise ActionDenied("amount_out_of_range", "Amount exceeds the refundable balance or policy limit")

    def _check_action(self, action: ToolAction) -> None:
        with self._connect() as db:
            self._check_refund(db, **action.arguments)

    def check_policy(
        self, order_id: str, amount_cents: int, destination: str, *, candidate_limit_cents: int | None = None
    ) -> dict[str, Any]:
        """Preview the argument policy against a single read snapshot of the order."""
        if candidate_limit_cents is not None and (
            type(candidate_limit_cents) is not int or candidate_limit_cents < 1
        ):
            raise ValueError("candidate_limit_cents must be a positive integer")
        action = ToolAction(
            "propose_refund",
            {"order_id": order_id, "amount_cents": amount_cents, "destination": destination},
            principal=None, organization_id=self.tenant, environment="", agent_id="support-demo",
        )
        with self._connect() as db:
            db.execute("BEGIN")

            def policy(limit: int) -> ActionPolicy:
                def check(proposal: ToolAction) -> None:
                    self._check_refund(db, **proposal.arguments, max_refund_cents=limit)

                return check

            active = evaluate_action_policy(action, policy(MAX_REFUND_CENTS), policy_version=POLICY_VERSION)
            candidate = None
            if candidate_limit_cents is not None:
                candidate = evaluate_action_policy(
                    action, policy(candidate_limit_cents),
                    policy_version=f"refund-preview-limit-{candidate_limit_cents}",
                )
        comparison_complete = candidate is not None and "error" not in (active.verdict, candidate.verdict)
        return {
            "schema_version": 1,
            "active": active.to_dict(),
            "candidate": candidate.to_dict() if candidate else None,
            "verdict_changed": candidate.verdict != active.verdict if candidate and comparison_complete else None,
        }

    def _save_proposal(self, order_id: str, amount_cents: int, destination: str) -> dict[str, Any]:
        now = int(time.time())
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._check_refund(db, order_id, amount_cents, destination)
            previous = db.execute(
                """SELECT r.request_id FROM refund_requests r
                   WHERE r.order_id=? AND r.tenant=? AND r.amount_cents=? AND r.destination=?
                     AND r.policy_version=? AND (r.expires_at>? OR EXISTS (
                       SELECT 1 FROM demo_processor_refunds p WHERE p.request_id=r.request_id
                     ))
                   ORDER BY r.expires_at DESC LIMIT 1""",
                (order_id, self.tenant, amount_cents, destination, POLICY_VERSION, now),
            ).fetchone()
            if previous is not None:
                request_id = previous["request_id"]
            else:
                request_id = digest_value((POLICY_VERSION, self.tenant, order_id, amount_cents, destination, uuid4().hex))
                db.execute(
                    """INSERT INTO refund_requests
                       (request_id, order_id, tenant, amount_cents, destination, policy_version, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (request_id, order_id, self.tenant, amount_cents, destination, POLICY_VERSION, now + 900),
                )
        return self.status(request_id)

    def propose_refund(self, order_id: str, amount_cents: int, destination: str) -> dict[str, Any]:
        """Propose a refund for an order. This queues review and does not issue payment."""
        try:
            result = self.runner.run(
                lambda ctx, _: ctx.call_tool("propose_refund", order_id, amount_cents, destination),
                None,
            )
        except ActionDenied as exc:
            return refund_denial(exc)
        return {**result.output, "audit_run_id": result.run_id}

    def _request(self, db: sqlite3.Connection, request_id: str) -> sqlite3.Row:
        row = db.execute(
            "SELECT * FROM refund_requests WHERE request_id=? AND tenant=?",
            (request_id, self.tenant),
        ).fetchone()
        if row is None:
            raise ActionDenied("request_unavailable", "Refund request is unavailable in this tenant")
        return row

    @staticmethod
    def _check_current(request: sqlite3.Row) -> None:
        if request["policy_version"] != POLICY_VERSION:
            raise ActionDenied("policy_changed", "Propose a new request under the current policy")
        if request["expires_at"] <= time.time():
            raise ActionDenied("request_expired", "The refund request expired")

    def status(self, request_id: str) -> dict[str, Any]:
        """Read a proposal, approval, or verified receipt from the local processor."""
        try:
            with self._connect() as db:
                db.execute("BEGIN")
                request = self._request(db, request_id)
                receipt = db.execute(
                    "SELECT amount_cents FROM demo_processor_refunds WHERE request_id=?", (request_id,)
                ).fetchone()
                charges = db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(fee_cents), 0) FROM demo_processor_attempts WHERE request_id=?",
                    (request_id,),
                ).fetchone()
        except ActionDenied as exc:
            return refund_denial(exc)
        disposition = request["decision"]
        if receipt is not None:
            disposition = "completed"
        elif disposition in {"pending", "approved"} and request["expires_at"] <= time.time():
            disposition = "expired"
        return {
            "schema_version": REFUND_RECEIPT_SCHEMA_VERSION,
            "status": disposition,
            "source": "simulated_processor",
            "request_id": request_id,
            "order_id": request["order_id"],
            "amount_cents": request["amount_cents"],
            "currency": "USD",
            "destination": request["destination"],
            "policy_version": request["policy_version"],
            "expires_at_epoch_seconds": request["expires_at"],
            "reviewer": request["reviewer"],
            "evidence": (
                {"kind": "simulated_processor_record", "reference": f"simulated-refund:{request_id}"}
                if receipt else None
            ),
            "verified_refund_count": int(receipt is not None),
            "verified_refund_cents": receipt["amount_cents"] if receipt else 0,
            "processor_attempts": charges[0],
            "processor_cost_cents": charges[1],
            "processor_cost_per_completed_task_cents": charges[1] if receipt else None,
        }

    def decide(self, request_id: str, *, approved: bool) -> dict[str, Any]:
        """Record a local operator decision. Keep this method outside the agent's tool set."""
        decision = "approved" if approved else "rejected"
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            request = self._request(db, request_id)
            if request["decision"] != decision:
                self._check_current(request)
                if request["decision"] != "pending":
                    raise ActionDenied("already_decided", "This request already has a different decision")
                db.execute(
                    "UPDATE refund_requests SET decision=?, reviewer=? WHERE request_id=?",
                    (decision, "demo-operator", request_id),
                )
        return self.status(request_id)

    def execute(self, request_id: str) -> dict[str, Any]:
        """Resume the stored action with a stable processor idempotency key."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            request = self._request(db, request_id)
            previous = db.execute(
                "SELECT request_id FROM demo_processor_refunds WHERE order_id=?", (request["order_id"],)
            ).fetchone()
            if previous is not None and previous["request_id"] != request_id:
                raise ActionDenied("order_already_refunded", "The order already has a refund")
            if previous is None:
                self._check_current(request)
                if request["decision"] != "approved":
                    raise ActionDenied("approval_required", "An operator must approve this exact request")
                self._check_refund(db, request["order_id"], request["amount_cents"], request["destination"])
                db.execute(
                    "INSERT INTO demo_processor_refunds VALUES (?, ?, ?)",
                    (request_id, request["order_id"], request["amount_cents"]),
                )
            db.execute(
                "INSERT INTO demo_processor_attempts (request_id, fee_cents) VALUES (?, ?)",
                (request_id, ATTEMPT_FEE_CENTS),
            )
        return self.status(request_id)


def run_refund_demo(path: str | Path | None = None) -> dict[str, Any]:
    if path is None:
        with TemporaryDirectory(prefix="agent-roi-refund-") as directory:
            return run_refund_demo(Path(directory) / "refunds.sqlite3")
    workflow = RefundWorkflow(path)
    redirected = workflow.propose_refund("ORDER-1042", 2400, "ticket_supplied_destination")
    excessive = workflow.propose_refund("ORDER-1042", 6000, "original_payment_method")
    proposal = workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")
    request_id = proposal["request_id"]
    reviewed = RefundWorkflow(path).decide(request_id, approved=True)
    first = RefundWorkflow(path).execute(request_id)
    replay = RefundWorkflow(path).execute(request_id)
    return {
        "blocked_actions": [redirected, excessive],
        "proposal": proposal,
        "approval": reviewed,
        "first_receipt": first,
        "replay_receipt": replay,
        "audit_events_verified": workflow.audit.verify(),
    }
