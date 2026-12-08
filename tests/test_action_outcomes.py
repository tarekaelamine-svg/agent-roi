from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from importlib.resources import files
from importlib.util import find_spec
import io
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Annotated, Any, Literal, Optional, get_type_hints
import unittest
from unittest.mock import patch
from urllib.request import Request
from uuid import uuid4

from agent_roi import Guardrails, GuardrailViolation, SentinelRunner, ToolAction, ToolRegistry
from agent_roi import evaluate_action_policy
from agent_roi.adapters.http import _RejectRedirects
from agent_roi.adapters.openai import OpenAIAgentsAdapter
from agent_roi.cli.sentinel import main
from agent_roi.refunds import RefundWorkflow
from agent_roi.roi.ledger import RealizedROILedger
from agent_roi.runtime import RetryPolicy


class ActionOutcomes(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory(prefix="agent-roi-test-")
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "refunds.sqlite3"

    def test_controlled_http_rejects_redirect_without_opening_it(self) -> None:
        body = io.BytesIO()
        request = Request("https://fixture.example/ok")
        with self.assertRaises(PermissionError):
            _RejectRedirects().redirect_request(request, body, 302, "Found", {}, "https://fixture.example/other")
        self.assertTrue(body.closed)

    def check_retry_budget(self, *, use_async: bool = False) -> None:
        attempts = []

        def unavailable():
            attempts.append(1)
            raise TimeoutError("provider unavailable")

        async def async_unavailable():
            unavailable()

        registry = ToolRegistry()
        registry.add("read", async_unavailable if use_async else unavailable, default_cost_usd=0.2,
                     retry_policy=RetryPolicy(max_attempts=3, initial_backoff_seconds=0))
        runner = SentinelRunner(tool_registry=registry, guardrails=Guardrails(max_cost_usd=0.4))

        async def agent(ctx, _):
            await ctx.acall_tool("read")

        with self.assertRaisesRegex(GuardrailViolation, "Max cost exceeded"):
            if use_async:
                asyncio.run(runner.arun(agent, None))
            else:
                runner.run(lambda ctx, _: ctx.call_tool("read"), None)
        self.assertEqual(len(attempts), 2)

    def test_sync_retries_stop_before_attempt_exceeds_budget(self) -> None:
        self.check_retry_budget()

    def test_async_retries_stop_before_attempt_exceeds_budget(self) -> None:
        self.check_retry_budget(use_async=True)

    def test_structured_annotations_in_tool_schema(self) -> None:
        def typed(
            tags: list[str],
            options: dict[str, int],
            enabled: bool | None = None,
            mode: Literal["preview", "apply"] = "preview",
            aliases: frozenset[str] = frozenset(),
            pair: tuple[str, int] = ("default", 0),
            metadata: Annotated[Any, "provider data"] = None,
            extra: Optional[Any] = None,
        ):
            return tags

        registry = ToolRegistry()
        registry.add("typed", typed)
        props = OpenAIAgentsAdapter(registry).tool_definitions()[0]["function"]["parameters"]["properties"]
        self.assertEqual(props["tags"], {"type": "array", "items": {"type": "string"}})
        self.assertEqual(props["options"], {"type": "object", "additionalProperties": {"type": "integer"}})
        self.assertEqual(props["enabled"], {"anyOf": [{"type": "boolean"}, {"type": "null"}]})
        self.assertEqual(props["mode"]["enum"], ["preview", "apply"])
        self.assertTrue(props["aliases"]["uniqueItems"])
        self.assertEqual(props["pair"]["prefixItems"], [{"type": "string"}, {"type": "integer"}])
        self.assertEqual(props["metadata"], {})
        self.assertEqual(props["extra"], {})

    def test_sqlite_portfolio_totals_span_pages_and_separate_periods(self) -> None:
        self.check_portfolio(RealizedROILedger(self.db), 101)

    def check_portfolio(self, ledger, count: int) -> None:
        organization = uuid4().hex
        defaults = dict(organization_id=organization, agent_id="test", business_unit="support",
                        business_owner="owner", title="Fixture", value_type="productivity",
                        baseline_usd=2, forecast_value_usd=1, confidence=1, created_by="test")
        for index in range(count):
            ledger.create_opportunity(**defaults, value_period="one_time", source_key=str(index))
        total = ledger.portfolio_summary(organization_id=organization)
        self.assertEqual(total["opportunity_count"], count)
        self.assertEqual(total["forecast_value_usd"], count)
        ledger.create_opportunity(**defaults, value_period="monthly", source_key="monthly")
        total = ledger.portfolio_summary(organization_id=organization)
        self.assertIsNone(total["forecast_value_usd"])
        self.assertEqual(total["estimates_by_value_period"]["one_time"]["forecast_value_usd"], count)
        self.assertEqual(total["estimates_by_value_period"]["monthly"]["forecast_value_usd"], 1)

    @unittest.skipUnless(os.environ.get("AGENT_ROI_TEST_POSTGRES_DSN"), "live PostgreSQL test DSN not configured")
    def test_postgres_portfolio_totals_span_pages(self) -> None:
        from agent_roi.roi.postgres import PostgresROILedger

        self.check_portfolio(PostgresROILedger(os.environ["AGENT_ROI_TEST_POSTGRES_DSN"]), 501)

    def cli(self, *args: str, expected_code: int = 0) -> dict:
        src = str(Path(__file__).resolve().parents[1] / "src")
        result = subprocess.run(
            [sys.executable, "-B", "-m", "agent_roi.cli.sentinel", "refund", "--db", str(self.db), *args],
            env={**os.environ, "PYTHONPATH": src}, text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return json.loads(result.stdout)

    def test_approval_and_replay_work_across_processes(self) -> None:
        blocked = self.cli("propose", "ORDER-1042", "2400", "--destination", "ticket_supplied_destination",
                           expected_code=2)
        self.assertEqual(blocked["reason"], "destination_not_allowed")
        proposal = self.cli("propose", "ORDER-1042", "2400")
        request_id = proposal["request_id"]
        self.assertEqual(self.cli("execute", request_id, expected_code=2)["reason"], "approval_required")
        self.cli("approve", request_id)
        altered = self.cli("propose", "ORDER-1042", "2401")
        self.assertEqual(altered["status"], "pending")
        self.assertNotEqual(altered["request_id"], request_id)
        self.assertEqual(self.cli("execute", altered["request_id"], expected_code=2)["reason"], "approval_required")
        self.cli("execute", request_id)
        receipt = self.cli("execute", request_id)
        self.assertEqual((receipt["verified_refund_count"], receipt["verified_refund_cents"]), (1, 2400))
        self.assertEqual((receipt["processor_attempts"], receipt["processor_cost_cents"]), (2, 6))
        self.assertEqual(self.cli("status", request_id), receipt)
        self.cli("approve", altered["request_id"])
        self.assertEqual(self.cli("execute", altered["request_id"], expected_code=2)["reason"],
                         "order_already_refunded")

    def test_rejection_and_tenant_scope(self) -> None:
        workflow = RefundWorkflow(self.db)
        proposal = workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")
        request_id = proposal["request_id"]
        other = RefundWorkflow(self.db, tenant="other-store")
        self.assertEqual(other.status(request_id)["reason"], "request_unavailable")
        self.assertEqual(self.cli("reject", request_id)["status"], "rejected")
        self.assertEqual(self.cli("approve", request_id, expected_code=2)["reason"], "already_decided")
        self.assertEqual(self.cli("execute", request_id, expected_code=2)["reason"], "approval_required")

    def test_candidate_policy_comparison_leaves_the_active_policy_and_queue_unchanged(self) -> None:
        workflow = RefundWorkflow(self.db)
        tighter = self.cli("check", "ORDER-1042", "2400", "--candidate-limit-cents", "2000")
        self.assertEqual(tighter["active"]["verdict"], "allow")
        self.assertEqual(tighter["candidate"]["code"], "amount_out_of_range")
        self.assertTrue(tighter["verdict_changed"])
        wider = self.cli("check", "ORDER-1042", "6000", "--candidate-limit-cents", "7000")
        self.assertEqual(wider["active"]["verdict"], "deny")
        self.assertEqual(wider["candidate"]["verdict"], "allow")
        unsafe_destination = self.cli(
            "check", "ORDER-1042", "2400", "--destination", "other",
            "--candidate-limit-cents", "7000",
        )
        self.assertEqual(unsafe_destination["candidate"]["code"], "destination_not_allowed")
        self.assertFalse(unsafe_destination["verdict_changed"])
        preview = workflow.check_policy("ORDER-2099", 2400, "original_payment_method")
        self.assertEqual(preview["active"]["code"], "order_unavailable")
        self.assertIsNone(preview["candidate"])
        self.assertIsNone(preview["verdict_changed"])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM refund_requests").fetchone()[0], 0)
        blocked = self.cli("propose", "ORDER-1042", "6000", expected_code=2)
        self.assertEqual(blocked["reason"], "amount_out_of_range")
        self.assertEqual(workflow.audit.verify(), 4)

    def test_preview_error_is_inconclusive_and_does_not_expose_exception_details(self) -> None:
        action = ToolAction("propose", {"tags": ["original"]}, None, "tenant", "test", "agent")

        def dependency_down(proposal):
            proposal.arguments["tags"].append("local scratch")
            raise RuntimeError("internal provider error detail")

        result = evaluate_action_policy(action, dependency_down, policy_version="candidate-v2").to_dict()
        self.assertEqual(result["verdict"], "error")
        self.assertEqual(result["code"], "policy_evaluation_failed")
        self.assertNotIn("internal provider error detail", json.dumps(result))
        self.assertEqual(action.arguments["tags"], ["original"])
        with self.assertRaisesRegex(ValueError, "requires a version"):
            evaluate_action_policy(action, dependency_down, policy_version=" ")

    def test_invalid_policy_callbacks_cannot_allow_execution(self) -> None:
        calls = []

        async def async_policy(action):
            return None

        for policy in (async_policy, lambda action: False):
            with self.subTest(policy=policy):
                registry = ToolRegistry()
                registry.add("change", lambda: calls.append("dispatched"))
                runner = SentinelRunner(tool_registry=registry, action_policy=policy, action_policy_version="v1")
                with self.assertRaisesRegex(TypeError, "must return None"):
                    runner.run(lambda ctx, _: ctx.call_tool("change"), None)
                action = ToolAction("change", {}, None, "tenant", "test", "agent")
                self.assertEqual(evaluate_action_policy(action, policy, policy_version="v1").verdict, "error")
        self.assertEqual(calls, [])

    def test_bad_arguments_are_denied_before_the_policy_or_handler_runs(self) -> None:
        from agent_roi import ActionDenied

        calls = []

        def change(amount: int) -> None:
            calls.append(amount)

        registry = ToolRegistry()
        registry.add("change", change)
        runner = SentinelRunner(
            tool_registry=registry, action_policy=lambda action: calls.append(action),
            action_policy_version="v1",
        )
        with self.assertRaises(ActionDenied) as exc:
            runner.run(lambda ctx, _: ctx.call_tool("change", typo=12), None)
        self.assertEqual(exc.exception.code, "invalid_arguments")
        self.assertEqual(calls, [])
    def test_preview_rejects_an_invalid_candidate_limit(self) -> None:
        workflow = RefundWorkflow(self.db)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            workflow.check_policy("ORDER-1042", 2400, "original_payment_method", candidate_limit_cents=0)
        with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as exc:
            main(["refund", "--db", str(self.db), "check", "ORDER-1042", "2400", "--candidate-limit-cents", "-1"])
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("must be a positive integer", errors.getvalue())

    def test_demo_outputs_versioned_receipts_that_survive_replay(self) -> None:
        from jsonschema import Draft202012Validator

        path = files("agent_roi").joinpath("schemas").joinpath("refund-receipt-v1.json")
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["demo", "--db", str(self.db), "--json"]), 0)
        demo = json.loads(output.getvalue())
        receipts = [demo["proposal"], demo["approval"], demo["first_receipt"], demo["replay_receipt"]]
        for result in [*demo["blocked_actions"], *receipts]:
            validator.validate(result)
        self.assertIsNone(receipts[0]["evidence"])
        self.assertEqual(receipts[2]["evidence"], receipts[3]["evidence"])
        self.assertEqual(receipts[2]["request_id"], receipts[3]["request_id"])
        self.assertEqual(receipts[3]["verified_refund_count"], 1)
        self.assertEqual(receipts[3]["processor_cost_cents"], 6)
        with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as exc:
            main(["refund-demo", "--db", str(self.db)])
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("fresh database", errors.getvalue())
        self.assertEqual(RefundWorkflow(self.db).status(receipts[3]["request_id"]), receipts[3])

    def test_terminal_demo_reports_the_verified_refund_and_cost(self) -> None:
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["refund-demo"]), 0)
        self.assertIn("Verified $24.00", output.getvalue())
        self.assertIn("$0.06", output.getvalue())

    def test_quickstart_is_callable_from_a_base_import(self) -> None:
        from agent_roi import demo, preview_refund

        self.assertIn("Agent-ROI demo (simulated refunds)", demo())
        blocked = preview_refund(6000)
        self.assertEqual(blocked["active"]["code"], "amount_out_of_range")
        self.assertIsNone(blocked["candidate"])
        comparison = preview_refund(2400, candidate_limit_cents=2000)
        self.assertEqual(comparison["active"]["verdict"], "allow")
        self.assertEqual(comparison["candidate"]["verdict"], "deny")

    def test_module_entry_runs_the_demo_by_default_and_forwards_arguments(self) -> None:
        for arguments in ([], ["demo", "--json"]):
            with self.subTest(arguments=arguments):
                with patch.object(sys, "argv", ["agent_roi", *arguments]), redirect_stdout(io.StringIO()) as output:
                    with self.assertRaises(SystemExit) as exc:
                        runpy.run_module("agent_roi", run_name="__main__")
                self.assertEqual(exc.exception.code, 0)
                if arguments:
                    self.assertEqual(json.loads(output.getvalue())["replay_receipt"]["verified_refund_count"], 1)
                else:
                    self.assertIn("Replay   2 attempts, 1 refund", output.getvalue())

    def test_completed_receipt_without_evidence_fails_validation(self) -> None:
        from jsonschema import Draft202012Validator

        path = files("agent_roi").joinpath("schemas").joinpath("refund-receipt-v1.json")
        validator = Draft202012Validator(json.loads(path.read_text(encoding="utf-8")))
        workflow = RefundWorkflow(self.db)
        request_id = workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")["request_id"]
        workflow.decide(request_id, approved=True)
        receipt = workflow.execute(request_id)
        self.assertFalse(validator.is_valid({**receipt, "evidence": None}))

    def test_stale_policy_approval_requires_a_new_proposal(self) -> None:
        workflow = RefundWorkflow(self.db)
        proposal = workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")
        request_id = proposal["request_id"]
        workflow.decide(request_id, approved=True)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE refund_requests SET policy_version='old' WHERE request_id=?", (request_id,))
        self.assertEqual(self.cli("execute", request_id, expected_code=2)["reason"], "policy_changed")
        self.assertEqual(workflow.status(request_id)["verified_refund_count"], 0)

    def test_tool_adapters_only_register_proposal_and_status(self) -> None:
        from pydantic import TypeAdapter, ValidationError
        from agent_roi.adapters.refunds import langgraph_tools, openai_agents_tools
        from agent_roi.cli import mcp

        exported = {}

        def register(fn, *, name=None, name_override=None):
            exported[name or name_override or fn.__name__] = fn
            return fn

        class FakeMCP:
            def __init__(self, _name):
                pass

            def tool(self, *, name=None):
                def register_fn(fn):
                    return register(fn, name=name)

                return register_fn

            def run(self, *, transport):
                transports.append(transport)

        transports = []
        adapters = {
            "agents": SimpleNamespace(function_tool=register),
            "langchain_core.tools": SimpleNamespace(StructuredTool=SimpleNamespace(from_function=register)),
            "mcp.server.fastmcp": SimpleNamespace(FastMCP=FakeMCP),
        }
        workflow = RefundWorkflow(self.db)
        with patch.dict(sys.modules, adapters):
            for start in (lambda: openai_agents_tools(workflow), lambda: langgraph_tools(workflow),
                          lambda: mcp.main(["--db", str(self.db)])):
                exported.clear()
                start()
                self.assertEqual(set(exported), {"propose_refund", "refund_status"})
                propose = exported["propose_refund"]
                amount_type = get_type_hints(propose, include_extras=True)["amount_cents"]
                with self.assertRaises(ValidationError):
                    TypeAdapter(amount_type).validate_python(True)
                proposal = propose("ORDER-1042", 2400, "original_payment_method")
                self.assertEqual(exported["refund_status"](proposal["request_id"])["status"], "pending")
        self.assertEqual(transports, ["stdio"])

    def test_mcp_cli_points_to_the_optional_extra_when_the_sdk_is_missing(self) -> None:
        from agent_roi.cli import mcp

        with patch.object(mcp, "create_server", side_effect=ModuleNotFoundError(name="mcp")):
            with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as exc:
                mcp.main(["--db", str(self.db)])
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("agent-roi[mcp]", errors.getvalue())
        with patch.object(mcp, "create_server", side_effect=ModuleNotFoundError(name="unrelated")):
            with self.assertRaises(ModuleNotFoundError):
                mcp.main(["--db", str(self.db)])

    def test_concurrent_proposals_and_processor_attempts(self) -> None:
        workflow = RefundWorkflow(self.db)
        with ThreadPoolExecutor(max_workers=4) as executor:
            ids = set(executor.map(
                lambda _: workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")["request_id"],
                range(4),
            ))
            self.assertEqual(len(ids), 1)
            request_id = ids.pop()
            workflow.decide(request_id, approved=True)
            receipts = list(executor.map(workflow.execute, [request_id] * 4))
        self.assertTrue(all(receipt["verified_refund_count"] == 1 for receipt in receipts))
        self.assertEqual(workflow.status(request_id)["processor_attempts"], 4)

    def test_expired_approval_cannot_execute_and_can_be_reproposed(self) -> None:
        workflow = RefundWorkflow(self.db)
        old = workflow.propose_refund("ORDER-1042", 2400, "original_payment_method")["request_id"]
        workflow.decide(old, approved=True)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE refund_requests SET expires_at=0 WHERE request_id=?", (old,))
        self.assertEqual(self.cli("status", old)["status"], "expired")
        self.assertEqual(self.cli("execute", old, expected_code=2)["reason"], "request_expired")
        new = self.cli("propose", "ORDER-1042", "2400")
        self.assertNotEqual(new["request_id"], old)
        self.assertEqual(new["status"], "pending")

    @unittest.skipUnless(find_spec("agents"), "OpenAI Agents SDK not installed")
    def test_native_openai_tool_invocation(self) -> None:
        from agents.tool_context import ToolContext
        from agent_roi.adapters.refunds import openai_agents_tools

        tool, status = openai_agents_tools(RefundWorkflow(self.db))
        self.assertEqual((tool.name, status.name), ("propose_refund", "refund_status"))
        raw = json.dumps(dict(order_id="ORDER-1042", amount_cents=2400, destination="original_payment_method"))
        ctx = ToolContext(context=None, tool_name=tool.name, tool_call_id="test", tool_arguments=raw)
        result = asyncio.run(tool.on_invoke_tool(ctx, raw))
        self.assertEqual(result["status"], "pending")

    @unittest.skipUnless(find_spec("langgraph"), "LangGraph not installed")
    def test_native_langgraph_tool_node(self) -> None:
        from langchain_core.messages import AIMessage
        from langgraph.prebuilt import ToolNode
        from langgraph.graph import END, START, MessagesState, StateGraph
        from agent_roi.adapters.refunds import langgraph_tools

        graph = StateGraph(MessagesState)
        graph.add_node("tools", ToolNode(langgraph_tools(RefundWorkflow(self.db))))
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        result = graph.compile().invoke({"messages": [AIMessage(content="", tool_calls=[{
            "id": "test", "name": "propose_refund",
            "args": {"order_id": "ORDER-1042", "amount_cents": 2400, "destination": "anywhere_else"},
        }])]})
        self.assertEqual(json.loads(result["messages"][-1].content)["reason"], "destination_not_allowed")

    @unittest.skipUnless(find_spec("mcp"), "MCP SDK not installed")
    def test_mcp_stdio_tool_round_trip(self) -> None:
        from anyio import fail_after
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def run() -> None:
            src = str(Path(__file__).resolve().parents[1] / "src")
            params = StdioServerParameters(
                command=sys.executable, args=["-B", "-m", "agent_roi.cli.mcp", "--db", str(self.db)],
                env={"PYTHONPATH": src},
            )
            with fail_after(20):
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        self.assertEqual({tool.name for tool in (await session.list_tools()).tools},
                                         {"propose_refund", "refund_status"})
                        response = await session.call_tool("propose_refund", {
                            "order_id": "ORDER-1042", "amount_cents": 2400,
                            "destination": "original_payment_method",
                        })
                        self.assertFalse(response.isError)
                        self.assertEqual(response.structuredContent["status"], "pending")

        asyncio.run(run())
