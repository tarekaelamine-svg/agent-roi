"""Native SDK tools for the local reference workflow."""
from __future__ import annotations

from typing import Any, Callable

from pydantic import StrictInt

from agent_roi.refunds import RefundWorkflow


def refund_proposal_tool(workflow: RefundWorkflow) -> Callable[..., dict[str, Any]]:
    def propose_refund(order_id: str, amount_cents: StrictInt, destination: str) -> dict[str, Any]:
        """Request human review of an order refund, using integer cents and the original payment method."""
        return workflow.propose_refund(order_id, amount_cents, destination)

    return propose_refund


def openai_agents_tools(workflow: RefundWorkflow) -> list[Any]:
    from agents import function_tool

    return [
        function_tool(refund_proposal_tool(workflow)),
        function_tool(workflow.status, name_override="refund_status"),
    ]


def langgraph_tools(workflow: RefundWorkflow) -> list[Any]:
    from langchain_core.tools import StructuredTool

    return [
        StructuredTool.from_function(refund_proposal_tool(workflow)),
        StructuredTool.from_function(workflow.status, name="refund_status"),
    ]
