from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from agent_roi.refunds import RefundWorkflow


def create_server(workflow: RefundWorkflow) -> Any:
    from mcp.server.fastmcp import FastMCP
    from agent_roi.adapters.refunds import refund_proposal_tool

    server = FastMCP("Agent-ROI refund simulator")
    server.tool()(refund_proposal_tool(workflow))
    server.tool(name="refund_status")(workflow.status)
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the local refund simulator on MCP stdio")
    parser.add_argument("--db", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        server = create_server(RefundWorkflow(args.db))
    except ModuleNotFoundError as exc:
        if exc.name != "mcp":
            raise
        parser.error('Install the MCP extra first with pip install "agent-roi[mcp]"')
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
