# Agent-ROI

Get an R1–R4 risk tier and a checklist for your agent from four inputs. As the code matures, attach evidence to each revision and see what still needs work before rollout.

## Diagnose an agent

```sh
python -m pip install agent-roi==2.1.0
```

```python
from agent_roi import roi_diagnose_agent

result = roi_diagnose_agent(
    use_case="transaction_processing",
    action_mode="execute_automatically",
    rollout_scope="production",
    failure_impact="material_reversible",
)
print(result["risk_tier"])  # R3
print(result["next_steps"][0])  # Run tests and attach the results for this revision.
```

For this refund agent, the checklist also asks the team to verify that an interrupted request produces exactly one refund after retry. Use [the readiness guide](docs/AGENT_READINESS.md) to turn test results into evidence and see which checks remain. Scores reflect evidence supplied for the same ruleset and check set. Your team owns the deployment decision.

## Try the refund workflow

```sh
python -m agent_roi
```

In Python, the same demo takes zero arguments.

```python
from agent_roi import demo, preview_refund

print(demo())
print(preview_refund(6000)["active"]["code"])  # amount_out_of_range
```

The simulator runs offline after installation and needs no API keys, optional extras, or database setup. Refund amounts are in cents. The $60 preview exceeds the demo policy's $50 limit.

The demo shows a blocked action, a reviewed $24 refund, and a replay that produces only one simulated refund.

```text
Blocked  Refunds must go to the original payment method
Verified $24.00 in the simulated processor
Replay   2 attempts, 1 refund
Cost     $0.06 in simulated fees per completed refund
```

Use the CLI when you want machine-readable output or a database you can reopen.

```sh
agent-roi demo --json
agent-roi demo --db refunds.db
```

The simulator uses temporary storage by default. With `--db`, it persists the proposal, review, action, and receipts at a fresh path.

## Use it from an agent

Use `agent-roi readiness describe` to discover the readiness CLI and its JSON inputs. Agents can classify a planned deployment, register code-test evidence from a JUnit report, and review the exact revision against required evidence. See [the agent readiness guide](docs/AGENT_READINESS.md) for a CI example and a short instruction to add to your repository.

| Interface | What the agent gets |
|---|---|
| JSON CLI | `agent-roi refund --db refunds.db propose ORDER-1042 2400` and `agent-roi refund --db refunds.db status REQUEST_ID` |
| MCP stdio | Install with `python -m pip install "agent-roi[mcp]==2.1.0"` and configure the host to launch `agent-roi-mcp --db refunds.db` |
| OpenAI Agents SDK | Install with `python -m pip install "agent-roi[openai-agents]==2.1.0"` and pass `openai_agents_tools(workflow)` to the SDK's `Agent(tools=...)` |
| LangGraph | Install with `python -m pip install "agent-roi[langgraph]==2.1.0"` and pass `langgraph_tools(workflow)` to a `ToolNode` or bind them to your model |

The Python helpers live in `agent_roi.adapters.refunds` and accept a `RefundWorkflow` from `agent_roi.refunds`. The two exposed tools propose and check status. A trusted operator uses `agent-roi refund --db refunds.db approve REQUEST_ID` or `reject REQUEST_ID`. A trusted worker uses `execute REQUEST_ID`. Each command is a separate process and can reopen the same database. Keep the operator CLI and database write access out of an untrusted agent's environment.

For your own application, register trusted handlers with `ToolRegistry` and run them through `SentinelContext`. Supply `action_policy` and `action_policy_version` to `SentinelRunner` to enforce rules on bound tool arguments and trusted identity before execution. Raise `ActionDenied(code, message)` for a policy denial. Keep credentials and arbitrary code in separate trust domains. This package governs calls routed through its runtime.

Use your framework's checkpoint and resume APIs for its agent state. Where the app owns a human-reviewed action, persist the exact request, execute that action directly on resume, and give the downstream service a stable idempotency key. The legacy runner returns a pending checkpoint and leaves continuation to the caller. Its confidence score is an optional after-run heuristic and is unsuitable for authorization.

Tool budgets reserve a configured cost for each started attempt, including retries. Reserve model and tool costs using application-owned estimates and reconcile receipts to provider usage and fees. A ledger entry is an assertion until the destination or business owner verifies it.

## Preview policy changes

```python
from agent_roi import preview_refund

comparison = preview_refund(2400, candidate_limit_cents=2000)
print(comparison["active"]["verdict"], comparison["candidate"]["verdict"])  # allow deny
```

For a saved simulator database or a batch of cases, use the commands below.

```sh
agent-roi refund --db refunds.db check ORDER-1042 2400 --candidate-limit-cents 2000
python examples/evaluate_refunds.py --candidate-limit-cents 2000
```

The first command compares the active and candidate argument policies on the same order snapshot. A $24 refund is allowed by the active $50 limit and denied by the candidate $20 limit. The check creates no proposal and does not execute a tool or change the active policy. An `allow` verdict describes the argument policy alone. Execution still requires authorization, approval, and all other runtime checks. The evaluator counts cases the candidate would newly allow or deny using the bundled or supplied fixture cases.

Use `evaluate_action_policy(action, policy, policy_version=...)` from Python to apply this pattern to another workflow. Supply a trusted, read-only policy and build `ToolAction` with the same bound values and trusted identity used at execution. The versioned result carries an allow, deny, or error verdict and a stable reason code. Treat errors as inconclusive during evaluation.

Refund API and CLI responses carry `schema_version: 1`. A completed refund has a stable simulator evidence reference. Pending, expired, and rejected requests carry no completion evidence. The [receipt schema](src/agent_roi/schemas/refund-receipt-v1.json) ships with the wheel. Consumers should accept additive fields and check the schema version before ingesting receipts.

## Evaluate and extend

- Run `python examples/evaluate_refunds.py` after installing the package. It reports policy decisions against an ordinary rules baseline, verified outcomes, and fixture latency and fees.
- Run `python examples/demo_infrastructure_plan.py` to see approval of an exact change to a local worker configuration. A modified plan requires a new approval.
- Use the [pilot guide](docs/PILOT.md) to turn real incidents and successful cases into an evaluation corpus.
- See the [enterprise reference](docs/ENTERPRISE_GUIDE.md) for identity, signed policies, audit, telemetry, database deployment, and older examples. Historical test coverage does not certify target environments.
