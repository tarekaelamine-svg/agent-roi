# Evaluate Agent-ROI on a production workflow

Start with one workflow you already own. Choose a high-volume support refund queue where a human can point to the source ticket, order, approved request, payment record, and processing costs. Use the same approach for an infrastructure plan, tying the review to the plan ID and the result to the verified configuration.

1. Recruit three design partners with workflow owners who can supply sanitized cases and label outcomes. Start with accepted work, denials, approval delays, mismatched destinations, cross-tenant references, duplicate events, timeouts before and after the provider commits, and process restarts. Keep incident examples representative and free of customer data.
2. Agree on the expected policy decision and destination state before running each case. Keep a holdout set from a later period or a different team. Run repeated trials with the same model, tools, version and inputs in each arm, injecting provider failures separately from model failures.
3. Compare the existing human or rules-based process, the same agent on native framework controls, and the same agent plus Agent-ROI. Run in shadow mode first. Review disagreements with the workflow owner and record cash value, time saved, and avoided loss separately.
4. Publish denominators and measured differences. Count verified completions, duplicate or wrong side effects, unsafe admits, false blocks, reviewer minutes, recovery rate, and p50/p95 latency. Calculate cost per verified completion from provider bills and staff review costs, including failed attempts. Agree on limits with the workflow owner before widening rollout.

`examples/refund_cases.jsonl` contains synthetic starting cases. The fixture evaluator compares action decisions with a plain rules implementation and checks the resulting payment record. It does not measure model quality, live integrations, reviewer time, or financial ROI. Add production-derived cases and substitute staging connectors before using results to decide a rollout.

For a policy change, run the evaluator with `--candidate-limit-cents` on a labeled case set. Inspect newly allowed and newly denied cases separately. A new allowance merits an explicit review of which action was previously blocked and why. Keep the candidate in preview while any evaluation errors or unexpected changes remain.
