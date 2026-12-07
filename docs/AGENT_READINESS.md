# Use Agent-ROI to review a proposed release

Install the base Agent-ROI package in the project's Python environment. The readiness commands use the local Python installation and explicitly supplied files.

Run `agent-roi readiness describe` for JSON with accepted profile values, evidence fields, commands, and exit codes. Choose the profile for the **intended deployment**.

```sh
agent-roi readiness diagnose \
  --use-case transaction_processing \
  --action-mode execute_automatically \
  --rollout-scope production \
  --failure-impact material_reversible > diagnosis.json
```

The diagnosis returns an R1–R4 risk tier and a checklist. Run the existing test command for your repository. For a pytest project, that might be the following.

```sh
python -m pytest --junitxml=tests.xml
```

In the same checkout and job, set `REVISION` to the identifier of the exact candidate you tested. For example, a clean GitHub Actions checkout can use `GITHUB_SHA`. Then convert the test report to evidence and review the candidate.

```sh
agent-roi readiness junit --report tests.xml --revision "$REVISION" > evidence.json
agent-roi readiness review --diagnosis diagnosis.json --revision "$REVISION" --evidence evidence.json
```

The JUnit importer records only the code test check. It includes a hash of the test artifact and test counts. An empty, all-skipped, or failed suite earns no pass. The caller supplies the revision and the environment. The importer does not authenticate the test runner or certify the checkout.

Add separate evidence records for checks such as evaluation, permissions, auditability, recovery, and ownership. Each record has `check_id`, `revision`, `environment`, `status`, and `artifact_ref`. The artifact reference is a label or link to evidence kept by your team. A release review consumes only the records you supply. It treats mismatched revisions as stale and reports evidence from an earlier environment separately. A failure reported for the current revision remains a blocker until the team reruns the check and updates the evidence bundle.

| Exit code | Meaning |
|---|---|
| 0 | Diagnosis or import completed, or the release review's coded checks were met. |
| 2 | Invalid input or an unreadable artifact. |
| 3 | The release review found failures or missing qualifying evidence. |

Use the score breakdown and next checks to guide review. Compare scores only for the same ruleset and required check set. A result of `requirements_met` means the supplied records satisfy the diagnostic. Deployment authorization stays with the team.

## Repository instruction for coding agents

Add this to the repository instructions that your agents already read:

> Before recommending deployment, run `agent-roi readiness describe`. Use the intended deployment profile and the exact candidate revision. Run the repository's approved tests, attach the same revision's artifacts, and run the release review. Report any failed, stale, or missing checks and the next step. A test pass covers code tests alone. Follow the repository's release approval process.

The Python API exposes the same rules as `roi_diagnose_agent(...)` and `roi_review_release(...)`. The results are ordinary dictionaries and can be collected into a CI report or DataFrame.
