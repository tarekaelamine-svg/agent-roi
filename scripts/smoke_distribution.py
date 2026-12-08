"""Exercise the public API and CLI in a clean distribution install."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from agent_roi import demo, preview_refund, roi_diagnose_agent


PROFILE = {
    "use_case": "transaction_processing",
    "action_mode": "execute_automatically",
    "rollout_scope": "production",
    "failure_impact": "material_reversible",
}


def run_cli(*arguments: str, expected_exit: int = 0) -> str:
    executable = Path(sys.executable).with_name("agent-roi.exe" if os.name == "nt" else "agent-roi")
    result = subprocess.run([executable, *arguments], capture_output=True, text=True, timeout=60)
    assert result.returncode == expected_exit, (arguments, result.returncode, result.stdout, result.stderr)
    return result.stdout


def smoke(version: str) -> None:
    assert version in run_cli("--version")
    assert "$24.00" in demo()
    assert "$24.00" in subprocess.check_output([sys.executable, "-m", "agent_roi"], text=True, timeout=60)
    assert json.loads(run_cli("demo", "--json"))
    assert preview_refund(6000)["active"]["code"] == "amount_out_of_range"
    assert json.loads(run_cli("readiness", "describe"))["package_version"] == version

    flags = [value for key, choice in PROFILE.items() for value in (f"--{key.replace('_', '-')}", choice)]
    diagnosis = roi_diagnose_agent(**PROFILE)
    assert diagnosis["risk_tier"] == "R3"
    assert json.loads(run_cli("readiness", "diagnose", *flags)) == diagnosis
    assert json.loads(run_cli("readiness", "diagnose", expected_exit=2))["error"]["code"] == "invalid_input"

    with TemporaryDirectory() as directory:
        path = Path(directory)
        report = path / "smoke-junit.xml"
        report.write_text('<testsuite><testcase name="smoke" /></testsuite>', encoding="utf-8")
        revision = "smoke-fixture"
        evidence = json.loads(run_cli("readiness", "junit", "--report", str(report), "--revision", revision))
        assert evidence[0]["check_id"] == "code_tests" and evidence[0]["status"] == "passed"
        (path / "diagnosis.json").write_text(json.dumps(diagnosis), encoding="utf-8")
        evidence_path = path / "evidence.json"
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        review = ["readiness", "review", "--diagnosis", str(path / "diagnosis.json"), "--evidence", str(evidence_path)]
        partial = json.loads(run_cli(*review, "--revision", revision, expected_exit=3))
        assert partial["status"] == "needs_evidence"

        # These fixture records exercise the release review only.
        evidence.extend(
            {
                "check_id": item["check_id"],
                "environment": item["minimum_environment"],
                "revision": revision,
                "status": "passed",
                "artifact_ref": "smoke-fixture",
            }
            for item in diagnosis["checks"]
            if item["check_id"] != "code_tests"
        )
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        accepted = json.loads(run_cli(*review, "--revision", revision))
        assert accepted["status"] == "requirements_met"
        rejected = json.loads(run_cli(*review, "--revision", "next-fixture", expected_exit=3))
        assert rejected["status"] == "needs_evidence"
        assert {item["status"] for item in rejected["checks"]} == {"stale"}

    print(f"Installed Agent-ROI {version} smoke tests passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    smoke(parser.parse_args().version)
