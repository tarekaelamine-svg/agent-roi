from __future__ import annotations

import json

import pytest

from agent_roi import roi_diagnose_agent, roi_review_release
from agent_roi.cli.sentinel import main
from agent_roi.readiness_evidence import junit_evidence


PROFILE = {
    "use_case": "transaction_processing",
    "action_mode": "execute_automatically",
    "rollout_scope": "production",
    "failure_impact": "material_reversible",
}


def _evidence(check_id="code_tests", **changes):
    return {
        "check_id": check_id, "revision": "new", "environment": "development",
        "status": "passed", "artifact_ref": "test-results.xml", **changes,
    }


@pytest.mark.parametrize(
    ("changes", "risk"),
    [
        ({}, "R3"),
        ({"failure_impact": "minor_rework"}, "R3"),
        ({"failure_impact": "severe_or_irreversible", "action_mode": "read_only"}, "R4"),
        ({"failure_impact": "minor_rework", "action_mode": "read_only"}, "R2"),
        ({"failure_impact": "minor_rework", "action_mode": "recommend_only", "rollout_scope": "sandbox"}, "R1"),
        ({"failure_impact": "minor_rework", "action_mode": "execute_with_approval", "rollout_scope": "limited_pilot"}, "R2"),
    ],
)
def test_diagnosis_is_deterministic_and_selects_checks(changes, risk):
    profile = {**PROFILE, **changes}
    diagnosis = roi_diagnose_agent(**profile)
    assert diagnosis == roi_diagnose_agent(**profile)
    assert diagnosis["risk_tier"] == risk
    checks = {item["check_id"]: item for item in diagnosis["checks"]}
    if "recovery" in checks:
        expected = "exactly one transaction" if profile["action_mode"].startswith("execute_") else "data source"
        assert expected in checks["recovery"]["next_step"]
    assert ("independent_review" in checks) == (risk == "R4")


def test_profile_requires_fixed_codes():
    with pytest.raises(ValueError, match="use_case must be one of"):
        roi_diagnose_agent(**{**PROFILE, "use_case": "send customers refunds"})


def test_release_review_marks_stale_and_early_evidence_without_credit():
    diagnosis = roi_diagnose_agent(**PROFILE)
    result = roi_review_release(diagnosis=diagnosis, revision="new", evidence=[
        _evidence(revision="old"),
        _evidence("evaluation", environment="staging"),
        _evidence("ownership"),
    ])
    statuses = {check["check_id"]: check["status"] for check in result["checks"]}
    assert statuses["code_tests"] == "stale"
    assert statuses["evaluation"] == "environment_too_early"
    assert statuses["action_controls"] == "missing"
    assert result["status"] == "needs_evidence"
    assert result["readiness_score"] == result["evidence_coverage"] == 17
    assert result["next_steps"][0].startswith("Run the project's test suite")


def test_current_failure_cannot_be_averaged_away_and_requirements_can_be_met():
    diagnosis = roi_diagnose_agent(**PROFILE)
    passes = [_evidence(check["check_id"], environment=check["minimum_environment"])
              for check in diagnosis["checks"]]
    ready = roi_review_release(diagnosis=diagnosis, revision="new", evidence=passes)
    assert ready["status"] == "requirements_met"
    assert ready["readiness_score"] == ready["evidence_coverage"] == 100
    blocked = roi_review_release(
        diagnosis=diagnosis, revision="new", evidence=[*passes, _evidence("recovery", status="failed")],
    )
    assert blocked["status"] == "blocked" and blocked["evidence_coverage"] == 100
    assert blocked["readiness_score"] == 83
    assert blocked["blockers"] == ["recovery"]
    assert blocked["next_steps"] == [
        "Simulate a timeout after commit, repeat the request, and verify exactly one transaction."
    ]


def test_review_does_not_trust_caller_supplied_requirements():
    result = roi_review_release(
        diagnosis={"profile": PROFILE, "risk_tier": "R1", "checks": []}, revision="new",
    )
    assert result["risk_tier"] == "R3"
    assert result["status"] == "needs_evidence"
    assert result["readiness_score"] is None


@pytest.mark.parametrize(
    ("diagnosis", "revision", "evidence", "reason"),
    [
        ({}, "new", [], "four profile inputs"),
        ({"profile": PROFILE}, "", [], "revision must"),
        ({"profile": PROFILE}, "new", ["pass"], "must be an object"),
        ({"profile": PROFILE}, "new", [_evidence("unknown")], "check_id"),
        ({"profile": PROFILE}, "new", [_evidence(status="maybe")], "passed or failed"),
        ({"profile": PROFILE}, "new", [_evidence(environment="laptop")], "recognized environment"),
        ({"profile": PROFILE}, "new", [_evidence(artifact_ref="")], "artifact_ref"),
    ],
)
def test_invalid_release_inputs_fail_with_a_specific_message(diagnosis, revision, evidence, reason):
    with pytest.raises(ValueError, match=reason):
        roi_review_release(diagnosis=diagnosis, revision=revision, evidence=evidence)


@pytest.mark.parametrize(
    ("xml", "status", "passed", "failed", "skipped"),
    [
        ("<testsuite><testcase/><testcase><skipped/></testcase></testsuite>", "passed", 1, 0, 1),
        ("<testsuite><testcase><failure/></testcase></testsuite>", "failed", 0, 1, 0),
        ("<testsuite><testcase><error/></testcase></testsuite>", "failed", 0, 1, 0),
        ("<testsuite><testcase><skipped/></testcase></testsuite>", "failed", 0, 0, 1),
        ("<testsuites/>", "failed", 0, 0, 0),
        ('<testsuites errors="1"><testsuite><testcase/></testsuite></testsuites>', "failed", 1, 0, 0),
    ],
)
def test_junit_only_passes_when_some_tests_pass_and_none_fail(tmp_path, xml, status, passed, failed, skipped):
    report = tmp_path / "test-results.xml"
    report.write_text(xml, encoding="utf-8")
    evidence = junit_evidence(path=report, revision="new")
    assert evidence["status"] == status
    assert evidence["test_counts"] == {"total": passed + failed + skipped, "passed": passed,
                                       "failed": failed, "skipped": skipped}
    assert len(evidence["artifact_sha256"]) == 64


@pytest.mark.parametrize(
    ("xml", "reason"),
    [
        ("<testsuite>", "Invalid JUnit"),
        ("<report/>", "testsuite or testsuites"),
        ("<!DOCTYPE testsuite><testsuite/>", "DTDs"),
        ("<!ENTITY content 'fixture'><testsuite/>", "entity declarations"),
    ],
)
def test_junit_import_rejects_bad_reports(tmp_path, xml, reason):
    report = tmp_path / "test-results.xml"
    report.write_text(xml, encoding="utf-8")
    with pytest.raises(ValueError, match=reason):
        junit_evidence(path=report, revision="new")


def test_junit_limits_and_context(tmp_path, monkeypatch):
    monkeypatch.setattr("agent_roi.readiness_evidence._MAX_REPORT_BYTES", 4)
    report = tmp_path / "test-results.xml"
    report.write_text("<testsuite/>", encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds"):
        junit_evidence(path=report, revision="new")
    with pytest.raises(ValueError, match="requires a revision"):
        junit_evidence(path=report, revision="")
    with pytest.raises(ValueError, match="recognized environment"):
        junit_evidence(path=report, revision="new", environment="laptop")


def test_cli_exposes_json_discovery_and_preserves_blockers_across_revision(tmp_path, capsys):
    assert main(["readiness"]) == 0
    discovery = json.loads(capsys.readouterr().out)
    assert discovery["profile_schema"]["properties"]["use_case"]["enum"][0] == "research"
    assert discovery["exit_codes"]["3"] == "release checks unmet"
    flags = [str(value) for key, setting in PROFILE.items() for value in ("--" + key.replace("_", "-"), setting)]
    assert main(["readiness", "diagnose", *flags]) == 0
    path = tmp_path / "diagnosis.json"
    path.write_text(capsys.readouterr().out, encoding="utf-8")
    junit = tmp_path / "tests.xml"
    junit.write_text("<testsuite><testcase/></testsuite>", encoding="utf-8")
    assert main(["readiness", "junit", "--report", str(junit), "--revision", "old"]) == 0
    imported = tmp_path / "evidence.json"
    imported.write_text(capsys.readouterr().out, encoding="utf-8")
    review = ["readiness", "review", "--diagnosis", str(path), "--revision", "new"]
    assert main(review) == 3
    assert json.loads(capsys.readouterr().out)["readiness_score"] is None
    assert main([*review, "--evidence", str(imported)]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["checks"][0]["status"] == "stale"
    passes = [_evidence(check["check_id"], environment=check["minimum_environment"])
              for check in roi_diagnose_agent(**PROFILE)["checks"]]
    imported.write_text(json.dumps(passes), encoding="utf-8")
    assert main([*review, "--evidence", str(imported)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "requirements_met"


def test_cli_invalid_inputs_have_machine_readable_errors(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["readiness", "diagnose", "--use-case", "natural language"])
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "invalid_input"
    path = tmp_path / "diagnosis.json"
    review = ["readiness", "review", "--diagnosis", str(path), "--revision", "new"]
    assert main(review) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "invalid_input"
    path.write_text("[]", encoding="utf-8")
    assert main(review) == 2
    assert "diagnosis object" in json.loads(capsys.readouterr().out)["error"]["message"]
    path.write_bytes(b" " * 5_000_001)
    assert main(review) == 2
    assert "exceeds" in json.loads(capsys.readouterr().out)["error"]["message"]
