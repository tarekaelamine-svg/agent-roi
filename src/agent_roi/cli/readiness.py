from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from agent_roi import __version__, roi_diagnose_agent, roi_review_release
from agent_roi.readiness import CHECKS, ENVIRONMENTS, PROFILE_CHOICES, RULESET_VERSION, SCHEMA_VERSION
from agent_roi.readiness_evidence import junit_evidence


def _emit(value: Any) -> None:
    print(json.dumps(value, sort_keys=True, allow_nan=False))


class _JsonParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        _emit({"schema_version": SCHEMA_VERSION, "error": {"code": "invalid_input", "message": message}})
        raise SystemExit(2)


def _describe() -> dict[str, Any]:
    return {
        "package": "agent-roi", "package_version": __version__,
        "schema_version": SCHEMA_VERSION, "ruleset_version": RULESET_VERSION,
        "profile_schema": {
            "type": "object", "required": list(PROFILE_CHOICES), "additionalProperties": False,
            "properties": {key: {"type": "string", "enum": values} for key, values in PROFILE_CHOICES.items()},
        },
        "environments": ENVIRONMENTS,
        "evidence_checks": CHECKS,
        "evidence_record": {
            "required": ["check_id", "revision", "status", "environment", "artifact_ref"],
            "statuses": ["passed", "failed"],
        },
        "commands": {
            "diagnose": (
                "agent-roi readiness diagnose --use-case workflow_execution --action-mode execute_with_approval "
                "--rollout-scope production --failure-impact material_reversible"
            ),
            "junit": "agent-roi readiness junit --report tests.xml --revision REVISION --environment development",
            "review": "agent-roi readiness review --diagnosis profile.json --revision REVISION --evidence evidence.json",
        },
        "exit_codes": {"0": "command completed", "2": "invalid input", "3": "release checks unmet"},
        "boundary": "Advisory only. Run repository-approved tests separately and submit their artifacts.",
    }


def _read_json(path: Path) -> Any:
    with path.open("rb") as stream:
        data = stream.read(5_000_001)
    if len(data) > 5_000_000:
        raise ValueError(f"{path.name} exceeds 5 MB")
    return json.loads(data.decode("utf-8-sig"))


def main(argv: list[str]) -> int:
    parser = _JsonParser(prog="agent-roi readiness", description="Diagnose and review agent readiness with JSON output.")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("describe", help="Print command examples, input codes, and exit codes as JSON.")
    diagnose = commands.add_parser("diagnose", help="Classify a proposed agent and list required evidence.")
    for key, choices in PROFILE_CHOICES.items():
        diagnose.add_argument("--" + key.replace("_", "-"), required=True, choices=choices)
    junit = commands.add_parser("junit", help="Convert a JUnit report into one code_tests evidence record.")
    junit.add_argument("--report", type=Path, required=True)
    junit.add_argument("--revision", required=True)
    junit.add_argument("--environment", choices=ENVIRONMENTS, default="development")
    review = commands.add_parser("review", help="Review explicit evidence for a candidate revision.")
    review.add_argument("--diagnosis", type=Path, required=True)
    review.add_argument("--revision", required=True)
    review.add_argument("--evidence", type=Path)
    args = parser.parse_args(argv or ["describe"])

    try:
        if args.action == "describe":
            result = _describe()
        elif args.action == "diagnose":
            result = roi_diagnose_agent(**{key: getattr(args, key) for key in PROFILE_CHOICES})
        elif args.action == "junit":
            result = [junit_evidence(path=args.report, revision=args.revision, environment=args.environment)]
        else:
            profile = _read_json(args.diagnosis)
            evidence = _read_json(args.evidence) if args.evidence else []
            if not isinstance(profile, dict) or not isinstance(evidence, list):
                raise ValueError("Provide a diagnosis object and an evidence array")
            result = roi_review_release(diagnosis=profile, revision=args.revision, evidence=evidence)
    except (OSError, ValueError) as exc:
        _emit({"schema_version": SCHEMA_VERSION, "error": {"code": "invalid_input", "message": str(exc)}})
        return 2
    _emit(result)
    return 3 if args.action == "review" and result["status"] != "requirements_met" else 0
