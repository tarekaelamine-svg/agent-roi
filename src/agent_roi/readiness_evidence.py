"""Import test check evidence from reports produced by the caller's test runner."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .readiness import ENVIRONMENTS

_MAX_REPORT_BYTES = 5_000_000


def junit_evidence(
    *, path: Path, revision: str, environment: str = "development",
) -> dict[str, Any]:
    """Summarize a UTF-8 JUnit report without exposing test output or running tests."""
    if not revision.strip() or environment not in ENVIRONMENTS:
        raise ValueError("JUnit evidence requires a revision and a recognized environment")
    with path.open("rb") as stream:
        data = stream.read(_MAX_REPORT_BYTES + 1)
    if len(data) > _MAX_REPORT_BYTES:
        raise ValueError("JUnit report exceeds 5 MB")
    source = data.decode("utf-8-sig")
    if "<!DOCTYPE" in source.upper() or "<!ENTITY" in source.upper():
        raise ValueError("JUnit reports cannot include DTDs or entity declarations")
    try:
        root = ElementTree.fromstring(source)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid JUnit XML") from exc
    if root.tag not in {"testsuite", "testsuites"}:
        raise ValueError("Expected a JUnit testsuite or testsuites document")
    cases = list(root.iter("testcase"))
    failed = sum(any(child.tag in {"failure", "error"} for child in case) for case in cases)
    skipped = sum(case.find("skipped") is not None for case in cases)
    passed = sum(not any(child.tag in {"failure", "error", "skipped"} for child in case) for case in cases)
    reported_failures = any(
        int(suite.get(key, "0")) != 0
        for name in ("testsuite", "testsuites") for suite in root.iter(name) for key in ("failures", "errors")
    )
    return {
        "check_id": "code_tests", "revision": revision, "environment": environment,
        "status": "passed" if passed and not failed and not reported_failures else "failed",
        "artifact_ref": path.name, "artifact_sha256": hashlib.sha256(data).hexdigest(),
        "test_counts": {"total": len(cases), "passed": passed, "failed": failed, "skipped": skipped},
    }
