from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_release_workflows_are_present_and_parse() -> None:
    workflows = ROOT / ".github" / "workflows"
    expected = {"ci.yml", "release.yml", "container.yml", "codeql.yml"}
    assert expected <= {path.name for path in workflows.glob("*.yml")}
    for path in workflows.glob("*.yml"):
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
        assert "jobs" in parsed
        assert "permissions" in parsed
    release = (workflows / "release.yml").read_text()
    assert "pypa/gh-action-pypi-publish@release/v1" in release
    assert "id-token: write" in release
    container = (workflows / "container.yml").read_text()
    assert "actions/attest@v4" in container
    assert "sbom: true" in container


def test_pypi_release_promotes_only_staged_distributions() -> None:
    workflows = ROOT / ".github" / "workflows"
    ci = yaml.load((workflows / "ci.yml").read_text(), Loader=yaml.BaseLoader)
    release = yaml.load((workflows / "release.yml").read_text(), Loader=yaml.BaseLoader)
    container = yaml.load((workflows / "container.yml").read_text(), Loader=yaml.BaseLoader)

    assert "workflow_call" in ci["on"]
    assert ci["jobs"]["build"]["needs"] == ["test", "action-integrations"]
    jobs = release["jobs"]
    assert jobs["validate"]["uses"] == "./.github/workflows/ci.yml"
    assert jobs["publish-testpypi"]["needs"] == "validate"
    assert jobs["verify-testpypi"]["needs"] == "publish-testpypi"
    assert jobs["publish-pypi"]["needs"] == "verify-testpypi"
    assert jobs["verify-pypi"]["needs"] == "publish-pypi"
    assert jobs["github-release"]["needs"] == "verify-pypi"
    for publisher, environment in (("publish-testpypi", "testpypi"), ("publish-pypi", "pypi")):
        job = jobs[publisher]
        assert job["environment"]["name"] == environment
        assert job["permissions"]["id-token"] == "write"
        assert job["steps"][0]["with"]["name"] == "python-distributions"
        assert job["steps"][1]["with"]["name"] == "release-checksums"
    guard = jobs["publish-pypi"]["steps"][-2]
    assert guard["name"] == "Require a production reviewer"
    assert "required_reviewers" in guard["run"]
    assert '[[ "$reviewers" != true ]]' in guard["run"]
    assert "exit 1" in guard["run"]
    assert jobs["publish-pypi"]["steps"][-1]["uses"] == "pypa/gh-action-pypi-publish@release/v1"
    assert set(container["on"]) == {"workflow_dispatch"}
    assert not (workflows / "testpypi.yml").exists()


def test_helm_chart_supports_immutable_images_and_production_controls() -> None:
    chart = ROOT / "deployment" / "helm" / "agent-roi"
    helpers = (chart / "templates" / "_helpers.tpl").read_text()
    deployment = (chart / "templates" / "deployment.yaml").read_text()
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert "repository@" not in helpers  # rendered through printf rather than hard-coded text
    assert 'printf "%s@%s"' in helpers
    assert 'include "agent-roi.image"' in deployment
    assert "AGENT_ROI_SIGNING_PROVIDER" in deployment
    assert values["image"]["digest"] == ""
    assert (chart / "templates" / "networkpolicy.yaml").is_file()
    assert (chart / "templates" / "hpa.yaml").is_file()
    assert (chart / "templates" / "ingress.yaml").is_file()
    production = yaml.safe_load((chart / "values-production.example.yaml").read_text())
    assert production["image"]["digest"].startswith("sha256:")
    assert production["networkPolicy"]["enabled"] is True


def test_container_installs_enterprise_runtime_and_release_script_validates() -> None:
    dockerfile = (ROOT / "deployment" / "docker" / "Dockerfile").read_text()
    assert '${WHEEL}[enterprise]' in dockerfile
    result = subprocess.run(
        [sys.executable, "scripts/verify_release.py"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    assert "release validation passed" in result.stdout


def test_vscode_release_assets_and_runbook_are_packaged() -> None:
    assert (ROOT / ".vscode" / "tasks.json").is_file()
    assert (ROOT / "scripts" / "prepare_release.ps1").is_file()
    runbook = (ROOT / "docs" / "VS_CODE_PRODUCTION_RELEASE.md").read_text()
    assert "Trusted Publishing" in runbook
    assert "helm upgrade --install" in runbook
    assert "verify-testpypi" in runbook
    assert 'git push origin "refs/tags/v$version"' in runbook
