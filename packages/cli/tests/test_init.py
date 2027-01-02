"""`sbombox init`: clear reasons when no project can be chosen, and self-hosted URLs."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from sbombox_cli.api_client import ApiClient
from sbombox_cli.main import app
from typer.testing import CliRunner

PROJECT = "01a25060-7d45-7aba-9bba-b4635d435308"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for var in ("SBOMBOX_TOKEN", "SBOMBOX_API_URL", "SBOMBOX_PROJECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)


def _init(*args: str):
    return CliRunner().invoke(app, ["init", "--no-trust", *args])


def test_signed_out_is_told_to_sign_in() -> None:
    result = _init()
    assert result.exit_code == 2
    assert "Not signed in" in result.output


def test_signed_in_without_projects_is_told_to_create_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBOMBOX_TOKEN", "sbx_test")
    monkeypatch.setattr(ApiClient, "list_projects", lambda self: [])
    result = _init()
    assert result.exit_code == 2
    assert "no projects yet" in result.output
    assert "sbombox login" not in result.output


def test_a_project_name_becomes_its_id(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A slug alone can be in several organizations, and the workflow would then be refused."""
    monkeypatch.setenv("SBOMBOX_TOKEN", "sbx_test")
    monkeypatch.setattr(ApiClient, "_request", lambda self, method, path, **kwargs: {
        "results": [{"id": PROJECT}] if kwargs["params"]["project"] == "acme/api" else []})
    result = _init("--project", "acme/api")
    assert result.exit_code == 0, result.output
    assert f"project: {PROJECT}" in (tmp_path / ".github/workflows/sbombox.yml").read_text()
    assert _init("--project", "acme/typo").exit_code == 2


def test_default_api_url_is_left_alone(tmp_path: Path) -> None:
    result = _init("--project", PROJECT)
    assert result.exit_code == 0, result.output
    assert not re.search(r"^api_url:", (tmp_path / ".sbombox.yml").read_text(), re.MULTILINE)
    assert "api-url" not in (tmp_path / ".github/workflows/sbombox.yml").read_text()


def test_self_hosted_api_url_reaches_the_workflow_not_the_repo_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SBOMBOX_API_URL", "https://sbom.internal.example/")
    result = _init("--project", PROJECT)
    assert result.exit_code == 0, result.output
    # A repository's .sbombox.yml can no longer set the API URL, so it is not written there.
    assert "sbom.internal.example" not in (tmp_path / ".sbombox.yml").read_text()
    workflow = (tmp_path / ".github/workflows/sbombox.yml").read_text()
    assert f"project: {PROJECT}\n          api-url: https://sbom.internal.example\n" in workflow


def test_workflow_is_hardened(tmp_path: Path) -> None:
    result = _init("--project", PROJECT, "--branch", "trunk")
    assert result.exit_code == 0, result.output
    workflow = (tmp_path / ".github/workflows/sbombox.yml").read_text()
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in workflow  # pinned by SHA
    assert "persist-credentials: false" in workflow
    assert "branches: [trunk]" in workflow
    from ruamel.yaml import YAML

    steps = YAML(typ="safe").load(workflow)["jobs"]["sbom"]["steps"]
    assert steps[0]["with"]["persist-credentials"] is False


def test_trust_rule_covers_the_default_branch_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict = {}

    def trust(project_id, *, repo=None, provider=None, branch=None):
        seen.update(project_id=project_id, repo=repo, provider=provider, branch=branch)

    monkeypatch.setattr("sbombox_cli.commands.ci.trust_repository", trust)
    def git(*args: str) -> str | None:
        if "get-url" in args:
            return "https://github.com/acme/api.git"
        return "origin/develop" if "symbolic-ref" in args else None

    monkeypatch.setattr("sbombox_cli.ci_detect._git_output", git)
    result = CliRunner().invoke(app, ["init", "--project", PROJECT])
    assert result.exit_code == 0, result.output
    assert seen == {"project_id": PROJECT, "repo": "acme/api", "provider": "github", "branch": "develop"}
