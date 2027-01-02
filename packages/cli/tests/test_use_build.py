"""``sbombox generate --use-build`` runs the project's build only if asked to, and says what came of it."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import sbombox_core.generate as core_generate
from sbombox_cli.main import app
from sbombox_core.generate.complete import CompletionDetails
from sbombox_core.model.sbom import Sbom, SbomFormat
from typer.testing import CliRunner


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    told: dict[str, Any] = {"completion": CompletionDetails()}

    def generate(*_: Any, **options: Any) -> Any:
        told["use_build"] = options["use_build"]
        return core_generate.GenerationResult(sbom=Sbom(format=SbomFormat.CYCLONEDX, spec_version="1.6"), generator="syft", ecosystems=["maven"], completion=told["completion"])

    monkeypatch.setattr(core_generate, "generate_with_report", generate)
    monkeypatch.setenv("SBOMBOX_NO_ENRICH", "1")
    monkeypatch.delenv("SBOMBOX_USE_BUILD", raising=False)
    monkeypatch.chdir(tmp_path)
    return told


def _run(*options: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, ["generate", *options])
    return result.exit_code, " ".join(result.output.split())


def test_the_build_is_only_run_when_asked_for(asked: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    for value, expected in ((None, False), ("0", False), ("1", True)):
        if value is not None:
            monkeypatch.setenv("SBOMBOX_USE_BUILD", value)
        code, _ = _run()
        assert (code, asked["use_build"]) == (0, expected)


def test_it_says_what_came_of_it(asked: dict[str, Any]) -> None:
    code, output = _run("--use-build")
    assert code == 0 and asked["use_build"] and "No build was asked" in output
    asked["completion"] = CompletionDetails(asked=["Gradle"])
    assert "Packages as Gradle resolved them" in _run("--use-build")[1]
    asked["completion"] = CompletionDetails(not_asked=["Gradle stopped: no [variant] found"])
    assert "Your build was not used: Gradle stopped: no [variant] found. Its files were read instead." in _run("--use-build")[1]


def test_a_day_or_an_image_cannot_be_asked_of_a_build(asked: dict[str, Any]) -> None:
    assert _run("--use-build", "--as-of", "2026-12-01")[0] == 2
    assert _run("--use-build", "--image", "nginx")[0] == 2
    assert "use_build" not in asked
