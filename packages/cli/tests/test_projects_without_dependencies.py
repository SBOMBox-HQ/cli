"""What the commands say about a project no third-party package ships with, and one nothing can read."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from sbombox_cli.config import ConfigError, states_no_dependencies
from sbombox_cli.main import app
from sbombox_core import generate as generation
from sbombox_core import load
from typer.testing import CliRunner

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Runs a command in an empty folder, on a machine without any generator."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setattr(generation, "_is_available", lambda *_: False)
    return lambda *args: CliRunner().invoke(app, list(args))


def _nothing_ships(root: Path) -> None:
    (root / "package.json").write_text('{"name":"tiny","version":"1.0.0","devDependencies":{"tap":"1"}}')
    (root / "index.js").write_text("")


def _document(*, stated: bool) -> str:
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [],
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
    }  # fmt: skip
    if stated:
        doc["dependencies"] = [{"ref": "app"}]
        doc["compositions"] = [{"aggregate": "complete", "dependencies": ["app"]}]
    return json.dumps(doc)


def test_generate_says_that_nothing_ships_and_where_it_says_so(run: Any, tmp_path: Path) -> None:
    _nothing_ships(tmp_path)
    result = run("generate", "-o", "sbom.json", "--no-enrich")
    assert result.exit_code == 0, result.output
    assert "No third-party packages ship with this project, going by package.json. The SBOM says so." in result.output
    assert load((tmp_path / "sbom.json").read_text()).has_no_dependencies


def test_generate_says_what_to_do_if_it_cannot_tell(run: Any, tmp_path: Path) -> None:
    (tmp_path / "main.c").write_text("int main(void) { return 0; }")
    result = run("generate", "-o", "sbom.json", "--no-enrich")
    assert result.exit_code != 0
    assert "Cannot tell what" in result.output and "no_dependencies: true" in result.output
    assert not (tmp_path / "sbom.json").exists()

    (tmp_path / ".sbombox.yml").write_text("no_dependencies: true\n")
    result = run("generate", "-o", "sbom.json", "--no-enrich")
    assert result.exit_code == 0, result.output
    assert "going by .sbombox.yml" in result.output


def test_check_passes_a_minimum_score_without_a_grade(run: Any, tmp_path: Path) -> None:
    _nothing_ships(tmp_path)
    result = run("check", "--fail-under", "7")
    assert result.exit_code == 0, result.output
    assert "SBOM not graded: it lists no components" in result.output


@pytest.mark.parametrize(("stated", "code"), [(True, 0), (False, 1)])
def test_score_of_an_sbom_without_components(run: Any, tmp_path: Path, stated: bool, code: int) -> None:
    (tmp_path / "sbom.json").write_text(_document(stated=stated))
    plain = run("score", "sbom.json")
    assert plain.exit_code == 0 and "Not graded" in plain.output
    assert run("score", "sbom.json", "--fail-under", "5").exit_code == code
    as_json = json.loads(run("score", "sbom.json", "--format", "json").output)
    assert (as_json["graded"], as_json["grade"], as_json["states_no_dependencies"]) == (False, "N/A", stated)


def test_scan_has_nothing_to_check(run: Any, tmp_path: Path) -> None:
    (tmp_path / "sbom.json").write_text(_document(stated=True))
    result = run("scan", "sbom.json")
    assert result.exit_code == 0, result.output
    assert "Nothing to check" in result.output


def test_the_setting(tmp_path: Path) -> None:
    inner = tmp_path / "services" / "a"
    inner.mkdir(parents=True)
    (tmp_path / ".git").mkdir()
    assert states_no_dependencies(inner) is False
    (tmp_path / ".sbombox.yml").write_text("no_dependencies: true\n")
    assert states_no_dependencies(inner) is True
    (inner / ".sbombox.yml").write_text("no_dependencies: false\n")
    assert states_no_dependencies(inner) is False
    (inner / ".sbombox.yml").write_text("no_dependencies: maybe\n")
    with pytest.raises(ConfigError, match="must be true or false"):
        states_no_dependencies(inner)
