"""``sbombox fix`` leaves the input alone unless told otherwise."""

from __future__ import annotations

import json
from pathlib import Path

from sbombox_cli.main import app
from typer.testing import CliRunner

runner = CliRunner()
SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {},
    "components": [{"type": "library", "name": "a", "version": "1"}], "services": [{"name": "payments"}],
}


def _write(path: Path) -> str:
    text = json.dumps(SBOM)
    path.write_text(text)
    return text


def test_writes_a_new_file_by_default(tmp_path: Path) -> None:
    source = tmp_path / "app.cdx.json"
    before = _write(source)
    result = runner.invoke(app, ["fix", str(source)])
    assert result.exit_code == 0, result.output
    assert source.read_text() == before
    fixed = json.loads((tmp_path / "app.cdx.fixed.json").read_text())
    assert fixed["metadata"]["timestamp"] and fixed["services"] == SBOM["services"]


def test_in_place_overwrites_and_cannot_be_combined_with_output(tmp_path: Path) -> None:
    source = tmp_path / "app.json"
    before = _write(source)
    assert runner.invoke(app, ["fix", str(source), "--in-place", "-o", "x.json"]).exit_code == 2
    assert source.read_text() == before
    assert runner.invoke(app, ["fix", str(source), "--in-place"]).exit_code == 0
    assert json.loads(source.read_text())["metadata"]["timestamp"]
    assert not (tmp_path / "app.fixed.json").exists()


def test_nothing_to_fix_writes_nothing(tmp_path: Path) -> None:
    source = tmp_path / "app.json"
    source.write_text(json.dumps({**SBOM, "metadata": {"timestamp": "2026-01-01T00:00:00Z"}}))
    result = runner.invoke(app, ["fix", str(source)])
    assert "Nothing to fix" in result.output and list(tmp_path.iterdir()) == [source]
