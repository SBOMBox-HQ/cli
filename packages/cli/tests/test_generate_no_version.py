"""``sbombox generate`` says so when the SBOM's root has no version."""
from __future__ import annotations

from pathlib import Path

import pytest
from sbombox_cli.main import app
from sbombox_core.generate import GenerationResult
from sbombox_core.model.sbom import Sbom
from typer.testing import CliRunner


@pytest.mark.parametrize("manifest", ["package.json", None])
def test_generate_warns_only_when_the_version_is_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, manifest: str | None
) -> None:
    sbom = Sbom(format="CycloneDX", spec_version="1.6")
    result = GenerationResult(sbom=sbom, generator="npm sbom", ecosystems=["npm"], unversioned_manifest=manifest)
    monkeypatch.setattr("sbombox_core.generate.generate_with_report", lambda *_, **__: result)
    (tmp_path / "package.json").write_text("{}")
    out = tmp_path / "sbom.json"

    run = CliRunner().invoke(app, ["generate", "--dir", str(tmp_path), "-o", str(out)])

    text = " ".join(run.output.split())
    assert run.exit_code == 0, run.output
    assert out.is_file()
    assert ("No version in package.json" in text) == (manifest is not None)
    assert ('Add a "version" to package.json' in text) == (manifest is not None)
