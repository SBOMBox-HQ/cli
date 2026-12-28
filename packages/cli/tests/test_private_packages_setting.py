"""``private_packages`` in ``.sbombox.yml`` and ``SBOMBOX_PRIVATE_PACKAGES``."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from sbombox_cli.config import ConfigError, private_packages
from sbombox_cli.main import app
from sbombox_core.model.sbom import Sbom
from typer.testing import CliRunner

if TYPE_CHECKING:
    from pathlib import Path


def _config(directory: Path, text: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".sbombox.yml").write_text(text)
    return directory


@pytest.fixture(autouse=True)
def _no_list_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SBOMBOX_PRIVATE_PACKAGES", raising=False)


def test_every_list_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBOMBOX_PRIVATE_PACKAGES", "corp-*, internal-*")
    (tmp_path / ".git").mkdir()
    _config(tmp_path, 'private_packages: ["@acme/*"]\n')
    web = _config(tmp_path / "apps" / "web", "private_packages: acme-*\n")
    assert sorted(private_packages(tmp_path, web)) == ["@acme/*", "acme-*", "corp-*", "internal-*"]
    assert "@acme/*" in private_packages(web)  # the repository's own list applies in its folders


def test_nothing_above_the_repository_is_read(tmp_path: Path) -> None:
    _config(tmp_path, "private_packages: [outside]\n")
    repository = _config(tmp_path / "repo", "project_id: x\n")
    assert private_packages(repository) == []
    (repository / ".git").mkdir()
    (repository / "src").mkdir()
    assert private_packages(repository / "src") == []


@pytest.mark.parametrize("value", ["[@acme/*]", "{a: b}", "[1]"])
def test_a_list_that_cannot_be_read_stops_before_anything_is_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    with pytest.raises(ConfigError):
        private_packages(_config(tmp_path, f"private_packages: {value}\n"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sbombox_core.generate.generate_with_report", lambda *a, **k: pytest.fail("generated"))
    result = CliRunner().invoke(app, ["generate"])
    assert result.exit_code == 2
    assert '"@acme/*"' in result.output


def test_generate_passes_the_list_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return SimpleNamespace(sbom=Sbom(format="cyclonedx", spec_version="1.6"), ecosystems=["npm"], generator="npm sbom")

    monkeypatch.setattr("sbombox_core.generate.generate_with_report", fake)
    monkeypatch.setattr("sbombox_core.serialize.serialize_sbom", lambda *a: "{}")
    monkeypatch.chdir(_config(tmp_path, 'private_packages: ["@acme/*"]\n'))
    assert CliRunner().invoke(app, ["generate"]).exit_code == 0
    assert seen["private_packages"] == ["@acme/*"]
