"""``sbombox scan``: reports, exit codes and what is left out."""

from __future__ import annotations

import json
from datetime import date
from typing import TYPE_CHECKING, Any

import pytest
from sbombox_cli.main import app
from sbombox_core.enrich.client import RegistryUnreachableError
from sbombox_core.vulns import scan as scanner
from sbombox_core.vulns.scan import Finding, ScanResult, SupportNotice
from typer.testing import CliRunner

if TYPE_CHECKING:
    from pathlib import Path

SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "components": [
        {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
        {"type": "library", "name": "secret", "version": "1", "purl": "pkg:npm/%40acme/secret@1"},
    ],
}  # fmt: skip


def _found() -> ScanResult:
    return ScanResult(
        findings=[
            Finding("CVE-2026-1", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "HIGH", 7.2, "Bad [thing]", "4.17.21",
                    ["GHSA-aaaa"], exploited=True),
            Finding("CVE-2026-2", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MEDIUM", 5.3, "Worse"),
        ],
        support=[SupportNotice("Django 4.2", "django", "4.2.1", "pkg:pypi/django@4.2.1", True, date(2026, 4, 30), "6.0")],
        checked=1, unchecked={"no version": 2},
    )  # fmt: skip


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    (tmp_path / "sbom.json").write_text(json.dumps(SBOM))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SBOMBOX_PRIVATE_PACKAGES", raising=False)
    asked: dict[str, Any] = {}

    def scan(sbom: Any, **options: Any) -> ScanResult:
        asked.update(options, private=[c.name for c in sbom.components if options["withheld"](c)])
        return _found()

    monkeypatch.setattr(scanner, "scan", scan)

    def invoke(*args: str) -> Any:
        result = CliRunner().invoke(app, ["scan", "sbom.json", *args])
        result.asked = asked
        return result

    return invoke


def test_the_table_says_what_is_wrong_and_what_was_not_checked(run: Any) -> None:
    result = run()
    assert result.exit_code == 0
    for text in ("High 7.2 exploited", "4.17.21", "Django 4.2", "Ended 30 Apr 2026", "1 package checked", "Not checked: 2"):
        assert text in result.stdout


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--fail-on", "critical"], 0), (["--fail-on", "high"], 1), (["--fail-on", "low"], 1),
        (["--fail-on", "exploited"], 1), (["--fail-on", "exploited", "--ignore", "ghsa-aaaa"], 0),
        (["--fail-on", "medium", "--only-fixed", "--ignore", "CVE-2026-1"], 0), (["--fail-on", "bad"], 2),
        (["--format", "xml"], 2), (["--platform", "linux/arm64"], 2),
    ],
)  # fmt: skip
def test_exit_codes(run: Any, args: list[str], code: int) -> None:
    assert run(*args).exit_code == code


def test_json_on_stdout_is_only_the_report(run: Any) -> None:
    report = json.loads(run("--format", "json", "--fail-on", "high").stdout)
    assert report["summary"]["by_severity"] == {"high": 1, "medium": 1}
    assert report["vulnerabilities"][0]["fixed_in"] == "4.17.21"
    assert report["support"][0]["date"] == "2026-04-30"


def test_sarif_for_code_scanning(run: Any, tmp_path: Path) -> None:
    assert run("--format", "sarif", "-o", "out.sarif").exit_code == 0
    [entry] = json.loads((tmp_path / "out.sarif").read_text())["runs"]
    assert [r["level"] for r in entry["results"]] == ["error", "warning"]
    assert entry["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "7.2"
    assert entry["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "sbom.json"


def test_the_repository_can_ignore_a_vulnerability_and_it_is_counted(run: Any, tmp_path: Path) -> None:
    (tmp_path / ".sbombox.yml").write_text("ignore_vulnerabilities: [CVE-2026-1]\n")
    result = run("--fail-on", "high")
    assert result.exit_code == 0
    assert "Ignored: 1" in result.stdout
    (tmp_path / ".sbombox.yml").write_text("ignore_vulnerabilities: CVE-2026-1\n")
    assert run().exit_code == 2


def test_private_packages_are_withheld(run: Any, tmp_path: Path) -> None:
    (tmp_path / ".sbombox.yml").write_text('private_packages: ["@acme/*"]\n')
    assert run().asked["private"] == ["secret"]


def test_a_swift_package_of_the_public_index_is_not_private(run: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from sbombox_core.enrich.client import RegistryClient

    asked: list[str] = []

    def fetch(self: Any, url: str, **_: Any) -> Any:
        asked.append(url)
        return SimpleNamespace(value=["https://github.com/sparkle-project/Sparkle.git"])

    monkeypatch.setattr(RegistryClient, "fetch", fetch)
    components = [
        {"type": "library", "name": n, "version": "2.3.0", "purl": f"pkg:swift/github.com/{owner}/{n}@2.3.0"}
        for owner, n in (("sparkle-project", "Sparkle"), ("acme", "secret"))
    ]
    (tmp_path / "sbom.json").write_text(json.dumps({**SBOM, "components": components}))
    assert run().asked["private"] == ["secret"]
    assert len(asked) == 1 and "acme" not in asked[0]


def test_no_answer_is_not_a_pass(run: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def unreachable(*_: Any, **__: Any) -> ScanResult:
        raise RegistryUnreachableError("api.osv.dev: no network")

    monkeypatch.setattr(scanner, "scan", unreachable)
    result = run()
    assert result.exit_code == 4
    assert "nothing was checked" in result.stderr


def test_a_file_that_is_not_an_sbom_is_an_error(run: Any, tmp_path: Path) -> None:
    (tmp_path / "sbom.json").write_text("{}")
    assert run().exit_code == 4
