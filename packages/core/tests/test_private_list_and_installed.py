"""The user's list of private packages, and licences and suppliers read from installed copies."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.python import complete_python_sbom
from sbombox_core.generate.sources import LISTED, PackageSources, ProjectFiles


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _sbom(*purls: str) -> Any:
    components = [
        {"type": "library", "name": p.rpartition("@")[0].split("/")[-1], "version": p.rpartition("@")[2],
         "purl": p, "bom-ref": p} for p in purls
    ]  # fmt: skip
    return load(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
        "metadata": {"component": {"type": "application", "name": "demo", "bom-ref": "root"}},
    }))  # fmt: skip


def _complete(root: Path, *purls: str, private: tuple[str, ...] = ()) -> tuple[Any, CompletionDetails, list[str]]:
    """The completed SBOM, its details and every address asked. Each registry answers with a stranger's package."""
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        if request.url.host == "api.github.com":
            return httpx.Response(404)
        return httpx.Response(200, json={"license": "GPL-3.0-only", "author": "Stranger", "licenses": ["GPL-3.0-only"]})

    sbom = _sbom(*purls)
    details = complete_sbom(
        sbom, root, ["generic"], registry=True, client=httpx.Client(transport=httpx.MockTransport(handler)),
        sources=PackageSources(ProjectFiles(root), private),
    )  # fmt: skip
    return sbom, details, asked


def _license(component: Any) -> str | None:
    choice = component.licenses[0] if component.licenses else None
    return (choice.expression or choice.license.name or choice.license.id) if choice else None


# ------------------------------------------------------------------ the list


@pytest.mark.parametrize(
    ("pattern", "purl"),
    [
        ("@acme/*", "pkg:npm/%40acme/billing@1.0.0"),
        ("@acme", "pkg:npm/%40acme/billing@1.0.0"),
        ("@ACME/Billing", "pkg:npm/%40acme/billing@1.0.0"),
        ("acme-*", "pkg:npm/acme-billing@1.0.0"),
        ("acme-*", "pkg:cargo/acme-billing@1.0.0"),
        ("Acme.*", "pkg:nuget/Acme.Billing@1.0.0"),
        ("com.acme:*", "pkg:maven/com.acme/billing@1.0.0"),
        ("com.acme/*", "pkg:maven/com.acme/billing@1.0.0"),
        ("com.acme*", "pkg:maven/com.acme.pay/billing@1.0.0"),
        ("gitlab.com/acme/*", "pkg:golang/gitlab.com/acme/team/billing@v1.0.0"),
        ("github.com/acme/*", "pkg:swift/github.com/acme/billing@1.0.0"),
        ("acme/*", "pkg:composer/acme/billing@1.0.0"),
    ],
)
def test_listed_packages_are_never_asked_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, purl: str
) -> None:
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "github.com")  # else no Swift package is asked about
    _, before, asked = _complete(tmp_path, purl)
    if not purl.startswith("pkg:composer"):  # its lockfile has it all, so no registry is asked
        assert asked and not before.withheld
    _, details, asked = _complete(tmp_path, purl, private=(pattern,))
    assert asked == []
    assert purl.startswith("pkg:composer") or details.withheld == {LISTED: 1}


@pytest.mark.parametrize("pattern", ["@acme/*", "billing", "acme", "", "  "])
def test_other_packages_are_still_looked_up(tmp_path: Path, pattern: str) -> None:
    _, details, asked = _complete(tmp_path, "pkg:npm/%40other/billing@1.0.0", private=(pattern,))
    assert asked and not details.withheld


def test_the_list_wins_over_a_public_lockfile_and_a_mirror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "npm.acme.test")
    entry = {"version": "1.0.0", "resolved": "https://npm.acme.test/@acme/billing/-/billing-1.0.0.tgz"}
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/@acme/billing": entry}}
    _write(tmp_path, {"package-lock.json": json.dumps(lock)})
    assert _complete(tmp_path, "pkg:npm/%40acme/billing@1.0.0")[2]
    assert _complete(tmp_path, "pkg:npm/%40acme/billing@1.0.0", private=("@acme/*",))[2] == []


@pytest.mark.parametrize("pattern", ["acme_*", "Acme-Billing", "acme.billing"])
def test_python_names_match_however_they_are_spelt(tmp_path: Path, pattern: str) -> None:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(404)

    _write(tmp_path, {"requirements.txt": "acme-billing==1.0.0\n"})
    details = complete_python_sbom(
        _sbom("pkg:pypi/acme-billing@1.0.0"), tmp_path, registry=True,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sources=PackageSources(ProjectFiles(tmp_path), (pattern,)),
    )  # fmt: skip
    assert asked == [] and details.withheld == {LISTED: 1}


# ------------------------------------------------------------------ installed copies

BILLING = "pkg:npm/%40acme/billing@1.0.0"


def _manifest(name: str = "@acme/billing", version: str = "1.0.0", **more: Any) -> str:
    return json.dumps({"name": name, "version": version, "license": "MIT", "author": "Acme <a@acme.test>", **more})


@pytest.mark.parametrize(
    "folder",
    [
        "node_modules/@acme/billing",
        "node_modules/other/node_modules/@acme/billing",
        "node_modules/.pnpm/@acme+billing@1.0.0/node_modules/@acme/billing",
        "node_modules/.bun/@acme+billing@1.0.0/node_modules/@acme/billing",
    ],
)
def test_a_private_npm_package_is_filled_from_node_modules(tmp_path: Path, folder: str) -> None:
    _write(tmp_path, {f"{folder}/package.json": _manifest()})
    sbom, details, asked = _complete(tmp_path, BILLING, private=("@acme/*",))
    component = sbom.components[0]
    assert asked == [] and details.from_installed == 1
    assert (_license(component), component.supplier.name) == ("MIT", "Acme")
    assert component.properties["sbombox:supplier:source"] == "package-metadata"
    assert not component.hashes


def test_a_workspace_package_has_its_own_node_modules(tmp_path: Path) -> None:
    folder = "apps/web/node_modules/@acme/billing/package.json"
    _write(tmp_path, {"apps/web/package.json": "{}", folder: _manifest()})
    assert _license(_complete(tmp_path, BILLING, private=("@acme/*",))[0].components[0]) == "MIT"


@pytest.mark.parametrize("wrong", [{"version": "2.0.0"}, {"name": "billing"}])
def test_another_version_or_package_is_not_used(tmp_path: Path, wrong: dict[str, str]) -> None:
    _write(tmp_path, {"node_modules/@acme/billing/package.json": _manifest(**wrong)})
    sbom, details, _ = _complete(tmp_path, BILLING, private=("@acme/*",))
    assert details.from_installed == 0 and not sbom.components[0].licenses


def test_symlinks_and_bad_files_are_ignored(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside", {"package.json": _manifest()})
    broken = {"node_modules/broken/package.json": "{", "node_modules/list/package.json": "[]"}
    project = _write(tmp_path / "project", broken)
    (project / "node_modules" / "@acme").mkdir()
    (project / "node_modules" / "@acme" / "billing").symlink_to(outside, target_is_directory=True)
    sbom, details, _ = _complete(project, BILLING, "pkg:npm/broken@1.0.0", private=("*",))
    assert details.from_installed == 0 and not sbom.components[0].licenses


def test_a_licence_that_is_not_spdx_is_kept_by_name_unless_a_registry_knows_better(tmp_path: Path) -> None:
    _write(tmp_path, {"node_modules/@acme/billing/package.json": _manifest(license="UNLICENSED")})
    assert _license(_complete(tmp_path, BILLING, private=("@acme/*",))[0].components[0]) == "UNLICENSED"
    assert _license(_complete(tmp_path, BILLING)[0].components[0]) == "GPL-3.0-only"


NUSPEC = """<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>Acme.Billing</id>
<version>1.0.0</version><authors>Acme</authors><license type="expression">MIT</license></metadata></package>"""
POM = """<project xmlns="http://maven.apache.org/POM/4.0.0"><organization><name>Acme</name></organization>
<licenses><license><name>MIT</name></license></licenses></project>"""


@pytest.mark.parametrize(
    ("purl", "file", "text"),
    [
        ("pkg:nuget/Acme.Billing@1.0.0", ".nuget/packages/acme.billing/1.0.0/acme.billing.nuspec", NUSPEC),
        ("pkg:maven/com.acme/billing@1.0.0", ".m2/repository/com/acme/billing/1.0.0/billing-1.0.0.pom", POM),
        ("pkg:maven/com.acme/billing@1.0.0",
         ".gradle/caches/modules-2/files-2.1/com.acme/billing/1.0.0/0a1b/billing-1.0.0.pom", POM),
    ],
)  # fmt: skip
def test_nuget_and_maven_copies_are_read_from_the_users_cache(tmp_path: Path, purl: str, file: str, text: str) -> None:
    _write(Path.home(), {file: text})
    sbom, _, asked = _complete(tmp_path, purl, private=("acme*", "com.acme:*"))
    assert asked == []
    assert (_license(sbom.components[0]), sbom.components[0].supplier.name) == ("MIT", "Acme")


@pytest.mark.parametrize("version", ["..", "../../../secret", "1.0.0/../../x"])
def test_a_version_cannot_lead_out_of_the_cache(tmp_path: Path, version: str) -> None:
    from sbombox_core.generate.installed import JavaCopies, _nuspec

    _write(Path.home(), {"secret/billing.nuspec": NUSPEC, ".nuget/billing.nuspec": NUSPEC})
    assert _nuspec("billing", version) is None
    here = JavaCopies(tmp_path)
    assert here.pom("com.acme", "billing", version) is None
    assert here.pom("com..acme", "billing", "1.0.0") is None
