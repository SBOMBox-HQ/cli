"""A registry's namesake is not mistaken for the package used, and Swift's Git packages are not looked up."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.python import complete_python_sbom

if TYPE_CHECKING:
    from pathlib import Path

OURS, THEIRS = hashlib.sha512(b"ours"), hashlib.sha512(b"theirs")


def _sbom(purl: str) -> Any:
    name, _, version = purl.rpartition("@")
    component = {"type": "library", "name": name.split("/")[-1], "version": version, "purl": purl, "bom-ref": purl}
    return load(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [component],
        "metadata": {"component": {"type": "application", "name": "demo", "bom-ref": "root"}},
    }))  # fmt: skip


def _client(answers: dict[str, Any], asked: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        body = answers.get(request.url.host)
        if isinstance(body, str):
            return httpx.Response(200, text=body)
        return httpx.Response(200, json=body) if body is not None else httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _integrity(digest: Any) -> str:
    return "sha512-" + base64.b64encode(digest.digest()).decode()


@pytest.mark.parametrize(("published", "same"), [(OURS, True), (THEIRS, False)])
def test_an_npm_answer_about_another_archive_is_not_used(tmp_path: Path, published: Any, same: bool) -> None:
    lock = {"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/billing": {"version": "1.0.0", "integrity": _integrity(OURS)},
    }}  # fmt: skip
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    answers = {
        "registry.npmjs.org": {"license": "MIT", "author": "Someone", "dist": {"integrity": _integrity(published)}},
        "api.deps.dev": {"licenses": ["MIT"]},
    }
    sbom = _sbom("pkg:npm/billing@1.0.0")
    details = complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=_client(answers, []))
    [component] = sbom.components
    assert bool(component.licenses) is same
    assert bool(component.supplier) is same
    assert component.author == ("Someone" if same else None)
    assert details.mismatched == ([] if same else ["billing 1.0.0"])
    assert details.from_registry == same
    assert component.hashes[0].content == OURS.hexdigest()


@pytest.mark.parametrize(("files", "same"), [(["ours", "theirs"], True), (["theirs"], False), ([], True)])
def test_a_pypi_answer_without_the_locked_file_is_not_used(tmp_path: Path, files: list[str], same: bool) -> None:
    def sha(text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()

    (tmp_path / "requirements.txt").write_text(f"billing==1.0.0 --hash=sha256:{sha('ours')}\n")
    urls = [{"packagetype": "sdist", "digests": {"sha256": sha(f)}} for f in files]
    answers = {"pypi.org": {"info": {"license_expression": "MIT", "author": "Someone", "summary": "x"}, "urls": urls}}
    sbom = _sbom("pkg:pypi/billing@1.0.0")
    details = complete_python_sbom(sbom, tmp_path, registry=True, client=_client(answers, []))
    [component] = sbom.components
    assert bool(component.licenses) is same
    assert bool(component.supplier) is same
    assert details.mismatched == ([] if same else ["billing 1.0.0"])


def test_a_swift_package_in_the_public_index_is_looked_up(tmp_path: Path) -> None:
    index = ["https://github.com/Vapor/console-kit.git"]
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(200, json=index) if "PackageList" in str(request.url) else httpx.Response(200, text="Apache License\n  Version 2.0, January 2004")

    sbom = _sbom("pkg:swift/github.com/vapor/console-kit@1.0.0")
    sbom.components += _sbom("pkg:swift/github.com/acme/billing@1.0.0").components
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        details = complete_sbom(sbom, tmp_path, ["swift"], registry=True, client=client)
    assert [bool(c.licenses) for c in sbom.components] == [True, False]
    assert details.withheld == {"github.com": 1}
    assert not any("acme" in url for url in asked)


@pytest.mark.parametrize(
    ("package", "mirrors", "looked_up"),
    [
        ("github.com/acme/billing", "", False),
        ("github.com/acme/billing", "github.com/other", False),
        ("github.com/acme/billing", "github.com", True),
        ("github.com/acme/billing", "github.com/Acme", True),
        ("github.com/apple/swift-nio", "", True),
        ("github.com/apple-fork/swift-nio", "", False),
    ],
)
@pytest.mark.parametrize("locked", [True, False])
def test_a_swift_package_is_looked_up_only_if_its_owner_is_known_to_be_public(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package: str, mirrors: str, looked_up: bool, locked: bool
) -> None:
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", mirrors)
    if locked:
        pin = {"identity": "x", "location": f"https://{package}.git", "state": {"version": "1.0.0"}}
        (tmp_path / "Package.resolved").write_text(json.dumps({"version": 2, "pins": [pin]}))
    asked: list[str] = []
    sbom = _sbom(f"pkg:swift/{package}@1.0.0")
    answers = {"raw.githubusercontent.com": "Apache License\n  Version 2.0, January 2004"}
    details = complete_sbom(sbom, tmp_path, ["swift"], registry=True, client=_client(answers, asked))
    index = "https://raw.githubusercontent.com/SwiftPackageIndex/PackageList/main/packages.json"
    assert bool([url for url in asked if url != index]) is looked_up  # reading the whole index names no package
    assert bool(sbom.components[0].licenses) is looked_up
    assert details.withheld == ({} if looked_up else {"github.com": 1})
    assert sbom.components[0].supplier.name == package.split("/")[1]  # read from the address, asking no one


def test_a_swift_package_is_written_as_its_address_is(tmp_path: Path) -> None:
    pin = {"identity": "sparkle", "location": "https://github.com/sparkle-project/Sparkle.git", "state": {"version": "2.3.0"}}
    (tmp_path / "Package.resolved").write_text(json.dumps({"version": 2, "pins": [pin]}))
    sbom = _sbom("pkg:swift/github.com/sparkle-project/sparkle@2.3.0")
    complete_sbom(sbom, tmp_path, ["swift"])
    assert [c.purl for c in sbom.components] == ["pkg:swift/github.com/sparkle-project/Sparkle@2.3.0"]


def test_an_orb_of_circleci_is_not_the_program_it_installs(tmp_path: Path) -> None:
    (tmp_path / ".circleci").mkdir()
    (tmp_path / ".circleci" / "config.yml").write_text("version: 2.1\norbs:\n  node: circleci/node@6.1.0\n")
    sbom = _sbom("pkg:npm/x@1.0.0")
    complete_sbom(sbom, tmp_path, ["npm"])
    assert [c.cpe for c in sbom.components if "circleci" in (c.purl or "")] == [None]
