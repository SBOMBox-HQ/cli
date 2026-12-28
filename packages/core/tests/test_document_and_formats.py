"""What an SBOM says about itself, and what each output format keeps."""

from __future__ import annotations

import json
import re

import pytest
from sbombox_core import check_compliance, parse_sbom
from sbombox_core.generate.document import DocumentInfo, describe_document
from sbombox_core.model.component import Component
from sbombox_core.model.sbom import Sbom
from sbombox_core.serialize import FORMATS, serialize_sbom
from sbombox_core.util.links import repository_url

CI = ("GITHUB_REPOSITORY_OWNER", "CI_PROJECT_ROOT_NAMESPACE", "BITBUCKET_WORKSPACE")


@pytest.fixture(autouse=True)
def _no_ci(monkeypatch):
    for name in CI:
        monkeypatch.delenv(name, raising=False)


def _sbom(root="app"):
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    sbom = parse_sbom(json.dumps(document))
    sbom.metadata.component = Component(name=root, bom_ref="root")
    return sbom


# ------------------------------------------------------------- document fields


def test_nothing_is_made_up(tmp_path):
    sbom = _sbom()
    describe_document(sbom, None, tmp_path, phase="pre-build")
    assert sbom.metadata.authors == []
    assert sbom.metadata.manufacture is None
    assert sbom.metadata.licenses == []
    assert sbom.metadata.component.supplier is None
    assert sbom.metadata.lifecycles == ["pre-build"]


def test_configured_author_wins_over_ci(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY_OWNER", "acme-bot")
    sbom = _sbom()
    describe_document(sbom, DocumentInfo(author="Acme Ltd", sbom_license="CC0-1.0"), tmp_path, phase="pre-build")
    assert [a.name for a in sbom.metadata.authors] == ["Acme Ltd"]
    assert sbom.metadata.manufacture.name == "Acme Ltd"
    assert sbom.metadata.licenses[0].expression == "CC0-1.0"

    person = _sbom()
    describe_document(person, DocumentInfo(author="Jane Doe <jane@acme.com>"), tmp_path, phase="pre-build")
    assert (person.metadata.authors[0].name, person.metadata.authors[0].email) == ("Jane Doe", "jane@acme.com")
    assert person.metadata.manufacture is None


@pytest.mark.parametrize("name", CI)
def test_ci_names_the_author(tmp_path, monkeypatch, name):
    monkeypatch.setenv(name, "acme")
    sbom = _sbom()
    describe_document(sbom, None, tmp_path, phase="pre-build")
    assert sbom.metadata.authors[0].name == "acme"


@pytest.mark.parametrize(
    ("file", "text", "supplier"),
    [
        ("package.json", '{"name": "app", "author": "Acme <x@acme.com> (https://acme.com)"}', "Acme"),
        ("package.json", '{"name": "app", "author": {"name": "Acme"}}', "Acme"),
        ("Cargo.toml", '[package]\nname = "app"\nauthors = ["Jo <jo@x.io>", "Al"]', "Jo, Al"),
        ("pyproject.toml", '[project]\nname = "app"\nauthors = [{name = "Acme"}]', "Acme"),
        ("pyproject.toml", '[tool.poetry]\nauthors = ["Acme <a@b.c>"]', "Acme"),
        ("pom.xml", "<project><organization><name>Acme</name></organization></project>", "Acme"),
        ("app.csproj", "<Project><PropertyGroup><Company>Acme</Company></PropertyGroup></Project>", "Acme"),
        ("package.json", '{"name": "app", "author": 7, "contributors": {"a": 1}}', None),
    ],
)
def test_supplier_comes_from_the_manifest(tmp_path, file, text, supplier):
    (tmp_path / file).write_text(text)
    sbom = _sbom()
    describe_document(sbom, None, tmp_path, phase="pre-build")
    root = sbom.metadata.component
    assert (root.supplier.name if root.supplier else None) == supplier


@pytest.mark.parametrize("url", ["git@github.com:acme/app.git", "https://github.com/acme/app", "ssh://git@github.com/acme/app"])
def test_supplier_inferred_from_the_repository_is_marked(tmp_path, url):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text(f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {url}\n[branch "main"]\n')
    (tmp_path / "sub").mkdir()
    sbom = _sbom()
    describe_document(sbom, None, tmp_path / "sub", phase="pre-build")
    root = sbom.metadata.component
    assert root.supplier.name == "acme"
    assert root.properties["sbombox:supplier:source"] == "repository-owner"

    describe_document(sbom, DocumentInfo(supplier="Acme Ltd"), tmp_path, phase="pre-build")
    assert root.supplier.name == "Acme Ltd"
    assert "sbombox:supplier:source" not in root.properties


# --------------------------------------------------------------------- formats

FULL = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {
        "timestamp": "2026-12-27T10:00:00+05:30",
        "lifecycles": [{"phase": "build"}],
        "tools": {"components": [{"type": "application", "group": "anchore", "name": "syft", "version": "1.57.1"}]},
        "manufacturer": {"name": "Acme Ltd"},
        "licenses": [{"license": {"id": "CC0-1.0"}}],
        "component": {"type": "application", "bom-ref": "root", "name": "app", "version": "1"},
    },
    "services": [{"bom-ref": "s", "name": "api", "endpoints": ["https://a.example"], "authenticated": False}],
    "externalReferences": [{"type": "vcs", "url": "https://github.com/acme/app"}],
    "components": [
        {
            "type": "library", "bom-ref": "pkg:npm/%40a/b@1?x=1", "group": "@a", "name": "b", "version": "1",
            "purl": "pkg:npm/%40a/b@1", "cpe": "cpe:2.3:a:a:b:1:*:*:*:*:*:*:*", "supplier": {"name": "A"},
            "licenses": [{"license": {"name": "Acme Commercial", "text": {"content": "Pay us."}}}],
            "hashes": [{"alg": "SHA3-256", "content": "a" * 64}, {"alg": "SHA-512", "content": "b" * 128}],
            "externalReferences": [
                {"type": "website", "url": "https://b.example"},
                {"type": "distribution", "url": "https://r.example/b-1.tgz"},
            ],
        },
        {"type": "library", "bom-ref": "pkg:npm/%40a/b@1?x=2", "name": "c", "version": "2",
         "licenses": [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}]},
    ],
    "dependencies": [
        {"ref": "root", "dependsOn": ["pkg:npm/%40a/b@1?x=1"]},
        {"ref": "pkg:npm/%40a/b@1?x=1", "dependsOn": ["pkg:npm/%40a/b@1?x=2"]},
    ],
}  # fmt: skip


def _again(fmt: str) -> Sbom:
    return parse_sbom(serialize_sbom(parse_sbom(json.dumps(FULL)), fmt))


@pytest.mark.parametrize("fmt", FORMATS)
def test_every_format_keeps_the_components(fmt):
    again = _again(fmt)
    b, c = again.components
    assert b.purl == "pkg:npm/%40a/b@1"
    assert b.cpe.startswith("cpe:2.3:a:a:b")
    assert b.supplier.name == "A"
    assert {h.alg.value for h in b.hashes} == {"SHA3-256", "SHA-512"}
    assert b.licenses[0].license.name == "Acme Commercial"
    assert b.licenses[0].license.text == "Pay us."
    assert c.licenses[0].expression == "MIT OR Apache-2.0"
    # "b" is the only direct dependency, "c" is not
    graph = {d.ref: d.depends_on for d in again.dependencies}
    assert graph[again.metadata.component.bom_ref] == [b.bom_ref]
    assert graph[b.bom_ref] == [c.bom_ref]
    assert {r.url for r in b.external_references} >= {"https://b.example", "https://r.example/b-1.tgz"}


@pytest.mark.parametrize("fmt", ["cyclonedx-1.6", "cyclonedx-1.7", "spdx-2.3", "spdx-3.0"])
def test_every_format_keeps_the_author_tool_and_context(fmt):
    text = serialize_sbom(parse_sbom(json.dumps(FULL)), fmt)
    results = {r.id: r.status for r in check_compliance(parse_sbom(text), profile="cisa-2026").requirements}
    named = {k: v for k, v in results.items() if any(w in k for w in ("author", "tool", "context", "timestamp"))}
    assert named, results
    assert set(named.values()) == {"pass"}, named


def test_cyclonedx_keeps_services_references_and_acknowledgement():
    doc = json.loads(serialize_sbom(parse_sbom(json.dumps(FULL)), "cyclonedx-1.6"))
    assert doc["services"][0]["authenticated"] is False
    assert doc["externalReferences"] == [{"type": "vcs", "url": "https://github.com/acme/app"}]
    assert doc["metadata"]["licenses"] == [{"license": {"id": "CC0-1.0"}}]
    assert doc["components"][1]["licenses"] == [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}]
    older = json.loads(serialize_sbom(parse_sbom(json.dumps(FULL)), "cyclonedx-1.5"))
    assert "acknowledgement" not in json.dumps(older)


def test_cyclonedx_never_mixes_expressions_and_ids():
    sbom = parse_sbom(json.dumps(FULL))
    sbom.components[0] = Component(name="b", licenses=[{"expression": "MIT OR ISC"}, {"license": {"id": "Zlib"}}])
    sbom.components[1] = Component(name="c", licenses=[{"expression": "MIT OR ISC"}, {"license": {"name": "Ours"}}])
    b, c = json.loads(serialize_sbom(sbom))["components"]
    assert b["licenses"] == [{"expression": "(MIT OR ISC) AND Zlib"}]
    assert c["licenses"] == [{"license": {"name": "MIT OR ISC"}}, {"license": {"name": "Ours"}}]


def test_spdx_2_ids_are_valid_and_distinct():
    doc = json.loads(serialize_sbom(parse_sbom(json.dumps(FULL)), "spdx-2.3"))
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(set(ids)) == 3
    assert all(re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", i) for i in ids)
    known = {*ids, "SPDXRef-DOCUMENT"}
    assert all({r["spdxElementId"], r["relatedSpdxElement"]} <= known for r in doc["relationships"])
    assert doc["creationInfo"]["created"] == "2026-12-27T04:30:00Z"
    assert doc["creationInfo"]["creators"] == ["Tool: syft-1.57.1", "Organization: Acme Ltd"]
    package = doc["packages"][1]
    assert package["licenseDeclared"] == "LicenseRef-Acme-Commercial"
    assert package["licenseConcluded"] == "NOASSERTION"
    assert doc["hasExtractedLicensingInfos"][0]["extractedText"] == "Pay us."


def test_spdx_3_refers_only_to_elements_it_has():
    doc = json.loads(serialize_sbom(parse_sbom(json.dumps(FULL)), "spdx-3.0"))
    ids = [e.get("spdxId") or e["@id"] for e in doc["@graph"]]
    assert len(ids) == len(set(ids))
    text = json.dumps(doc["@graph"])
    assert set(re.findall(r'"(https://sbombox\.com/spdx/[^"]+|_:[^"]+)"', text)) <= set(ids)


def test_unknown_format_is_refused():
    with pytest.raises(ValueError, match=r"spdx-4\.0"):
        serialize_sbom(_sbom(), "spdx-4.0")


@pytest.mark.parametrize(
    ("written", "address"),
    [
        ("git+https://github.com/acme/x.git", "https://github.com/acme/x"),
        ("git+ssh://git@github.com/acme/x.git", "https://github.com/acme/x"),
        ("git@gitlab.com:acme/deep/x.git", "https://gitlab.com/acme/deep/x"),
        ("git://github.com/acme/x.git#main", "https://github.com/acme/x"),
        ("github:acme/x", "https://github.com/acme/x"),
        ("acme/x", "https://github.com/acme/x"),
        ("scm:git:https://github.com/acme/x", "https://github.com/acme/x"),
        ("https://github.com/acme/x/tree/main/packages/y/", "https://github.com/acme/x/tree/main/packages/y"),
        ("https://user:secret@example.com/x", None),
        ("javascript:alert(1)", None),
        ("file:///etc/passwd", None),
        (None, None),
        ("x" * 500, None),
    ],
)
def test_repository_addresses(written, address):
    assert repository_url(written) == address
