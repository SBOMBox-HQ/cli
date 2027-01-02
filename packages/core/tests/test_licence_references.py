"""Every ``LicenseRef`` in an SPDX file we write is defined in it, once.

SPDX lets a document name a licence of its own (``LicenseRef-Acme``) when the
document also says what that licence is. The name means nothing outside it.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from sbombox_core import load
from sbombox_core.aggregate import Part, aggregate
from sbombox_core.diff import diff
from sbombox_core.fix.document import fix_document
from sbombox_core.model.component import Component
from sbombox_core.serialize import serialize_sbom

SPDX = ("spdx-2.3", "spdx-3.0")
NO_TEXT = "The licence text is not available: the source of this SBOM gives only the reference."
REFERENCE = re.compile(r"(?<![A-Za-z0-9.:-])(?:LicenseRef|AdditionRef)-[A-Za-z0-9.-]+")


def _cyclonedx(*licences: list[dict[str, Any]]) -> str:
    components = [
        {"type": "library", "bom-ref": f"p{i}", "name": f"p{i}", "version": "1", "licenses": choices}
        for i, choices in enumerate(licences)
    ]
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})


def _spdx(licences: list[str], definitions: list[dict[str, Any]], namespace: str = "a") -> dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "dataLicense": "CC0-1.0",
        "name": namespace,
        "documentNamespace": f"https://example.com/{namespace}",
        "creationInfo": {"created": "2026-12-31T10:00:00Z", "creators": ["Tool: x-1"]},
        "packages": [
            {
                "SPDXID": f"SPDXRef-{namespace}{i}",
                "name": f"{namespace}{i}",
                "versionInfo": "1",
                "downloadLocation": "NOASSERTION",
                "licenseDeclared": licence,
            }
            for i, licence in enumerate(licences)
        ],
        "hasExtractedLicensingInfos": definitions,
    }


def _read(text: str, fmt: str) -> tuple[dict[str, str], dict[str, tuple[str | None, str]]]:
    """Package name -> its licence, and reference -> (name, text). Fails unless each reference is defined once."""
    document = json.loads(text)
    if fmt == "spdx-2.3":
        packages = {p["name"]: p["licenseDeclared"] for p in document["packages"]}
        entries = document.get("hasExtractedLicensingInfos", [])
        assert len({e["licenseId"] for e in entries}) == len(entries), "defined twice"
        defined = {e["licenseId"]: (e["name"], e["extractedText"]) for e in entries}
        used = {r for p in packages.values() for r in REFERENCE.findall(p)}
        assert all(p["licenseConcluded"] == "NOASSERTION" for p in document["packages"])
        assert used == set(defined)
        return packages, defined
    elements = {e["spdxId"]: e for e in document["@graph"] if "spdxId" in e}
    names = {i: e["name"] for i, e in elements.items() if e["type"] == "software_Package"}
    packages = {
        names[e["from"]]: elements[e["to"][0]]["simplelicensing_licenseExpression"]
        for e in elements.values()
        if e.get("relationshipType") == "hasDeclaredLicense"
    }
    addresses: dict[str, str] = {}
    for element in elements.values():
        if element["type"] == "simplelicensing_LicenseExpression":
            entries = element.get("simplelicensing_customIdToUri", [])
            assert sorted(e["key"] for e in entries) == sorted(
                set(REFERENCE.findall(element["simplelicensing_licenseExpression"]))
            )
            for entry in entries:
                assert addresses.setdefault(entry["key"], entry["value"]) == entry["value"], "defined twice"
    texts = {i for i, e in elements.items() if e["type"] == "simplelicensing_SimpleLicensingText"}
    assert texts == set(addresses.values())
    assert len(texts) == len(addresses)
    return packages, {
        ref: (elements[i].get("name"), elements[i]["simplelicensing_licenseText"]) for ref, i in addresses.items()
    }


def _convert(text: str, fmt: str) -> tuple[dict[str, str], dict[str, tuple[str | None, str]]]:
    return _read(serialize_sbom(load(text), fmt), fmt)


@pytest.mark.parametrize("fmt", SPDX)
def test_a_reference_without_a_definition_gets_one_that_says_so(fmt: str) -> None:
    """Debian's libexif, as syft lists it: "Wrobel" is a licence in its copyright file, whose text syft leaves out."""
    libexif = [{"license": {"id": "BSD-3-Clause"}}, {"license": {"name": "LicenseRef-Wrobel"}}]
    packages, defined = _convert(_cyclonedx(libexif, libexif, [{"license": {"name": "LicenseRef-Wrobel"}}]), fmt)
    assert packages["p0"] == packages["p1"] == "BSD-3-Clause AND LicenseRef-Wrobel"
    assert packages["p2"] == "LicenseRef-Wrobel"
    assert defined == {"LicenseRef-Wrobel": ("NOASSERTION" if fmt == "spdx-2.3" else None, NO_TEXT)}


@pytest.mark.parametrize("fmt", SPDX)
@pytest.mark.parametrize(
    ("expression", "written"),
    [
        ("LicenseRef-Acme", "LicenseRef-Acme"),
        ("mit and LicenseRef-Acme", "MIT AND LicenseRef-Acme"),
        ("LicenseRef-Acme OR (MIT AND LicenseRef-B)", "LicenseRef-Acme OR (MIT AND LicenseRef-B)"),
        ("LicenseRef-Acme WITH Classpath-exception-2.0", "LicenseRef-Acme WITH Classpath-exception-2.0"),
    ],
)
def test_references_inside_an_expression_are_defined(expression: str, written: str, fmt: str) -> None:
    packages, defined = _convert(_cyclonedx([{"expression": expression}]), fmt)
    assert packages["p0"] == written
    assert {text for _, text in defined.values()} == {NO_TEXT}


@pytest.mark.parametrize("fmt", SPDX)
def test_the_text_we_have_is_used(fmt: str) -> None:
    acme = {"license": {"name": "LicenseRef-Acme", "text": {"content": "Pay us."}}}
    packages, defined = _convert(_cyclonedx([{"license": {"name": "LicenseRef-Acme"}}], [acme]), fmt)
    assert packages == {"p0": "LicenseRef-Acme", "p1": "LicenseRef-Acme"}
    assert defined["LicenseRef-Acme"][1] == "Pay us."


DEFINITIONS = [
    {"licenseId": "LicenseRef-1", "name": "Acme EULA", "extractedText": "Pay us.\n\nLicenseName: is not a tag here."},
    {"licenseId": "LicenseRef-2", "extractedText": "Do as you like."},
]
LICENCES = ["MIT AND LicenseRef-1", "LicenseRef-1", "LicenseRef-2", "LicenseRef-1 OR LicenseRef-2"]


def _tag_value() -> str:
    lines = ["SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT", "DocumentName: a"]
    for i, licence in enumerate(LICENCES):
        lines += [f"PackageName: a{i}", f"SPDXID: SPDXRef-a{i}", "PackageVersion: 1"]
        lines += [f"PackageLicenseDeclared: {licence}"]
    for entry in DEFINITIONS:
        lines += [f"LicenseID: {entry['licenseId']}", f"ExtractedText: <text>{entry['extractedText']}</text>"]
        lines += [f"LicenseName: {entry.get('name', 'NOASSERTION')}", "LicenseComment: <text>PackageName: no</text>"]
    return "\n".join(lines) + "\n"


def _rdf() -> str:
    inventory = "".join(
        f'<spdx:Package rdf:about="https://example.com/a#SPDXRef-a{i}"><spdx:name>a{i}</spdx:name>'
        f"<spdx:versionInfo>1</spdx:versionInfo><spdx:licenseDeclared>{licence}</spdx:licenseDeclared></spdx:Package>"
        for i, licence in enumerate(LICENCES)
    )
    definitions = "".join(
        '<spdx:hasExtractedLicensingInfo><spdx:ExtractedLicensingInfo rdf:about="https://example.com/a#'
        f'{e["licenseId"]}"><spdx:licenseId>{e["licenseId"]}</spdx:licenseId>'
        f"<spdx:extractedText>{e['extractedText']}</spdx:extractedText>"
        + (f"<spdx:name>{e['name']}</spdx:name>" if "name" in e else "")
        + "</spdx:ExtractedLicensingInfo></spdx:hasExtractedLicensingInfo>"
        for e in DEFINITIONS
    )
    return (
        '<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        'xmlns:spdx="http://spdx.org/rdf/terms#"><spdx:SpdxDocument rdf:about="https://example.com/a#SPDXRef-DOCUMENT">'
        f"<spdx:specVersion>SPDX-2.3</spdx:specVersion>{definitions}</spdx:SpdxDocument>{inventory}</rdf:RDF>"
    )


@pytest.mark.parametrize("source", ["json", "tag-value", "rdf", "spdx-2.3", "spdx-3.0"])
@pytest.mark.parametrize("fmt", SPDX)
def test_the_definitions_of_the_input_are_kept(source: str, fmt: str) -> None:
    text = {"tag-value": _tag_value, "rdf": _rdf}.get(source, lambda: json.dumps(_spdx(LICENCES, DEFINITIONS)))()
    if source.startswith("spdx-"):  # what we write, read again
        text = serialize_sbom(load(text), source)
    packages, defined = _convert(text, fmt)
    assert packages == {f"a{i}": licence for i, licence in enumerate(LICENCES)}
    assert defined == {
        "LicenseRef-1": ("Acme EULA", DEFINITIONS[0]["extractedText"]),
        "LicenseRef-2": ("NOASSERTION" if fmt == "spdx-2.3" else None, "Do as you like."),
    }


@pytest.mark.parametrize("fmt", SPDX)
def test_a_missing_text_stays_missing_when_read_again(fmt: str) -> None:
    once = serialize_sbom(load(_cyclonedx([{"license": {"name": "LicenseRef-Wrobel"}}])), fmt)
    assert _convert(once, fmt) == _read(once, fmt)
    assert NO_TEXT not in serialize_sbom(load(once), "cyclonedx-1.6")


@pytest.mark.parametrize("fmt", SPDX)
def test_documents_may_use_one_reference_for_different_licences(fmt: str) -> None:
    parts = [
        Part(
            n,
            "1",
            load(json.dumps(_spdx(["MIT AND LicenseRef-1"], [{"licenseId": "LicenseRef-1", "extractedText": t}], n))),
        )
        for n, t in (("a", "Pay us."), ("b", "Do as you like."), ("c", "Pay us."))
    ]
    packages, defined = _read(serialize_sbom(aggregate(parts, Component(name="suite", version="1")), fmt), fmt)
    texts = {n: defined[REFERENCE.findall(packages[n])[0]][1] for n in ("a0", "b0", "c0")}
    assert texts == {"a0": "Pay us.", "b0": "Do as you like.", "c0": "Pay us."}
    assert len(defined) == 2


OTHER = "DocumentRef-other:LicenseRef-Acme"
LINK = {"externalDocumentId": "DocumentRef-other", "spdxDocument": "https://example.com/other", "checksum": {"algorithm": "SHA1", "checksumValue": "d6a770ba38583ed4bb4525bd96e50461655d2759"}}  # fmt: skip


@pytest.mark.parametrize("fmt", SPDX)
def test_a_licence_of_a_document_nobody_names_becomes_one_of_this_document(fmt: str) -> None:
    packages, defined = _convert(_cyclonedx([{"expression": OTHER}], [{"expression": f"MIT OR {OTHER}"}]), fmt)
    own = "LicenseRef-DocumentRef-other-LicenseRef-Acme"
    assert packages == {"p0": own, "p1": f"MIT OR {own}"}
    assert list(defined) == [own]
    assert defined[own][0] == OTHER
    assert "does not say which" in defined[own][1]


def test_the_document_a_licence_is_from_goes_with_it() -> None:
    document = {**_spdx([OTHER, f"MIT OR {OTHER}"], []), "externalDocumentRefs": [LINK]}
    written = json.loads(serialize_sbom(load(json.dumps(document)), "spdx-2.3"))
    assert [p["licenseDeclared"] for p in written["packages"]] == [OTHER, f"MIT OR {OTHER}"]
    assert written["externalDocumentRefs"] == [LINK]
    assert "hasExtractedLicensingInfos" not in written

    graph = serialize_sbom(load(json.dumps(document)), "spdx-3.0")
    again = serialize_sbom(load(graph), "spdx-3.0")
    for text in (graph, again):
        said = [e for e in json.loads(text)["@graph"] if e["type"] == "simplelicensing_LicenseExpression" and "Acme" in e["simplelicensing_licenseExpression"]]
        assert len(said) == 2
        assert all([(i["key"], i["value"]) for i in e["simplelicensing_customIdToUri"]] == [(OTHER, "https://example.com/other#LicenseRef-Acme")] for e in said)
    # SPDX 3 gives no digest of that document, and SPDX 2.3 does not allow a link without one.
    back = json.loads(serialize_sbom(load(graph), "spdx-2.3"))
    assert "externalDocumentRefs" not in back
    assert "LicenseRef-DocumentRef-other-LicenseRef-Acme" in {e["licenseId"] for e in back["hasExtractedLicensingInfos"]}


def test_two_documents_of_one_name_stay_apart() -> None:
    parts = []
    for name, uri in (("a", "https://example.com/1"), ("b", "https://example.com/2"), ("c", "https://example.com/1")):
        document = {**_spdx([OTHER], [], name), "externalDocumentRefs": [{**LINK, "spdxDocument": uri}]}
        parts.append(Part(name, "1", load(json.dumps(document))))
    written = json.loads(serialize_sbom(aggregate(parts, Component(name="suite", version="1")), "spdx-2.3"))
    links = {e["externalDocumentId"]: e["spdxDocument"] for e in written["externalDocumentRefs"]}
    found = {p["name"]: links[p["licenseDeclared"].partition(":")[0]] for p in written["packages"] if p["name"] in ("a0", "b0", "c0")}
    assert found == {"a0": "https://example.com/1", "b0": "https://example.com/2", "c0": "https://example.com/1"}
    assert len(links) == 2


def test_tag_value_links_are_all_read() -> None:
    lines = ["SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT", "DocumentName: d", "DocumentNamespace: https://example.com/d",
             "ExternalDocumentRef: DocumentRef-other https://example.com/other SHA1: d6a770ba38583ed4bb4525bd96e50461655d2759",
             "ExternalDocumentRef: DocumentRef-more https://example.com/more SHA1:d6a770ba38583ed4bb4525bd96e50461655d2759",
             "Creator: Tool: x-1", "Created: 2026-12-31T10:00:00Z", "", "PackageName: p", "SPDXID: SPDXRef-p", "PackageDownloadLocation: NOASSERTION",
             f"PackageLicenseDeclared: {OTHER} AND DocumentRef-more:LicenseRef-B"]  # fmt: skip
    written = json.loads(serialize_sbom(load("\n".join(lines)), "spdx-2.3"))
    assert [e["spdxDocument"] for e in written["externalDocumentRefs"]] == ["https://example.com/other", "https://example.com/more"]


@pytest.mark.parametrize("fmt", SPDX)
def test_packages_without_a_main_component_are_what_the_document_describes(fmt: str) -> None:
    text = serialize_sbom(load(_cyclonedx([], [], [])), fmt)
    if fmt == "spdx-2.3":
        about = [r["relatedSpdxElement"] for r in json.loads(text)["relationships"] if r["relationshipType"] == "DESCRIBES"]
    else:
        about = next(e["rootElement"] for e in json.loads(text)["@graph"] if e["type"] == "software_Sbom")
    assert len(about) == 3
    again = load(text)  # and none of them becomes the main one when it is read
    assert again.metadata.component is None
    assert [c.name for c in again.components] == ["p0", "p1", "p2"]


def test_spdx_3_defines_an_addition_and_spdx_2_cannot() -> None:
    text = _cyclonedx([{"expression": "GPL-2.0-only WITH AdditionRef-Acme"}])
    packages, defined = _convert(text, "spdx-3.0")
    assert packages["p0"] == "GPL-2.0-only WITH AdditionRef-Acme"
    assert defined == {"AdditionRef-Acme": (None, NO_TEXT)}
    # SPDX 2.3 has no AdditionRef: the whole becomes a licence of the document's own.
    packages, defined = _convert(text, "spdx-2.3")
    assert packages["p0"] == "LicenseRef-GPL-2.0-only-WITH-AdditionRef-Acme"
    name, said = defined[packages["p0"]]
    assert name == "GPL-2.0-only WITH AdditionRef-Acme"
    assert "GPL-2.0-only WITH AdditionRef-Acme" in said
    assert NO_TEXT in said


def test_the_text_of_an_addition_survives_in_spdx_2() -> None:
    graph = json.loads(serialize_sbom(load(_cyclonedx([{"expression": "MIT WITH AdditionRef-Acme"}])), "spdx-3.0"))
    for element in graph["@graph"]:
        if element["type"] == "simplelicensing_SimpleLicensingText":
            element["simplelicensing_licenseText"] = "You may also sing."
    _, defined = _convert(json.dumps(graph), "spdx-3.0")
    assert defined["AdditionRef-Acme"][1] == "You may also sing."
    _, defined = _convert(json.dumps(graph), "spdx-2.3")
    assert "You may also sing." in defined["LicenseRef-MIT-WITH-AdditionRef-Acme"][1]


@pytest.mark.parametrize("fmt", SPDX)
@pytest.mark.parametrize(
    ("name", "written"),
    [
        ("Net-SNMP", "Net-SNMP"),  # the licence library would write LicenseRef-scancode-net-snmp
        ("LicenseRef-KDE-Accepted-GPL", "LicenseRef-KDE-Accepted-GPL"),
        ("LicenseRef-GPL", "LicenseRef-GPL"),
        ("Assembly-exception", "LicenseRef-Assembly-exception"),
        ("LicenseRef-foo_bar", "LicenseRef-foo-bar"),
        ("MIT AND LicenseRef-foo_bar", "MIT AND LicenseRef-foo-bar"),
        ("MIT/X11", "LicenseRef-MIT-X11"),
    ],
)
def test_no_reference_appears_from_nowhere(name: str, written: str, fmt: str) -> None:
    packages, _ = _convert(_cyclonedx([{"license": {"name": name}}]), fmt)
    assert packages["p0"] == written


def test_fix_defines_the_references_of_packages_files_and_snippets() -> None:
    document = _spdx(["mit AND LicenseRef-1", "LicenseRef-KDE-Accepted-GPL", "net-snmp"], [DEFINITIONS[0]])
    document["packages"][0]["licenseInfoFromFiles"] = ["LicenseRef-File"]
    document["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "f", "licenseInfoInFiles": ["LicenseRef-File", "MIT"]}]
    document["snippets"] = [
        {"SPDXID": "SPDXRef-s", "licenseConcluded": "MIT OR LicenseRef-Snippet OR DocumentRef-x:LicenseRef-Other"}
    ]
    fixed = fix_document(json.dumps(document), rules=["normalize-licenses"])
    written = json.loads(fixed.text)
    assert [p["licenseDeclared"] for p in written["packages"]] == [
        "MIT AND LicenseRef-1",
        "LicenseRef-KDE-Accepted-GPL",
        "Net-SNMP",
    ]
    added = [e["licenseId"] for e in written["hasExtractedLicensingInfos"]]
    assert written["hasExtractedLicensingInfos"][0] == DEFINITIONS[0]
    assert sorted(added) == ["LicenseRef-1", "LicenseRef-File", "LicenseRef-KDE-Accepted-GPL", "LicenseRef-Snippet"]
    assert {e["extractedText"] for e in written["hasExtractedLicensingInfos"][1:]} == {NO_TEXT}
    assert any("LicenseRef" in note for note in fixed.notes)


def test_a_definition_is_no_difference_between_two_sboms() -> None:
    """The licence is the same; only what the document says about it differs."""
    one, two = (_spdx(["MIT AND LicenseRef-1"], d) for d in ([], [DEFINITIONS[0]]))
    result = diff(load(json.dumps(one)), load(json.dumps(two)))
    assert "references" not in result.model_dump_json()


def test_spdx_tools_finds_nothing_wrong() -> None:
    parser = pytest.importorskip("spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser")
    validator = pytest.importorskip("spdx_tools.spdx.validation.document_validator")
    text = _cyclonedx(
        [{"license": {"name": "LicenseRef-Wrobel"}}, {"license": {"id": "MIT"}}],
        [{"expression": "GPL-2.0-only WITH AdditionRef-Acme"}],
        [{"license": {"name": "Net-SNMP"}}],
        [{"license": {"name": "GPL"}}],
    )
    with_root = load(text)
    with_root.metadata.component = Component(name="app", version="1", bom_ref="app")
    linked = {**_spdx([OTHER, "MIT"], []), "externalDocumentRefs": [LINK]}
    for sbom in (with_root, load(text), load(json.dumps(linked)), load(_cyclonedx([{"expression": OTHER}], []))):
        document = json.loads(serialize_sbom(sbom, "spdx-2.3"))
        messages = validator.validate_full_spdx_document(parser.JsonLikeDictParser().parse(document))
        assert [m.validation_message for m in messages] == []
