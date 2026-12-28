"""Fixing a file must not lose or change anything the fixes do not touch."""

from __future__ import annotations

import json

import pytest
from sbombox_core.fix.document import fix_document


def _cyclonedx() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "lifecycles": [{"phase": "build"}],
            "component": {"type": "application", "name": "app", "version": "1", "bom-ref": "root"},
        },
        "components": [
            {
                "type": "library", "name": "outer", "version": "1.0.0", "purl": "pkg:npm/outer@1.0.0", "bom-ref": "a",
                "licenses": [{"license": {"id": "MIT", "url": "https://example.com/mit", "acknowledgement": "declared"}}],
                "externalReferences": [{"type": "vcs", "url": "https://example.com/outer"}],
                "evidence": {"occurrences": [{"location": "package.json"}]},
                "components": [{"type": "library", "name": "inner", "version": "2.0.0", "purl": "pkg:npm/inner@2.0.0"}],
            },
            {
                "type": "library", "name": "outer", "version": "1.0.0", "purl": "pkg:npm/outer@1.0.0", "bom-ref": "b",
                "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
            },
            {"type": "library", "name": "user", "version": "3.0.0", "purl": "pkg:npm/user@3.0.0", "bom-ref": "c",
             "licenses": [{"expression": "mit or apache-2.0"}]},
        ],
        "services": [{"name": "payments", "bom-ref": "s"}],
        "dependencies": [
            {"ref": "root", "dependsOn": ["a", "b", "c"]}, {"ref": "a", "dependsOn": ["c"]},
            {"ref": "b", "dependsOn": []}, {"ref": "c", "dependsOn": ["b"]},
        ],
        "compositions": [{"aggregate": "complete", "assemblies": ["a", "b"]}],
        "vulnerabilities": [
            {"id": "CVE-2020-8203", "affects": [{"ref": "b"}], "analysis": {"state": "not_affected"}},
        ],
        "annotations": [{"subjects": ["b"], "text": "checked"}],
    }


def test_everything_the_fixes_do_not_touch_is_kept() -> None:
    source = _cyclonedx()
    result = fix_document(json.dumps(source))
    fixed = json.loads(result.text)

    assert {change.rule for change in result.changes} == {"normalize-licenses", "deduplicate"}
    assert result.lossless
    assert fixed["services"] == source["services"]
    assert fixed["metadata"] == source["metadata"]
    outer, user = fixed["components"]
    assert outer["evidence"] == source["components"][0]["evidence"]
    assert outer["externalReferences"] == source["components"][0]["externalReferences"]
    assert outer["components"] == source["components"][0]["components"]
    assert outer["licenses"] == source["components"][0]["licenses"]
    assert user["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    # The same BOM, one version on.
    assert (fixed["serialNumber"], fixed["version"]) == (source["serialNumber"], 2)


def test_a_merged_duplicate_keeps_its_data_and_every_reference_to_it() -> None:
    fixed = json.loads(fix_document(json.dumps(_cyclonedx())).text)
    assert fixed["components"][0]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
    assert fixed["dependencies"] == [
        {"ref": "root", "dependsOn": ["a", "c"]}, {"ref": "a", "dependsOn": ["c"]}, {"ref": "c", "dependsOn": ["a"]},
    ]
    assert fixed["vulnerabilities"][0]["affects"] == [{"ref": "a"}]
    assert fixed["compositions"][0]["assemblies"] == ["a"]
    assert fixed["annotations"][0]["subjects"] == ["a"]


def test_a_second_run_changes_nothing() -> None:
    once = fix_document(json.dumps(_cyclonedx())).text
    twice = fix_document(once)
    assert twice.changes == [] and twice.text == once


def test_an_entry_the_parser_skips_stays_in_the_file_and_does_not_shift_the_others() -> None:
    source = _cyclonedx()
    source["components"].insert(0, {"type": "library", "version": "9"})  # no name: not readable
    fixed = json.loads(fix_document(json.dumps(source)).text)
    assert fixed["components"][0] == {"type": "library", "version": "9"}
    assert fixed["components"][2]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]


def test_a_signature_that_no_longer_matches_is_removed_and_reported() -> None:
    source = _cyclonedx()
    source["signature"] = {"algorithm": "ES256", "value": "abc"}
    result = fix_document(json.dumps(source))
    assert "signature" not in json.loads(result.text)
    assert any("signature" in note for note in result.notes)


def test_spdx_keeps_files_annotations_and_relationships() -> None:
    source = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "app",
        "documentNamespace": "https://example.com/app-1",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: x-1", "Organization: Acme"]},
        "packages": [
            {"SPDXID": "SPDXRef-root", "name": "app", "downloadLocation": "NOASSERTION"},
            {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1", "downloadLocation": "NOASSERTION",
             "licenseConcluded": "mit", "licenseDeclared": "NOASSERTION", "copyrightText": "(c) A"},
            {"SPDXID": "SPDXRef-a2", "name": "a", "versionInfo": "1", "downloadLocation": "https://example.com/a.tgz",
             "licenseConcluded": "NOASSERTION"},
        ],
        "files": [{"SPDXID": "SPDXRef-f", "fileName": "a.js", "checksums": []}],
        "annotations": [{"annotator": "Person: B", "comment": "ok"}],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-root"},
            {"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"},
            {"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a2"},
            {"spdxElementId": "SPDXRef-a2", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-f"},
        ],
    }
    fixed = json.loads(fix_document(json.dumps(source)).text)
    assert fixed["files"] == source["files"] and fixed["annotations"] == source["annotations"]
    assert fixed["creationInfo"] == source["creationInfo"]
    assert [p["SPDXID"] for p in fixed["packages"]] == ["SPDXRef-root", "SPDXRef-a"]
    package = fixed["packages"][1]
    assert (package["licenseConcluded"], package["copyrightText"]) == ("MIT", "(c) A")
    assert package["downloadLocation"] == "https://example.com/a.tgz"
    assert fixed["relationships"][-1]["spdxElementId"] == "SPDXRef-a"
    assert len(fixed["relationships"]) == 3
    assert fixed["documentNamespace"].startswith("https://example.com/app-1-")


@pytest.mark.parametrize("text", [
    '<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"><components><component type="library">'
    "<name>a</name><version>1</version></component></components></bom>",
])
def test_other_formats_are_converted_and_say_so(text: str) -> None:
    result = fix_document(text)
    assert not result.lossless
    assert [c["name"] for c in json.loads(result.text)["components"]] == ["a"]
