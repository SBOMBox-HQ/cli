"""Tests for VEX output - :mod:`sbombox_core.vex`.

Verifies CycloneDX VEX generation, parsing VEX statements from documents,
and valid VEX status values.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from sbombox_core.model.vex import VexJustification, VexStatement, VexStatus
from sbombox_core.vex import parse_vex_statements, vex_to_csaf, vex_to_cyclonedx, vex_to_openvex

# ---------------------------------------------------------------------------
# test_generate_vex_cyclonedx
# ---------------------------------------------------------------------------


def test_generate_vex_cyclonedx():
    """Generate CycloneDX VEX; verify structure."""
    statements = [
        VexStatement(
            vulnerability_id="CVE-2022-24999",
            status=VexStatus.NOT_AFFECTED,
            justification="vulnerable_code_not_present",
            details="The vulnerable code is not present in this product.",
            timestamp=datetime.now(UTC),
        ),
        VexStatement(
            vulnerability_id="CVE-2023-12345",
            status=VexStatus.AFFECTED,
            details="This product is affected by the vulnerability.",
            timestamp=datetime.now(UTC),
        ),
    ]

    vex_doc = vex_to_cyclonedx(statements)

    assert vex_doc["bomFormat"] == "CycloneDX"
    assert "vulnerabilities" in vex_doc
    assert len(vex_doc["vulnerabilities"]) == 2
    assert vex_doc["vulnerabilities"][0]["id"] == "CVE-2022-24999"
    assert vex_doc["vulnerabilities"][1]["id"] == "CVE-2023-12345"


# ---------------------------------------------------------------------------
# test_parse_vex_statements
# ---------------------------------------------------------------------------


def test_parse_vex_statements():
    """Parse VEX statements from a CycloneDX VEX document."""
    cdx_vex_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "vulnerabilities": [
            {
                "id": "CVE-2022-24999",
                "analysis": {
                    "state": "not_affected",
                    "justification": "vulnerable_code_not_present",
                    "detail": "The vulnerable code is not present.",
                },
            },
            {
                "id": "CVE-2023-12345",
                "analysis": {
                    "state": "affected",
                    "detail": "Product is affected.",
                },
            },
        ],
    }

    statements = parse_vex_statements(cdx_vex_doc)

    assert len(statements) == 2
    assert statements[0].vulnerability_id == "CVE-2022-24999"
    assert statements[0].status == VexStatus.NOT_AFFECTED
    assert statements[1].vulnerability_id == "CVE-2023-12345"
    assert statements[1].status == VexStatus.AFFECTED


# ---------------------------------------------------------------------------
# test_vex_status_values
# ---------------------------------------------------------------------------


def test_vex_status_values():
    """Verify valid VEX statuses."""
    # All four canonical VEX statuses should be defined
    assert VexStatus.NOT_AFFECTED == "not_affected"
    assert VexStatus.AFFECTED == "affected"
    assert VexStatus.FIXED == "fixed"
    assert VexStatus.UNDER_INVESTIGATION == "under_investigation"

    # Verify we can create statements with each status
    for status in VexStatus:
        stmt = VexStatement(
            vulnerability_id="CVE-TEST",
            status=status,
        )
        assert stmt.status == status


# ---------------------------------------------------------------------------
# CycloneDX vocabulary and strict document parsing
# ---------------------------------------------------------------------------

from sbombox_core.vex import VexParseError, parse_vex_document  # noqa: E402


def test_export_uses_cyclonedx_states():
    statements = [
        VexStatement(vulnerability_id="CVE-1", status=VexStatus.AFFECTED, justification="component_not_present"),
        VexStatement(vulnerability_id="CVE-2", status=VexStatus.FIXED),
        VexStatement(vulnerability_id="CVE-3", status=VexStatus.UNDER_INVESTIGATION),
        VexStatement(vulnerability_id="CVE-4", status=VexStatus.NOT_AFFECTED, justification="component_not_present"),
        VexStatement(vulnerability_id="CVE-5", status=VexStatus.NOT_AFFECTED, justification="requires_configuration"),
    ]
    vulns = {v["id"]: v["analysis"] for v in vex_to_cyclonedx(statements)["vulnerabilities"]}
    assert vulns["CVE-1"] == {"state": "exploitable"}
    assert vulns["CVE-2"]["state"] == "resolved"
    assert vulns["CVE-3"]["state"] == "in_triage"
    assert vulns["CVE-4"]["justification"] == "code_not_present"
    assert vulns["CVE-5"]["justification"] == "requires_configuration"


def test_export_drops_invalid_responses():
    stmt = VexStatement(vulnerability_id="CVE-1", status=VexStatus.AFFECTED, response=["update", "call us"])
    assert vex_to_cyclonedx([stmt])["vulnerabilities"][0]["analysis"]["response"] == ["update"]


def test_parse_document_detects_openvex():
    doc = parse_vex_document({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {"vulnerability": {"name": "CVE-1"}, "status": "fixed", "justification": "component_not_present"},
            {"vulnerability": "CVE-2", "status": "not_affected", "justification": "component_not_present"},
        ],
    })
    assert doc.format == "openvex"
    assert doc.statements[0].status == VexStatus.FIXED
    assert doc.statements[0].justification is None
    assert doc.statements[1].justification == "component_not_present"


def test_parse_document_cdx_false_positive():
    doc = parse_vex_document({"bomFormat": "CycloneDX", "vulnerabilities": [
        {"id": "CVE-1", "analysis": {"state": "false_positive"}},
    ]})
    assert doc.statements[0].status == VexStatus.NOT_AFFECTED
    assert doc.statements[0].justification == "component_not_present"


def test_parse_document_collects_all_errors():
    with pytest.raises(VexParseError) as exc:
        parse_vex_document({"bomFormat": "CycloneDX", "vulnerabilities": [
            {"id": "CVE-1", "analysis": {"state": "nope"}},
            {"analysis": {"state": "resolved"}},
        ]})
    assert len(exc.value.errors) == 2


def _everything() -> list[VexStatement]:
    """One of each: about all of the product, about some packages, with what each format has no field for."""
    lib, other = "pkg:npm/%40acme/lib@1.0.0", "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=arm64&distro=debian-12"
    return [
        VexStatement(vulnerability_id="CVE-2026-0001", status="not_affected", products=[lib],
                     justification="vulnerable_code_not_in_execute_path", details="The parser is never called."),
        VexStatement(vulnerability_id="CVE-2026-0001", status="affected", products=[other], response=["update"]),
        VexStatement(vulnerability_id="CVE-2026-0002", status="not_affected", justification="component_not_present"),
        VexStatement(vulnerability_id="CVE-2026-0003", status="not_affected", justification="requires_configuration",
                     details="Off by default.\n\nSee the manual.", expires_at="2099-01-31T00:00:00+00:00"),
        VexStatement(vulnerability_id="CVE-2026-0004", status="affected", response=["workaround_available", "will_not_fix"],
                     details="Turn the proxy off."),
        VexStatement(vulnerability_id="CVE-2026-0005", status="affected"),
        VexStatement(vulnerability_id="CVE-2026-0006", status="affected", response=["rollback"]),
        VexStatement(vulnerability_id="CVE-2026-0007", status="affected", response=["can_not_fix"]),
        VexStatement(vulnerability_id="CVE-2026-0008", status="affected", details="Patch in 2.0."),
        VexStatement(vulnerability_id="GHSA-aaaa-bbbb-cccc", status="fixed", products=[lib, other]),
        VexStatement(vulnerability_id="CVE-2026-0010", status="fixed", details="Since 1.4.", response=["update"]),
        VexStatement(vulnerability_id="CVE-2026-0011", status="under_investigation"),
        VexStatement(vulnerability_id="CVE-2026-0012", status="under_investigation", details="Looking.", products=[lib]),
        VexStatement(vulnerability_id="CVE-2026-0013", status="not_affected"),
        VexStatement(vulnerability_id="CVE-2026-0014", status="affected", products=["urn:acme:part:7"]),
    ]  # fmt: skip


def _said(statements: list[VexStatement]) -> list[tuple]:
    return sorted(
        (s.vulnerability_id, s.status.value, s.justification or "", sorted(s.response), s.details or "",
         str(s.expires_at or ""), sorted(s.products))
        for s in statements
    )  # fmt: skip


@pytest.mark.parametrize("write", [vex_to_openvex, vex_to_csaf, vex_to_cyclonedx])
def test_every_format_imports_back_as_it_was(write):
    document = json.loads(json.dumps(write(_everything())))
    expected = _everything()
    if write is vex_to_cyclonedx:  # it has one word for both
        expected[2].justification = "vulnerable_code_not_present"
    assert _said(parse_vex_document(document).statements) == _said(expected)


@pytest.mark.parametrize("write", [vex_to_openvex, vex_to_csaf])
def test_an_expired_statement_is_left_out_of_a_format_without_expiry_dates(write):
    document = write([
        VexStatement(vulnerability_id="CVE-1999-0001", status="not_affected", expires_at="2020-01-01T00:00:00Z"),
        VexStatement(vulnerability_id="CVE-1999-0002", status="not_affected", expires_at="2099-01-01T00:00:00"),
    ])
    assert [s.vulnerability_id for s in parse_vex_document(document).statements] == ["CVE-1999-0002"]


def test_openvex_has_what_its_schema_demands():
    document = vex_to_openvex(_everything(), product="pkg:generic/acme/gateway", author="Acme")
    assert document["@context"] == "https://openvex.dev/ns/v0.2.0" and document["author"] == "Acme"
    for entry in document["statements"]:
        assert entry["products"][0]["@id"] == "pkg:generic/acme/gateway"
        if entry["status"] == "not_affected":
            assert entry.get("justification", "component_not_present") in {v.value for v in VexJustification}
            assert "justification" in entry or entry["impact_statement"]
        if entry["status"] == "affected":
            assert entry["action_statement"]
    same = vex_to_openvex(_everything(), product="pkg:generic/acme/gateway", author="Acme")
    assert document["@id"] == same["@id"] != vex_to_openvex(_everything()[:3])["@id"]


@pytest.mark.parametrize("write", [vex_to_openvex, vex_to_csaf])
def test_a_decision_for_one_release_names_it(write):
    document = write([VexStatement(vulnerability_id="CVE-2026-0001", status="not_affected", product_version="2.4"),
                      VexStatement(vulnerability_id="CVE-2026-0002", status="not_affected")])  # fmt: skip
    text = json.dumps(document)
    assert ("pkg:generic/product@2.4" if write is vex_to_openvex else "Product 2.4") in text
    assert '"pkg:generic/product"' in text or '"name": "all"' in text


@pytest.mark.parametrize("write", [vex_to_openvex, vex_to_csaf, vex_to_cyclonedx])
@pytest.mark.parametrize("label", ["1.0", "2024.1 rc@1/a+b", "all"])
def test_a_decision_for_one_release_comes_back_for_that_release(write, label):
    """Read as one for every release, "not affected" would hide the vulnerability where it was not decided."""
    said = [VexStatement(vulnerability_id="CVE-2026-0001", status="not_affected", details="Not used.", product_version=label),
            VexStatement(vulnerability_id="CVE-2026-0001", status="affected", details="Update.", product_version="2.0"),
            VexStatement(vulnerability_id="CVE-2026-0002", status="fixed", products=["pkg:npm/a@1"], product_version=label),
            VexStatement(vulnerability_id="CVE-2026-0002", status="affected", details="Update.", products=["pkg:npm/a@1"]),
            VexStatement(vulnerability_id="CVE-2026-0003", status="fixed")]  # fmt: skip

    def seen(statements):
        return sorted((s.vulnerability_id, s.status.value, s.product_version or "", s.products) for s in statements)

    assert seen(parse_vex_document(json.loads(json.dumps(write(said)))).statements) == seen(said)


def test_a_version_in_a_file_of_someone_else_is_part_of_the_package():
    document = vex_to_openvex([VexStatement(vulnerability_id="CVE-2026-0001", status="fixed", product_version="1.0")])
    document.pop("tooling")
    [statement] = parse_vex_document(document).statements
    assert (statement.products, statement.product_version) == (["pkg:generic/product@1.0"], None)


def test_one_statement_of_ours_about_two_releases_is_refused():
    document = vex_to_openvex([VexStatement(vulnerability_id="CVE-2026-0001", status="fixed", product_version="1.0")])
    document["statements"][0]["products"].append({"@id": "pkg:generic/product@2.0"})
    with pytest.raises(VexParseError, match="several releases"):
        parse_vex_document(document)


def test_openvex_subcomponents_are_what_a_statement_is_about():
    entry = {"vulnerability": {"name": "CVE-1"}, "status": "not_affected"}
    product = {"@id": "pkg:oci/image", "subcomponents": [{"@id": "pkg:npm/a@1"}, {"identifiers": {"purl": "pkg:npm/b@1"}}]}

    def products(listed, **document):
        document = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{**entry, "products": listed}], **document}
        return parse_vex_document(document).statements[0].products

    assert products([product]) == ["pkg:npm/a@1", "pkg:npm/b@1"]
    assert products([{"identifiers": {"purl": "pkg:npm/b@1"}}]) == ["pkg:npm/b@1"]
    assert products([{"@id": "pkg:oci/image"}]) == ["pkg:oci/image"]
    assert products([{"@id": "Gateway@1"}], tooling="SBOMBox VEX Generator (https://sbombox.com)") == []
    with pytest.raises(VexParseError, match="no '@id'"):
        products([{"hashes": {"md5": "0"}}])


def _csaf(vulnerability: dict, **tree) -> dict:
    return {
        "document": {"category": "csaf_vex", "csaf_version": "2.0"},
        "product_tree": tree or {
            "branches": [{"category": "vendor", "name": "Red Hat", "branches": [
                {"category": "product_name", "name": "RHEL 9", "product": {"name": "RHEL 9", "product_id": "rhel"}},
                {"category": "product_version", "name": "openssl", "product": {
                    "name": "openssl", "product_id": "openssl",
                    "product_identification_helper": {"purl": "pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64"}}},
            ]}],
            "relationships": [{"category": "default_component_of", "product_reference": "openssl",
                               "relates_to_product_reference": "rhel",
                               "full_product_name": {"name": "openssl in RHEL 9", "product_id": "rhel:openssl"}}],
            "product_groups": [{"group_id": "g", "product_ids": ["rhel:openssl"]}],
        },
        "vulnerabilities": [vulnerability],
    }  # fmt: skip


def test_csaf_of_another_vendor():
    [about] = parse_vex_document(_csaf({
        "cve": "CVE-2026-1", "product_status": {"known_affected": ["rhel:openssl"], "recommended": ["nowhere"]},
        "notes": [{"category": "details", "text": "About the CVE, not the product."}],
        "threats": [{"category": "impact", "details": "Moderate", "group_ids": ["g"]}],
        "remediations": [{"category": "workaround", "details": "Turn it off.", "group_ids": ["g"]}],
    })).statements  # fmt: skip
    assert about.products == ["pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64"]
    assert (about.status, about.response, about.details) == ("affected", ["workaround_available"], "Turn it off.")
    # RHEL 9 is not the project it is imported into.
    [about] = parse_vex_document(_csaf({"cve": "CVE-2026-1", "product_status": {"known_not_affected": ["rhel"]}})).statements
    assert about.products == ["RHEL 9"]


@pytest.mark.parametrize(
    ("document", "problem"),
    [
        ({"document": {"category": "csaf_vex"}}, "no 'vulnerabilities' list"),
        ({"document": {"category": "csaf_security_advisory"}}, "'csaf_security_advisory', not VEX"),
        (_csaf({"product_status": {"fixed": ["rhel"]}}), "missing 'cve' or 'ids'"),
        (_csaf({"cve": "CVE-2026-1", "product_status": {"fixed": ["gone"]}}), "'gone' is not in the product_tree"),
        (_csaf({"cve": "CVE-2026-1", "product_status": {"fixed": ["rhel"], "known_affected": ["rhel"]}}), "both"),
        (_csaf({"cve": "CVE-2026-1", "product_status": {"fixed": ["rhel"]},
                "threats": [{"category": "impact", "details": "x", "group_ids": ["g"] * 3000}]},
               full_product_names=[{"name": "x", "product_id": "rhel"}],
               product_groups=[{"group_id": "g", "product_ids": ["rhel"] * 1000}]), "too often"),
    ],
)  # fmt: skip
def test_csaf_that_cannot_be_read_says_why(document, problem):
    with pytest.raises(VexParseError, match=problem):
        parse_vex_document(document)
