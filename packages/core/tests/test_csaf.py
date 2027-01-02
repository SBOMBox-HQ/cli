"""CSAF 2.0: VEX and security advisory documents pass the schema and profile rules."""

from __future__ import annotations

from sbombox_core.csaf import Advisory, Product, Publisher, advisory_to_csaf, validate, vex_to_csaf
from sbombox_core.model.vex import VexStatement

PUB = Publisher(name="Acme Devices", namespace="https://acme.example", contact_details="psirt@acme.example")
PRODUCT = Product(key="gw", vendor="Acme Devices", name="Gateway", version="2026.12", purl="pkg:generic/acme/gateway@2026.12")


def _stmts():
    return [
        VexStatement(vulnerability_id="CVE-2021-44228", status="not_affected",
                     justification="vulnerable_code_not_in_execute_path", details="JNDI lookups disabled."),
        VexStatement(vulnerability_id="CVE-2024-1234", status="affected", response=["update"], details="Update to 2026.12.1."),
        VexStatement(vulnerability_id="GHSA-xxxx-yyyy-zzzz", status="fixed"),
        VexStatement(vulnerability_id="CVE-2025-9999", status="under_investigation", details="Checking reachability."),
    ]


def test_vex_document_is_valid():
    doc = vex_to_csaf(_stmts(), product=PRODUCT, publisher=PUB, tracking_id="ACME-VEX-GW-2026.12")
    assert validate(doc) == []
    assert doc["document"]["category"] == "csaf_vex"
    pid = doc["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"]["product_id"]
    by_id = {v.get("cve") or v["ids"][0]["text"]: v for v in doc["vulnerabilities"]}
    assert by_id["CVE-2021-44228"]["product_status"] == {"known_not_affected": [pid]}
    assert by_id["CVE-2021-44228"]["flags"][0]["label"] == "vulnerable_code_not_in_execute_path"
    assert by_id["CVE-2024-1234"]["remediations"][0]["category"] == "vendor_fix"
    assert by_id["GHSA-xxxx-yyyy-zzzz"]["ids"][0]["system_name"] == "GHSA"


def test_a_statement_about_a_package_is_not_made_about_the_whole_product():
    lib, other = "pkg:npm/lib@1.0.0", "pkg:npm/other@2.0.0"
    doc = vex_to_csaf([
        VexStatement(vulnerability_id="CVE-2024-1234", status="affected", products=[lib], timestamp="2026-01-01T00:00:00Z"),
        VexStatement(vulnerability_id="CVE-2024-1234", status="not_affected", products=[other], timestamp="2026-01-02T00:00:00Z"),
        VexStatement(vulnerability_id="CVE-2024-1234", status="fixed", products=[other], timestamp="2025-01-01T00:00:00Z"),
    ], product=PRODUCT, publisher=PUB)  # fmt: skip
    assert validate(doc) == []
    [vuln] = doc["vulnerabilities"]
    purls = {p["product_id"]: p["product_identification_helper"]["purl"] for p in doc["product_tree"]["full_product_names"]}
    about = {r["full_product_name"]["product_id"]: purls[r["product_reference"]] for r in doc["product_tree"]["relationships"]}
    status = {key: [about[p] for p in ids] for key, ids in vuln["product_status"].items()}
    assert status == {"known_affected": [lib], "known_not_affected": [other]}


def test_validator_catches_profile_violations():
    doc = vex_to_csaf(_stmts(), product=PRODUCT, publisher=PUB)
    doc["vulnerabilities"][0].pop("threats", None)
    doc["vulnerabilities"][0].pop("flags", None)
    doc["vulnerabilities"][1]["product_status"]["known_affected"] = ["CSAFPID-9999"]
    problems = validate(doc)
    assert any("6.1.27.9" in p for p in problems)
    assert any("6.1.1" in p for p in problems)
    assert validate({"document": {}}) and validate({"document": {"csaf_version": "1.0"}})


def test_security_advisory_is_valid():
    fixed = Product(key="gw-fixed", vendor="Acme Devices", name="Gateway", version="2026.12.1")
    adv = Advisory(
        tracking_id="ACME-SA-2026-0007", title="Gateway: remote code execution in log handling",
        summary="A crafted log line can execute code on the gateway.", products=[PRODUCT, fixed],
        vulnerabilities=[{"id": "CVE-2024-1234", "title": "RCE", "known_affected": ["gw"], "fixed": ["gw-fixed"],
                          "remediation": "Update to 2026.12.1.",
                          "cvss": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                   "baseScore": 9.8, "baseSeverity": "CRITICAL"},
                          "cwe": {"id": "CWE-94", "name": "Improper Control of Generation of Code"}}],
        revision_history=[{"date": "2026-11-30T10:00:00Z", "number": "1", "summary": "Initial."},
                          {"date": "2026-12-01T10:00:00Z", "number": "2", "summary": "Added fixed version."}],
        tlp="clear",
    )
    doc = advisory_to_csaf(adv, PUB)
    assert validate(doc) == []
    assert doc["document"]["tracking"]["version"] == "2"
    assert doc["vulnerabilities"][0]["scores"][0]["cvss_v3"]["baseScore"] == 9.8
    assert doc["document"]["distribution"]["tlp"]["label"] == "WHITE"  # CSAF 2.0 does not know CLEAR
    doc["document"]["distribution"]["tlp"]["label"] = "CLEAR"
    assert "CLEAR" in validate(doc)[0]
