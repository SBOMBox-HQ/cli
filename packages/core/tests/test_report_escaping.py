"""Report renderers escape text that can come from an SBOM."""
from __future__ import annotations

from xml.etree import ElementTree

from sbombox_core.model.results import ComplianceResult, RequirementResult
from sbombox_core.report import render

HOSTILE = '<script>alert(1)</script>" onload="x'


def _result() -> ComplianceResult:
    return ComplianceResult(
        profile="ntia-2021", run_id="r1", status="partial",
        requirements=[RequirementResult(id="NTIA-1", title=HOSTILE, status="fail", message=HOSTILE)],
    )


def test_html_report_escapes_requirement_text() -> None:
    html = render(_result(), "html")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_junit_report_is_well_formed_with_hostile_messages() -> None:
    xml = render(_result(), "junit")
    root = ElementTree.fromstring(xml.split("\n", 1)[1])
    assert root.find(".//failure").get("message") == HOSTILE
