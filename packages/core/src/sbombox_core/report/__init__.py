"""Report generation - output SBOM analysis in various formats.

Supported formats:
    - ``basic`` - short text summary.
    - ``detailed`` - full text report.
    - ``json`` - machine-readable JSON.
    - ``sarif`` - SARIF 2.1.0 for tool integration.
    - ``junit`` - JUnit XML for CI systems.
    - ``html`` - standalone HTML report.

Usage::

    from sbombox_core.report import render
    text = render(score_result, fmt="basic")
"""

from __future__ import annotations

import json
from html import escape
from typing import Any

from sbombox_core.model.results import ComplianceResult, ScoreResult

__all__ = ["render", "render_report"]


def render(
    result: ScoreResult | ComplianceResult,
    fmt: str = "basic",
) -> str:
    """Render a scoring or compliance result to the requested format.

    Args:
        result: A :class:`ScoreResult` or :class:`ComplianceResult`.
        fmt: Output format - ``"basic"``, ``"detailed"``, ``"json"``,
            ``"sarif"``, ``"junit"``, ``"html"``.

    Returns:
        The rendered report as a string.
    """
    fmt_lower = fmt.lower().strip()
    renderer = _RENDERERS.get(fmt_lower)
    if renderer is None:
        raise ValueError(f"Unknown report format: {fmt!r}. Choose from: {', '.join(sorted(_RENDERERS))}")
    return renderer(result)


#: Alias for callers that prefer an explicit verb.
render_report = render


# --------------------------------------------------------- format renderers


def _render_basic(result: ScoreResult | ComplianceResult) -> str:
    """Short text summary."""
    if isinstance(result, ScoreResult):
        if not result.graded:
            return f"SBOM Score: {_ungraded(result)}\nProfile: {result.profile or 'default'}"
        return (
            f"SBOM Score: {result.total}/10 (Grade {result.grade})\n"
            f"Categories: {len(result.categories)}\n"
            f"Profile: {result.profile or 'default'}"
        )
    # ComplianceResult
    return (
        f"Compliance: {result.status}\n"
        f"Profile: {result.profile} {result.profile_version}\n"
        f"Required: {result.required_score}/10 | Optional: {result.optional_score}/10\n"
        f"Overall: {result.overall}/10\n"
        f"Requirements: {len(result.requirements)}"
    )


def _ungraded(result: ScoreResult) -> str:
    reason = "it says the software has no dependencies" if result.states_no_dependencies else "it lists no components"
    return f"not graded, as {reason}"


def _render_detailed(result: ScoreResult | ComplianceResult) -> str:
    """Full text report."""
    lines: list[str] = []
    if isinstance(result, ScoreResult):
        lines.append(f"SBOM Quality Score: {f'{result.total}/10 (Grade {result.grade})' if result.graded else _ungraded(result)}")
        lines.append(f"Profile: {result.profile or 'default'}")
        lines.append(f"Core version: {result.core_version}")
        lines.append("")
        for cat in result.categories:
            lines.append(f"  {cat.name}: {cat.score}/10 (weight {cat.weight})")
            for feat in cat.features:
                lines.append(f"    - {feat.name}: {feat.score}/10 ({feat.numerator}/{feat.denominator})")
    else:
        lines.append(f"Compliance: {result.status}")
        lines.append(f"Profile: {result.profile} {result.profile_version}")
        lines.append(f"Required: {result.required_score}/10 | Optional: {result.optional_score}/10")
        lines.append(f"Overall: {result.overall}/10")
        lines.append("")
        for req in result.requirements:
            status_icon = {"pass": "✓", "partial": "~", "fail": "✗"}.get(req.status, "?")
            lines.append(f"  [{status_icon}] {req.id}: {req.title} ({req.status})")
            if req.message:
                lines.append(f"      {req.message}")
            if req.fix_hint and req.status != "pass":
                lines.append(f"      Fix: {req.fix_hint}")
    return "\n".join(lines)


def _render_json(result: ScoreResult | ComplianceResult) -> str:
    """Machine-readable JSON."""
    return result.model_dump_json(indent=2)


def _render_sarif(result: ScoreResult | ComplianceResult) -> str:
    """SARIF 2.1.0 for tool integration."""
    sarif: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "sbombox-core", "version": result.core_version}},
                "results": [],
            }
        ],
    }

    if isinstance(result, ScoreResult):
        for cat in result.categories:
            for feat in cat.features:
                if feat.score < 7.0:
                    sarif["runs"][0]["results"].append({
                        "ruleId": f"{cat.name}.{feat.name}",
                        "level": "warning" if feat.score >= 4.0 else "error",
                        "message": {"text": f"{feat.name}: {feat.score}/10 ({feat.numerator}/{feat.denominator})"},
                    })
    else:
        for req in result.requirements:
            if req.status != "pass":
                sarif["runs"][0]["results"].append({
                    "ruleId": req.id,
                    "level": "warning" if req.status == "partial" else "error",
                    "message": {"text": req.message or req.title},
                })

    return json.dumps(sarif, indent=2)


def _e(value: Any) -> str:
    """Escape for HTML and XML text and attributes: requirement messages and names can carry SBOM text."""
    return escape(str(value), quote=True)


def _render_junit(result: ScoreResult | ComplianceResult) -> str:
    """JUnit XML for CI systems."""
    lines: list[str] = ['<?xml version="1.0" encoding="UTF-8"?>']

    if isinstance(result, ScoreResult):
        total_tests = sum(len(c.features) for c in result.categories)
        failures = sum(1 for c in result.categories for f in c.features if f.score < 7.0)
        lines.append(f'<testsuites tests="{_e(total_tests)}" failures="{_e(failures)}">')
        lines.append(f'  <testsuite name="sbom-score" tests="{_e(total_tests)}" failures="{_e(failures)}">')
        for cat in result.categories:
            for feat in cat.features:
                name = f"{cat.name}.{feat.name}"
                if feat.score < 7.0:
                    lines.append(f'    <testcase name="{_e(name)}"><failure message="{_e(feat.score)}/10"/></testcase>')
                else:
                    lines.append(f'    <testcase name="{_e(name)}"/>')
        lines.append("  </testsuite>")
    else:
        total_tests = len(result.requirements)
        failures = sum(1 for r in result.requirements if r.status == "fail")
        lines.append(f'<testsuites tests="{_e(total_tests)}" failures="{_e(failures)}">')
        lines.append(
            f'  <testsuite name="compliance-{_e(result.profile)}" tests="{_e(total_tests)}" failures="{_e(failures)}">'
        )
        for req in result.requirements:
            if req.status == "fail":
                lines.append(f'    <testcase name="{_e(req.id)}"><failure message="{_e(req.message)}"/></testcase>')
            elif req.status == "partial":
                lines.append(f'    <testcase name="{_e(req.id)}"><failure message="{_e(req.message)}"/></testcase>')
            else:
                lines.append(f'    <testcase name="{_e(req.id)}"/>')
        lines.append("  </testsuite>")

    lines.append("</testsuites>")
    return "\n".join(lines)


def _render_html(result: ScoreResult | ComplianceResult) -> str:
    """Standalone HTML report."""
    if isinstance(result, ScoreResult):
        body = _html_score(result)
    else:
        body = _html_compliance(result)

    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>SBOMBox Report</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 800px; margin: 2rem auto; padding: 0 1rem; }}
h1 {{ color: #1a1a2e; }} .grade {{ font-size: 3rem; font-weight: bold; }}
.pass {{ color: #2d6a4f; }} .partial {{ color: #e9c46a; }} .fail {{ color: #e76f51; }}
table {{ border-collapse: collapse; width: 100%; }} th, td {{ border: 1px solid #ddd; padding: 0.5rem; text-align: left; }}
</style></head>
<body>{body}</body></html>"""


def _html_score(result: ScoreResult) -> str:
    if not result.graded:
        return f"\n<h1>SBOM Quality Report</h1>\n<p>Not graded: {_e(_ungraded(result).removeprefix('not graded, as '))}.</p>"
    grade_class = "pass" if result.total >= 7 else ("partial" if result.total >= 4 else "fail")
    rows = ""
    for cat in result.categories:
        for feat in cat.features:
            rows += (
                f"<tr><td>{_e(cat.name)}</td><td>{_e(feat.name)}</td><td>{_e(feat.score)}/10</td>"
                f"<td>{_e(feat.numerator)}/{_e(feat.denominator)}</td></tr>"
            )
    return f"""
<h1>SBOM Quality Report</h1>
<p class="grade {_e(grade_class)}">{_e(result.total)}/10 (Grade {_e(result.grade)})</p>
<table><tr><th>Category</th><th>Feature</th><th>Score</th><th>Coverage</th></tr>{rows}</table>"""


def _html_compliance(result: ComplianceResult) -> str:
    status_class = "pass" if result.status == "conforms" else ("partial" if result.status == "minor_gaps" else "fail")
    rows = ""
    for req in result.requirements:
        icon = {"pass": "✓", "partial": "~", "fail": "✗"}.get(req.status, "?")
        rows += (
            f"<tr><td>{_e(icon)}</td><td>{_e(req.id)}</td><td>{_e(req.title)}</td>"
            f'<td class="{_e(req.status)}">{_e(req.status)}</td></tr>'
        )
    return f"""
<h1>Compliance Report</h1>
<p class="grade {_e(status_class)}">{_e(result.status)}</p>
<p>Profile: {_e(result.profile)} {_e(result.profile_version)}</p>
<p>Required: {_e(result.required_score)}/10 | Optional: {_e(result.optional_score)}/10 | \
Overall: {_e(result.overall)}/10</p>
<table><tr><th></th><th>ID</th><th>Requirement</th><th>Status</th></tr>{rows}</table>"""


# --------------------------------------------------------- registry

_RENDERERS = {
    "basic": _render_basic,
    "detailed": _render_detailed,
    "json": _render_json,
    "sarif": _render_sarif,
    "junit": _render_junit,
    "html": _render_html,
}
