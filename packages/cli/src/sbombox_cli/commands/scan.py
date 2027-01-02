"""``sbombox scan`` - known vulnerabilities and unsupported versions, found on this machine.

The SBOM is never uploaded and no account is needed. The names and versions of
its public packages are sent to OSV (osv.dev); private ones are left out.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

if TYPE_CHECKING:
    from collections.abc import Callable

    from sbombox_core.vulns.scan import Finding, ScanResult

console = Console()
#: Progress and warnings, so that ``--format json > file`` holds only the report.
notes = Console(stderr=True)

FORMATS = ("table", "json", "sarif")
_STYLES = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}
#: How many findings the table lists before it asks for ``--all``.
_SHOWN = 50


def scan(
    target: Path = typer.Argument(Path("."), help="An SBOM file (CycloneDX or SPDX), or a project directory."),
    image: str = typer.Option(None, "--image", help="Scan this container image instead, e.g. ghcr.io/acme/api:1.4.0."),
    platform: str = typer.Option(None, "--platform", help="With --image: e.g. linux/arm64."),
    fail_on: str = typer.Option(
        None, "--fail-on", metavar="critical|high|medium|low|exploited",
        help="Exit with code 1 if there is a vulnerability this severe or worse, or one known to be exploited.",
    ),
    only_fixed: bool = typer.Option(False, "--only-fixed", help="Leave out vulnerabilities that no version fixes yet."),
    ignore: list[str] = typer.Option(
        None, "--ignore", metavar="ID", help="Leave this vulnerability out. Repeatable. Also: ignore_vulnerabilities in .sbombox.yml.",
    ),
    support: bool = typer.Option(True, "--support/--no-support", help="Also list versions that no longer get security fixes."),
    format: str = typer.Option("table", "--format", "-f", help="table, json, or sarif (for GitHub code scanning)."),
    output: Path = typer.Option(None, "--output", "-o", help="Write the report to this file."),
    show_all: bool = typer.Option(False, "--all", help=f"List every vulnerability, not just the {_SHOWN} worst."),
) -> None:
    """Find known vulnerabilities and unsupported versions. Nothing is uploaded and no account is needed."""
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryUnreachableError
    from sbombox_core.vulns import scan as scanner

    from sbombox_cli.config import ConfigError, ignored_vulnerabilities

    level = (fail_on or "").strip().upper()
    if level and level not in (*scanner.LEVELS[:4], "EXPLOITED"):
        _stop("--fail-on must be critical, high, medium, low or exploited.", 2)
    if format not in FORMATS:
        _stop(f"--format must be one of: {', '.join(FORMATS)}.", 2)
    if platform and not image:
        _stop("--platform only applies with --image.", 2)
    if not image and not target.exists():
        _stop(f"{target} does not exist.", 2)
    folder = target if target.is_dir() else Path.cwd()
    try:
        ignored = {i.strip().upper() for i in [*(ignore or []), *ignored_vulnerabilities(Path.cwd(), folder)]}
        cache = LookupCache.from_environment()
        sbom, withheld = _packages(target, image, platform, cache)
    except ConfigError as exc:
        _stop(str(exc), 2)
    try:
        result = scanner.scan(sbom, cache=cache, withheld=withheld, support=support)
    except RegistryUnreachableError as exc:
        _stop(f"osv.dev could not be reached, so nothing was checked: {exc}", 4)

    left_out = [f for f in result.findings if ignored & {f.id.upper(), *(a.upper() for a in f.aliases)}]
    result.findings = [f for f in result.findings if f not in left_out and (f.fixed or not only_fixed)]
    name = image or (target.name if target.is_file() else target.resolve().name)
    if format == "table":
        with output.open("w") if output else _no_file() as handle:
            _table(Console(file=handle, width=160) if handle else console, result, len(left_out), show_all or bool(output))
    else:
        text = json.dumps(_report(name, result, len(left_out)) if format == "json" else _sarif(name, result), indent=2)
        if output:
            output.write_text(text + "\n")
        else:
            typer.echo(text)
    if output:
        notes.print(f"[green]Report written to {escape(str(output))}[/green]")

    failing = [f for f in result.findings if _fails(f, level, scanner.LEVELS)] if level else []
    if failing:
        what = "known to be exploited" if level == "EXPLOITED" else f"rated {level.lower()} or worse"
        notes.print(f"[red]{len(failing)} {'vulnerability' if len(failing) == 1 else 'vulnerabilities'} {what}.[/red]")
        raise typer.Exit(code=1)


def _stop(message: str, code: int) -> None:
    notes.print(f"[red]{escape(message)}[/red]")
    raise typer.Exit(code=code)


def _no_file() -> Any:
    from contextlib import nullcontext

    return nullcontext()


def _packages(target: Path, image: str | None, platform: str | None, cache: Any) -> tuple[Any, Callable[[Any], str | None]]:
    """The SBOM to scan, and which of its packages must not be asked about."""
    from sbombox_core import load
    from sbombox_core.generate import detect_ecosystem, generate_with_report
    from sbombox_core.generate.complete import know_public_packages
    from sbombox_core.generate.sources import PackageSources, ProjectFiles

    from sbombox_cli.commands.generate import describe_generation
    from sbombox_cli.config import private_packages, states_no_dependencies

    folder = target.resolve() if target.is_dir() else Path.cwd()
    private = private_packages(Path.cwd(), folder)
    none = states_no_dependencies(Path.cwd(), folder)
    try:
        if image:
            from sbombox_core.generate.image import generate_image

            sbom = generate_image(image, platform=platform).sbom
        elif target.is_dir():
            made = generate_with_report(
                folder, detect_ecosystem(folder), enrich=True, cache=cache, private_packages=private, facts=False,
                no_dependencies=none,
            )
            describe_generation(notes, made, facts=False, no_dependencies=none)
            return made.sbom, (made.sources or PackageSources(ProjectFiles(folder), private)).withheld_component
        else:
            sbom = load(target.read_bytes())
    except Exception as exc:  # noqa: BLE001 - whatever failed, the user needs its message
        _stop(f"Could not read the packages: {exc}", 4)
    import tempfile

    with tempfile.TemporaryDirectory() as empty:
        # Beside its project, an SBOM's private packages can be told from the project's own settings.
        beside = not image and detect_ecosystem(folder) != ["generic"]
        sources = PackageSources(ProjectFiles(folder if beside else Path(empty)), private)
        know_public_packages(sbom, sources)
        return sbom, sources.withheld_component


def _fails(finding: Finding, level: str, levels: tuple[str, ...]) -> bool:
    if level == "EXPLOITED":
        return finding.exploited
    return finding.level in levels[: levels.index(level) + 1]


# ------------------------------------------------------------------ reports


def _table(out: Console, result: ScanResult, ignored: int, everything: bool) -> None:
    shown = result.findings if everything else result.findings[:_SHOWN]
    if shown:
        table = Table(box=None, pad_edge=False)
        for column in ("Severity", "Vulnerability", "Package", "Version", "Fixed in"):
            table.add_column(column, no_wrap=column != "Package", overflow="fold" if column == "Package" else "ellipsis")
        for f in shown:
            rating = f"{f.level.capitalize()}{f' {f.score:.1f}' if f.score else ''}{' exploited' if f.exploited else ''}"
            version = f.version[:12] if len(f.version) == 40 else f.version
            style = _STYLES.get(f.level, "dim")
            table.add_row(f"[{style}]{rating}[/{style}]", *map(escape, (f.id, f.package, version, f.fixed or "-")))
        out.print(table)
        if len(shown) < len(result.findings):
            out.print(f"{len(result.findings) - len(shown)} more. List them with --all.")
        out.print()
    if result.support:
        table = Table(box=None, pad_edge=False)
        for column in ("Support", "Product", "Version", "Newest"):
            table.add_column(column)
        for s in result.support:
            when = f" {s.on:%d %b %Y}" if s.on else ""
            word = f"[red]Ended{when}[/red]" if s.ended else f"[yellow]Ends{when}[/yellow]"
            table.add_row(word, *map(escape, (s.product, s.version, s.latest or "-")))
        out.print(table)
        out.print()
    counts = ", ".join(f"{n} {level.lower()}" for level, n in result.count().items())
    found = len(result.findings)
    exploited = sum(f.exploited for f in result.findings)
    if not (result.checked or result.unchecked or found):
        out.print("Nothing to check: no packages were found.")
        for problem in result.problems:
            out.print(f"[yellow]Incomplete:[/yellow] {escape(problem)}.")
        return
    out.print(
        f"{result.checked} package{'' if result.checked == 1 else 's'} checked: "
        + (f"[bold]{found} known vulnerabilit{'y' if found == 1 else 'ies'}[/bold] ({counts})." if found else "no known vulnerabilities.")
        + (f" [red]{exploited} known to be exploited.[/red]" if exploited else "")
    )
    if ignored:
        out.print(f"Ignored: {ignored}.")
    for reason, count in result.unchecked.items():
        out.print(escape(f"Not checked: {count}, {reason}."))
    for problem in result.problems:
        out.print(f"[yellow]Incomplete:[/yellow] {escape(problem)}.")


def _report(name: str, result: ScanResult, ignored: int) -> dict[str, Any]:
    return {
        "target": name,
        "summary": {
            "vulnerabilities": len(result.findings),
            "by_severity": {level.lower(): count for level, count in result.count().items()},
            "exploited": sum(f.exploited for f in result.findings),
            "packages_checked": result.checked,
            "packages_not_checked": result.unchecked,
            "ignored": ignored,
        },
        "vulnerabilities": [
            {
                "id": f.id, "aliases": f.aliases, "covers": f.covers, "severity": f.level.lower(), "score": f.score, "exploited": f.exploited,
                "package": f.package, "version": f.version, "purl": f.purl, "fixed_in": f.fixed or None,
                "summary": f.summary, "url": f.url,
            }
            for f in result.findings
        ],
        "support": [
            {
                "product": s.product, "package": s.package, "version": s.version, "purl": s.purl, "ended": s.ended,
                "date": s.on.isoformat() if s.on else None, "newest": s.latest or None, "url": s.url,
            }
            for s in result.support
        ],
        "problems": result.problems,
    }  # fmt: skip


def _sarif(name: str, result: ScanResult) -> dict[str, Any]:
    """SARIF 2.1.0, one rule per vulnerability, for GitHub code scanning and similar."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.findings:
        rules.setdefault(f.id, {
            "id": f.id,
            "shortDescription": {"text": f.summary or f.id},
            "helpUri": f.url,
            "properties": {"tags": ["security", *(["exploited"] if f.exploited else [])],
                           **({"security-severity": f"{f.score:.1f}"} if f.score else {})},
        })  # fmt: skip
        fix = f"Fixed in {f.fixed}." if f.fixed else "No fixed version yet."
        results.append({
            "ruleId": f.id,
            "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(f.level, "note"),
            "message": {"text": f"{f.package} {f.version}: {f.summary or f.id} {fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": name}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"vulnerability/v1": f"{f.id}:{f.purl}"},
        })  # fmt: skip
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SBOMBox", "informationUri": "https://sbombox.com", "rules": list(rules.values())}},
            "results": results,
        }],
    }  # fmt: skip
