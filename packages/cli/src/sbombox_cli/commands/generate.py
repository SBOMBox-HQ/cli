"""Generate SBOMs from source."""
from __future__ import annotations
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
import typer
from rich.console import Console
from rich.markup import escape

app = typer.Typer(help="Generate SBOMs.")
console = Console()

def describe_generation(console: Console, result: object, *, facts: bool = True) -> None:
    """Say which tool ran and why a better one did not, and warn when a missing lockfile makes the SBOM incomplete.

    Without ``facts``, licences, suppliers and hashes were not looked up and are not mentioned.
    """
    ecosystems = ", ".join(getattr(result, "ecosystems", []) or ["unknown"])
    console.print(f"Detected: [bold]{ecosystems}[/bold] - generated with [bold]{getattr(result, 'generator', '?')}[/bold]")
    # Escaped: the text can quote the scanned project's files and tools.
    for sentence in getattr(result, "passed_over", []):
        console.print(escape(sentence))
    missing = getattr(result, "missing_lockfiles", [])
    if missing:
        console.print(
            f"[yellow]No lockfile for {', '.join(missing)}:[/yellow] transitive dependencies may be missing "
            "and versions may be guessed. Commit your lockfile (e.g. package-lock.json, uv.lock, go.sum) "
            "for a complete SBOM."
        )
    if getattr(result, "left_out_tests", False):
        console.print("Lockfiles in test and example folders left out. Add them with --include-tests.")
    python = getattr(result, "python", None)
    if facts and python is not None and python.packages:
        source = f"; {python.from_registry} completed from PyPI" if python.from_registry else ""
        console.print(
            f"Python packages: {python.packages}, with licence {python.with_license}, "
            f"supplier {python.with_supplier}, SHA-256 {python.with_hash}{source}."
        )
        if python.registry_error:
            console.print(f"[yellow]PyPI lookups stopped:[/yellow] {python.registry_error}")
    completion = getattr(result, "completion", None)
    if completion is not None:
        _describe_completion(console, completion, facts=facts)
    _describe_lookups(console, [part for part in (python, completion) if part is not None])


#: How to have every package listed when a build file could not be read in full.
_LOCK_HINTS = {
    "Gradle": "For a Gradle build, commit gradle.lockfile (gradle dependencies --write-locks) to include them.",
    ".NET": "For .NET, commit packages.lock.json (dotnet restore --use-lock-file) to include them.",
}


def _describe_completion(console: Console, completion: Any, *, facts: bool = True) -> None:
    if completion.root:
        console.print(f"Root component: {completion.root}.")
    if completion.resolved:
        console.print(
            f"No lockfile for {' and '.join(completion.resolved)}: "
            f"resolved {completion.from_build_files} packages from the project files."
        )
        if completion.from_ranges:
            count = len(completion.from_ranges)
            shown = ", ".join(completion.from_ranges[:3]) + (f" and {count - 3} more" if count > 3 else "")
            console.print(
                f"{count} asked for by a version range, which means the newest release of the day: {escape(shown)}. "
                "Commit a lockfile, or give the day of the build with --as-of."
            )
        if completion.unread:
            console.print(
                f"[yellow]{completion.unread} declared dependencies could not be resolved[/yellow] and are missing. "
                + " ".join(hint for tool, hint in _LOCK_HINTS.items() if tool in completion.resolved)
            )
    if completion.native:
        shown = ", ".join(completion.native_sources[:3]) + (" and others" if len(completion.native_sources) > 3 else "")
        console.print(f"C and C++ libraries: {completion.native} (from {shown}).")
        if completion.native_unversioned:
            console.print(
                f"[yellow]Without a known version:[/yellow] {len(completion.native_unversioned)} "
                f"({', '.join(completion.native_unversioned[:5])}), so their vulnerabilities cannot be found."
            )
    if completion.chosen:
        console.print(
            f"Versions picked from a range: {completion.chosen}, the newest release each range allows today. "
            "Commit a lockfile to have the versions you build with."
        )
    if completion.compared:
        shown = ", ".join(completion.compared[:3]) + (f" and {len(completion.compared) - 3} more" if len(completion.compared) > 3 else "")
        console.print(f"Copied libraries matched to a release by comparing files: {escape(shown)}.")
    if facts and completion.packages:
        source = f"; {completion.from_registry} completed from registries" if completion.from_registry else ""
        inferred = f" ({completion.inferred_supplier} inferred)" if completion.inferred_supplier else ""
        console.print(
            f"Packages: {completion.packages}, with licence {completion.with_license}, "
            f"supplier {completion.with_supplier}{inferred}, SHA-256 or stronger {completion.with_hash}{source}."
        )
    if completion.stated_licenses:
        console.print(f"Licences taken from .sbombox.yml: {completion.stated_licenses}.")
    if facts and 0 < len(completion.without_license) <= 10:
        console.print(
            f"No licence found for {escape(', '.join(completion.without_license))}. "
            "If you know it, add it under licenses in .sbombox.yml."
        )
    if completion.formats:
        console.print(f"Read by SBOMBox itself: {escape(', '.join(completion.formats))}; {completion.from_formats} packages added.")
    if completion.development:
        console.print(f"Development dependencies added with scope excluded: {completion.development}.")
    if completion.development_left_out:
        console.print(f"Development packages left out: {completion.development_left_out}. List them with --include-dev.")
    if completion.from_installed:
        console.print(f"Completed from installed copies: {completion.from_installed}.")
    if completion.wrong_edges:
        console.print(f"Dependency links corrected from lockfiles: {completion.wrong_edges} removed.")
    for problem in completion.graph_problems:
        console.print(escape(f"Dependency graph left as the generator wrote it: {problem}."))
    if completion.registry_error:
        console.print(f"[yellow]Registry lookups stopped:[/yellow] {completion.registry_error}")


def _describe_lookups(console: Console, parts: list[Any]) -> None:
    """Say how much came from the local cache, and which hosts limited our request rate."""
    withheld: dict[str, int] = {}
    for part in parts:
        for source, count in part.withheld.items():
            withheld[source] = withheld.get(source, 0) + count
    if withheld:
        named = ", ".join(f"{source} ({count})" for source, count in sorted(withheld.items()))
        console.print(escape(f"Not looked up, as they are not from a public registry: {named}."))
        if any("." in source for source in withheld):
            console.print(f"If one of these only mirrors public packages, name it in {MIRRORS_ENV}.")
    mismatched = sorted(name for part in parts for name in part.mismatched)
    if mismatched:
        more = f" and {len(mismatched) - 5} more" if len(mismatched) > 5 else ""
        console.print(
            "[yellow]Registry answers not used:[/yellow] "
            + escape(f"they are for a different file from the one in your lockfile: {', '.join(mismatched[:5])}{more}.")
        )
    reused = sum(part.from_cache for part in parts)
    if reused:
        console.print(f"Lookups answered from the local cache: {reused}.")
    slowed = sorted({host for part in parts for host in part.slowed})
    if slowed:
        console.print(f"Rate-limited, answered after a wait: {', '.join(slowed)}")
    skipped = sorted({host for part in parts for host in part.throttled})
    if skipped:
        console.print(f"[yellow]Rate-limited, some lookups skipped:[/yellow] {', '.join(skipped)}")
    silent = sorted({host for part in parts for host in getattr(part, "unreachable", [])})
    if silent:
        console.print(
            f"[yellow]Did not answer every lookup:[/yellow] {', '.join(silent)}. "
            "Some packages or details may be missing. Run this again to fill them in."
        )


#: Registries that serve public packages only (see :mod:`sbombox_core.generate.sources`).
MIRRORS_ENV = "SBOMBOX_PUBLIC_MIRRORS"
#: Set to 1 to keep ``sbombox generate`` from asking public registries for licences and suppliers.
NO_ENRICH_ENV = "SBOMBOX_NO_ENRICH"


#: Short format names accepted on the command line mapped onto the versioned
#: spec ids that :mod:`sbombox_core.generate` and ``serialize`` speak.
_SPEC_FORMATS = {
    "cyclonedx": "cyclonedx-1.6",
    "cyclonedx-json": "cyclonedx-1.6",
    "spdx": "spdx-2.3",
    "spdx-json": "spdx-2.3",
    "spdx-3.0.1": "spdx-3.0",
}


def _spec_format(value: str) -> str:
    """The versioned format id for ``value``; exits 2 when SBOMBox cannot write it."""
    from sbombox_core.serialize import FORMATS

    normalised = value.strip().lower()
    chosen = _SPEC_FORMATS.get(normalised, normalised)
    if chosen not in FORMATS:
        console.print(f"[red]Unknown format {escape(value)}.[/red] Use one of: cyclonedx, spdx, {', '.join(FORMATS)}.")
        raise typer.Exit(code=2)
    return chosen

@app.command()
def generate(
    output: Path = typer.Option("sbom.json", "--output", "-o", help="File to write the SBOM to."),
    format: str = typer.Option(None, "--format", "-f", help="SBOM format: cyclonedx (1.6), cyclonedx-1.5, cyclonedx-1.7, spdx (2.3) or spdx-3.0. Default: default_format in .sbombox.yml, else cyclonedx."),
    upload: bool = typer.Option(False, "--upload", help="Upload the SBOM to the active project after generating it."),
    sign: bool = typer.Option(False, "--sign", help="Sign the SBOM keylessly with Sigstore (needs a CI OIDC identity)."),
    directory: Path = typer.Option(None, "--dir", help="Project directory to scan. Default: the current directory."),
    image: str = typer.Option(
        None, "--image", help="Container image to scan instead of a directory, e.g. ghcr.io/acme/api:1.4.0."
    ),
    platform: str = typer.Option(
        None, "--platform", help="With --image: platform of a multi-platform image, e.g. linux/arm64."
    ),
    as_of: datetime = typer.Option(
        None, "--as-of", formats=["%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"], metavar="DATE",
        help=(
            "Day of the build, e.g. 2026-12-01 (UTC). A Maven, Gradle or NuGet version range then means the newest "
            "release of that day, not of today."
        ),
    ),
    include_dev: bool = typer.Option(
        False, "--include-dev",
        help="Also list development dependencies, with scope excluded: they are not part of the software.",
    ),
    include_tests: bool = typer.Option(
        False, "--include-tests",
        help="Also list packages that only test, example and benchmark folders have. They are not part of the software.",
    ),
    no_enrich: bool = typer.Option(
        False, "--no-enrich",
        help=(
            "Use only local files: do not ask public registries (PyPI, deps.dev, RubyGems, NuGet, "
            f"Maven Central and others) for licences, suppliers and hashes. Also {NO_ENRICH_ENV}=1."
        ),
    ),
) -> None:
    """Detect ecosystem and generate an SBOM, for a directory or a container image."""
    from sbombox_core.enrich.cache import CACHE_DIR_ENV, LookupCache
    from sbombox_core.generate import detect_ecosystem, generate_with_report
    from sbombox_core.serialize import serialize_sbom

    root = (directory or Path(".")).resolve()
    enrich = not (no_enrich or os.environ.get(NO_ENRICH_ENV, "").strip() not in ("", "0", "false"))
    from sbombox_cli.config import ConfigError, document_info, private_packages, stated_licenses

    private: list[str] = []
    if enrich and not image:
        try:
            private = private_packages(Path.cwd(), root)
        except ConfigError as exc:
            console.print(f"[red]{escape(str(exc))}[/red]")
            raise typer.Exit(code=2) from exc
    if not format:
        from sbombox_cli.config import load_config

        format = load_config().default_format  # noqa: A001
    if image and directory is not None:
        console.print("[red]Use --dir or --image, not both.[/red]")
        raise typer.Exit(code=2)
    if platform and not image:
        console.print("[red]--platform only applies with --image.[/red]")
        raise typer.Exit(code=2)
    spec_format = _spec_format(format)
    try:
        document = document_info(Path.cwd(), root)
        licenses = stated_licenses(Path.cwd(), root)
    except ConfigError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(code=2) from exc
    if image:
        from sbombox_core.generate.image import generate_image

        try:
            result = generate_image(image, spec_format, platform=platform, document=document)
            output.write_text(serialize_sbom(result.sbom, spec_format))
        except Exception as exc:
            console.print(f"[red]Generation failed:[/red] {exc}")
            raise typer.Exit(code=4) from exc
        console.print(f"Image: [bold]{image}[/bold] - generated with [bold]{result.generator}[/bold]")
        _suggest_author(result.sbom)
        _finish(output, upload, sign)
        return

    # An unrecognised project (["generic"]) is scanned by cdxgen or syft; generation
    # fails with a clear message only if they find no packages.
    ecosystems = detect_ecosystem(root)
    try:
        cache = LookupCache.from_environment() if enrich else None
        result = generate_with_report(
            root, ecosystems, spec_format, enrich=enrich, cache=cache, private_packages=private, document=document,
            as_of=_end_of_day(as_of), licenses=licenses, include_tests=include_tests,
            include_dev=include_dev,
        )
        output.write_text(serialize_sbom(result.sbom, spec_format))
    except Exception as exc:
        console.print(f"[red]Generation failed:[/red] {exc}")
        raise typer.Exit(code=4)
    describe_generation(console, result)
    if cache is not None and cache.problem and os.environ.get(CACHE_DIR_ENV):
        console.print(f"[yellow]Lookup cache not used:[/yellow] {escape(cache.problem)}")
    _suggest_author(result.sbom)
    _finish(output, upload, sign)


def _end_of_day(day: datetime | None) -> datetime | None:
    """A date includes the whole day; a time is exact."""
    if day is None:
        return None
    whole = day.hour == day.minute == day.second == 0
    return day.replace(tzinfo=UTC) + (timedelta(days=1) if whole else timedelta())


def _suggest_author(sbom: Any) -> None:
    metadata = sbom.metadata
    if not any(a.name for a in metadata.authors) and not metadata.manufacture:
        console.print("SBOM author not set. Add author: Your Company to .sbombox.yml, or set SBOMBOX_AUTHOR.")


def _finish(output: Path, upload: bool, sign: bool = False) -> None:
    """Report where the SBOM went, sign it and upload it if asked."""
    console.print(f"[green]SBOM written to {output}[/green]")
    if sign:
        from sbombox_cli.commands.sign import sign_sbom

        sign_sbom(output)
    if upload:
        from sbombox_cli.commands.push import upload as upload_sbom

        response = upload_sbom(output)
        console.print(f"[green]SBOM uploaded:[/green] {response.get('id', 'ok')}")
