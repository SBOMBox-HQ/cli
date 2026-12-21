"""Generate SBOMs from source."""
from __future__ import annotations
import os
from pathlib import Path
import typer
from rich.console import Console

app = typer.Typer(help="Generate SBOMs.")
console = Console()

def describe_generation(console: Console, result: object) -> None:
    """Say which tool ran, and warn when a missing lockfile makes the SBOM incomplete."""
    ecosystems = ", ".join(getattr(result, "ecosystems", []) or ["unknown"])
    console.print(f"Detected: [bold]{ecosystems}[/bold] - generated with [bold]{getattr(result, 'generator', '?')}[/bold]")
    missing = getattr(result, "missing_lockfiles", [])
    if missing:
        console.print(
            f"[yellow]No lockfile for {', '.join(missing)}:[/yellow] transitive dependencies may be missing "
            "and versions may be guessed. Commit your lockfile (e.g. package-lock.json, uv.lock, go.sum) "
            "for a complete SBOM."
        )
    python = getattr(result, "python", None)
    if python is not None and python.packages:
        source = f"; {python.from_registry} completed from PyPI" if python.from_registry else ""
        console.print(
            f"Python packages: {python.packages}, with licence {python.with_license}, "
            f"supplier {python.with_supplier}, SHA-256 {python.with_hash}{source}."
        )
        if python.registry_error:
            console.print(f"[yellow]PyPI lookups stopped:[/yellow] {python.registry_error}")
    completion = getattr(result, "completion", None)
    if completion is None:
        return
    if completion.root:
        console.print(f"Root component: {completion.root}.")
    if completion.packages:
        source = f"; {completion.from_registry} completed from registries" if completion.from_registry else ""
        console.print(
            f"Packages: {completion.packages}, with licence {completion.with_license}, "
            f"supplier {completion.with_supplier}, SHA-256 or stronger {completion.with_hash}{source}."
        )
    if completion.registry_error:
        console.print(f"[yellow]Registry lookups stopped:[/yellow] {completion.registry_error}")
    if completion.throttled:
        console.print(f"[yellow]Rate-limited, some lookups skipped:[/yellow] {', '.join(completion.throttled)}")


#: Set to 1 to keep ``sbombox generate`` from asking public registries for licences and suppliers.
NO_ENRICH_ENV = "SBOMBOX_NO_ENRICH"


#: Short format names accepted on the command line mapped onto the versioned
#: spec ids that :mod:`sbombox_core.generate` and ``serialize`` speak.
_SPEC_FORMATS = {
    "cyclonedx": "cyclonedx-1.6",
    "cyclonedx-json": "cyclonedx-1.6",
    "spdx": "spdx-2.3",
    "spdx-json": "spdx-2.3",
}


def _spec_format(value: str) -> str:
    normalised = value.strip().lower()
    return _SPEC_FORMATS.get(normalised, normalised)

@app.command()
def generate(
    output: Path = typer.Option("sbom.json", "--output", "-o", help="File to write the SBOM to."),
    format: str = typer.Option(None, "--format", "-f", help="SBOM format: cyclonedx (CycloneDX 1.6) or spdx (SPDX 2.3). Default: default_format in .sbombox.yml, else cyclonedx."),
    upload: bool = typer.Option(False, "--upload", help="Upload the SBOM to the active project after generating it."),
    sign: bool = typer.Option(False, "--sign", help="Sign the SBOM keylessly with Sigstore (needs a CI OIDC identity)."),
    directory: Path = typer.Option(None, "--dir", help="Project directory to scan. Default: the current directory."),
    image: str = typer.Option(
        None, "--image", help="Container image to scan instead of a directory, e.g. ghcr.io/acme/api:1.4.0."
    ),
    platform: str = typer.Option(
        None, "--platform", help="With --image: platform of a multi-platform image, e.g. linux/arm64."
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
    from sbombox_core.generate import detect_ecosystem, generate_with_report
    from sbombox_core.serialize import serialize_sbom

    if not format:
        from sbombox_cli.config import load_config

        format = load_config().default_format  # noqa: A001
    if image and directory is not None:
        console.print("[red]Use --dir or --image, not both.[/red]")
        raise typer.Exit(code=2)
    if platform and not image:
        console.print("[red]--platform only applies with --image.[/red]")
        raise typer.Exit(code=2)
    if image:
        from sbombox_core.generate.image import generate_image

        try:
            spec_format = _spec_format(format)
            result = generate_image(image, spec_format, platform=platform)
            output.write_text(serialize_sbom(result.sbom, spec_format))
        except Exception as exc:
            console.print(f"[red]Generation failed:[/red] {exc}")
            raise typer.Exit(code=4) from exc
        console.print(f"Image: [bold]{image}[/bold] - generated with [bold]{result.generator}[/bold]")
        _finish(output, upload, sign)
        return

    root = (directory or Path(".")).resolve()
    # An unrecognised project (["generic"]) is scanned by cdxgen or syft; generation
    # fails with a clear message only if they find no packages.
    ecosystems = detect_ecosystem(root)
    try:
        spec_format = _spec_format(format)
        enrich = not (no_enrich or os.environ.get(NO_ENRICH_ENV, "").strip() not in ("", "0", "false"))
        result = generate_with_report(root, ecosystems, spec_format, enrich=enrich)
        output.write_text(serialize_sbom(result.sbom, spec_format))
    except Exception as exc:
        console.print(f"[red]Generation failed:[/red] {exc}")
        raise typer.Exit(code=4)
    describe_generation(console, result)
    _finish(output, upload, sign)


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
