"""Auto-fix SBOM issues."""
from __future__ import annotations
from pathlib import Path
import typer
from rich.console import Console
from rich.markup import escape

app = typer.Typer(help="Auto-fix SBOM issues.")
console = Console()

@app.command()
def fix(
    sbom_path: Path = typer.Argument(..., help="Path to the SBOM file."),
    output: Path = typer.Option(None, "--output", "-o", help="Where to write the result. Default: next to the input, as NAME.fixed.json."),
    in_place: bool = typer.Option(False, "--in-place", help="Overwrite the input file."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would change without writing anything."),
) -> None:
    """Apply auto-fixes to an SBOM. The input file is kept unless you pass --in-place."""
    if in_place and output:
        console.print("[red]Use --in-place or --output, not both.[/red]")
        raise typer.Exit(code=2)
    try:
        from sbombox_core.fix.document import fix_document

        original = sbom_path.read_bytes()
        result = fix_document(original)
    except Exception as exc:
        console.print(f"[red]Fix failed:[/red] {escape(str(exc))}")
        raise typer.Exit(code=4)
    if dry_run:
        console.print(f"[bold]Dry run:[/bold] {len(result.changes)} change(s) would be applied:")
        for change in result.changes:
            count = f" ({change.affected_count} component(s))" if change.affected_count else ""
            console.print(f"  - {change.rule}: {change.description}{count}")
        return
    if not result.changes and output is None:
        console.print("[green]Nothing to fix.[/green]")
        return
    out_path = output or (sbom_path if in_place else _default_output(sbom_path, keep_suffix=result.lossless))
    # Bytes, so a file with nothing to fix is copied exactly.
    out_path.write_bytes(result.text.encode() if result.changes else original)
    console.print(f"[green]Applied {len(result.changes)} fix(es). Written to {out_path}[/green]")
    for note in result.notes:
        console.print(f"[yellow]{note}[/yellow]")
    if not result.lossless:
        console.print(
            "[yellow]This file is not CycloneDX JSON or SPDX 2 JSON, so it was rewritten as JSON. "
            "Fields SBOMBox does not read, such as evidence and annotations, are not in the result.[/yellow]"
        )


def _default_output(path: Path, *, keep_suffix: bool) -> Path:
    suffix = path.suffix if keep_suffix and path.suffix else ".json"
    return path.with_name(f"{path.stem}.fixed{suffix}")
