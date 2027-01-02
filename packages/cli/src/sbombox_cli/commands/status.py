"""Show project status."""
from __future__ import annotations

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

app = typer.Typer(help="Show project status.")
console = Console()

@app.command()
def status() -> None:
    """Show latest score and vulnerabilities for the linked project."""
    from sbombox_cli.api_client import ApiClient
    from sbombox_cli.config import load_config
    config = load_config()
    if not config.project_id:
        console.print("[red]No project configured. Run 'sbombox init' or 'sbombox projects use'.[/red]")
        raise typer.Exit(code=2)
    try:
        client = ApiClient(config)
        project_id = client.resolve_project(str(config.project_id))
        project = client.get_project(project_id)
        console.print(f"[bold]Project:[/bold] {project.get('name', 'unknown')}")
        sbom = client.latest_sbom(project_id)
        if not sbom:
            console.print("[yellow]No SBOMs uploaded yet.[/yellow]")
            return
        console.print(
            f"[bold]Latest SBOM:[/bold] {sbom.get('format', '?')} "
            f"{sbom.get('spec_version', '')} - {sbom.get('status', '?')}, "
            f"{sbom.get('component_count', 0)} components"
        )
        score = client.get_score(project_id, sbom.get("id"))
        if score:
            console.print(
                f"[bold]Score:[/bold] {score.get('total', '?')}/10 "
                f"(grade {score.get('grade', '?')})"
            )
        elif sbom.get("status") == "processed" and not sbom.get("component_count"):
            console.print("[bold]Score:[/bold] not graded, as the SBOM lists no components")
        else:
            console.print("[yellow]No score run yet.[/yellow]")
        total, exact = client.count_vulnerabilities(project_id)
        console.print(f"[bold]Vulnerabilities:[/bold] {total}{'' if exact else '+'}")
        findings = client.get_vulnerabilities(project_id) if total else []
        if findings:
            table = Table(title=f"Findings (first {min(len(findings), 20)})" if total > 20 else "Findings")
            table.add_column("Severity", style="bold")
            table.add_column("Advisory", style="cyan")
            table.add_column("Status")
            for finding in findings[:20]:
                severity, advisory_id = advisory_fields(finding)
                table.add_row(severity, advisory_id, str(finding.get("status") or "-"))
            console.print(table)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=getattr(exc, "exit_code", 3)) from exc
    finally:
        if "client" in locals():
            client.close()


def advisory_fields(finding: dict) -> tuple[str, str]:
    """``(severity, advisory id)`` of a finding; the API nests both under ``advisory``."""
    advisory = finding.get("advisory")
    if isinstance(advisory, dict):
        severity = advisory.get("severity") or finding.get("severity")
        advisory_id = advisory.get("advisory_id") or advisory.get("id")
    else:
        severity = finding.get("severity")
        advisory_id = advisory or finding.get("advisory_id")
    return str(severity or "?"), str(advisory_id or "-")
