"""Upload SBOMs to the API."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape

app = typer.Typer(help="Upload SBOMs.")
console = Console(stderr=True)


def upload(
    sbom_path: Path,
    *,
    project: str | None = None,
    branch: str | None = None,
    version: str = "",
    wait_timeout: float | None = None,
) -> dict[str, Any]:
    """Upload ``sbom_path`` and return the API response.

    With ``wait_timeout`` set, also wait up to that many seconds for the
    server's gate decision and return it under ``"gate"``.

    Credentials, in order: ``SBOMBOX_TOKEN`` / ``.sbombox.yml`` / ``sbombox
    login``; otherwise, inside CI, a keyless OIDC exchange. Branch and commit
    default to what the CI system (or local git) reports, so uploads from
    feature branches and tags are labelled correctly without any flags.
    """
    from sbombox_cli.api_client import EXIT_AUTH, EXIT_USAGE, ApiClient, ApiError, user_agent
    from sbombox_cli.ci_detect import detect_ci
    from sbombox_cli.config import load_config, refuse_credentials_on_conflict

    config = load_config()
    refuse_credentials_on_conflict(config)  # an upload always sends a token, or a CI identity token
    project_id = project or (str(config.project_id) if config.project_id else None)
    if not project_id:
        console.print("[red]No project specified.[/red] Use --project, SBOMBOX_PROJECT, or `sbombox projects use`.")
        raise typer.Exit(code=EXIT_USAGE)

    ctx = detect_ci()
    if not config.token and ctx.is_ci:
        from sbombox_cli.ci_auth import CiAuthError, exchange_ci_token

        try:
            grant = exchange_ci_token(config.api_url, project_id, user_agent=user_agent())
        except CiAuthError as exc:
            console.print(f"[red]Authentication failed:[/red] {escape(str(exc))}")
            raise typer.Exit(code=exc.exit_code or EXIT_AUTH) from exc
        config.token = grant["access_token"]
        provenance = grant.get("provenance") or {}
        # The exchange accepts a slug; uploads are addressed by UUID.
        project_id = provenance.get("project_id") or project_id
        console.print(
            f"Authenticated keylessly as [bold]{provenance.get('repository') or ctx.repo_url}[/bold]"
            f" ({provenance.get('provider', ctx.ci_name)} OIDC)"
        )
    elif not config.token:
        from sbombox_cli.commands.login import not_logged_in_hint

        console.print(f"[red]Not logged in[/red] to {config.api_url}. {not_logged_in_hint()}")
        raise typer.Exit(code=EXIT_AUTH)

    from sbombox_core.sign import bundle_path_for

    bundle_path = bundle_path_for(sbom_path)
    bundle = bundle_path.read_text(encoding="utf-8") if bundle_path.exists() else None
    if bundle:
        console.print(f"Attaching signature {bundle_path.name}")

    with ApiClient(config) as client:
        try:
            project_id = client.resolve_project(project_id)
            result = client.upload_sbom(
                project_id,
                sbom_path,
                branch=branch or ctx.branch or "main",
                version_label=version,
                ci=ctx.as_metadata(),
                bundle=bundle,
            )
        except ApiError as exc:
            console.print(f"[red]Upload failed:[/red] {escape(str(exc))}")
            raise typer.Exit(code=exc.exit_code) from exc
        if wait_timeout is not None and result.get("id"):
            console.print("Waiting for SBOMBox to check the SBOM...")
            try:
                result["gate"] = client.wait_for_gate(project_id, str(result["id"]), timeout=wait_timeout)
            except ApiError as exc:
                console.print(f"[red]Could not read the gate result:[/red] {escape(str(exc))}")
                raise typer.Exit(code=exc.exit_code) from exc
        return result


def report_gate(gate: dict[str, Any]) -> None:
    """Print the gate decision and the rules that failed, on stderr."""
    status = gate.get("status", "?")
    colour = {"pass": "green", "fail": "red", "error": "red"}.get(status, "yellow")
    console.print(f"[{colour}]Gate {status}:[/{colour}] {gate.get('summary', '')}")
    for policy in gate.get("policies") or []:
        if policy.get("status") == "fail":
            for failure in policy.get("failures") or [policy.get("name")]:
                console.print(f"  - policy {policy.get('name')}: {failure}")
    for rule in gate.get("gates") or []:
        if not rule.get("passed"):
            console.print(
                f"  - {rule.get('rule')}: required {rule.get('required')}, " + (str(rule["reason"]) if rule.get("actual") is None and rule.get("reason") else f"actual {rule.get('actual')}")
            )


def gate_exit_code(gate: dict[str, Any] | None) -> int:
    """Exit code for ``--fail-on-gate``: 0 on pass, 1 on fail or error, 3 if still pending."""
    from sbombox_cli.api_client import EXIT_NETWORK, EXIT_OK, EXIT_POLICY_FAIL

    status = (gate or {}).get("status")
    if status == "pass":
        return EXIT_OK
    if status in ("fail", "error"):
        return EXIT_POLICY_FAIL
    return EXIT_NETWORK


@app.command()
def push(
    sbom_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Path to the SBOM file."),
    project: str = typer.Option(None, "--project", "-p", help="Project UUID or org/project slug. Default: the active project."),
    branch: str = typer.Option(None, "--branch", "-b", help="Branch label. Default: the branch reported by CI or git."),
    version: str = typer.Option("", "--version", "-v", help="Release or version label, e.g. v1.4.0."),
    as_json: bool = typer.Option(False, "--json", help="Print the API response as JSON on stdout (messages go to stderr)."),
    wait: bool = typer.Option(
        False, "--wait", help="Wait for SBOMBox to check the SBOM against your policies and print the result."
    ),
    fail_on_gate: bool = typer.Option(
        False, "--fail-on-gate", envvar="SBOMBOX_FAIL_ON_GATE",
        help="Wait like --wait, then exit 1 if a policy or gate failed or the SBOM was rejected, "
        "and 3 if there was no answer in time.",
    ),
    wait_timeout: float = typer.Option(
        300, "--wait-timeout", envvar="SBOMBOX_WAIT_TIMEOUT", min=0, help="Seconds to wait for the result."
    ),
) -> None:
    """Upload an SBOM to the SBOMBox API."""
    waiting = wait or fail_on_gate
    result = upload(sbom_path, project=project, branch=branch, version=version,
                    wait_timeout=wait_timeout if waiting else None)
    gate = result.get("gate")
    if as_json:
        typer.echo(json.dumps(result, default=str))
    else:
        console.print(
            f"[green]SBOM uploaded:[/green] {result.get('id', 'ok')}"
            f" (branch {result.get('branch', branch or '?')}, provenance {result.get('provenance_level', '?')})"
        )
    if waiting:
        if gate is None:
            console.print("[yellow]No gate result: the upload response had no SBOM id.[/yellow]")
        elif gate.get("status") == "pending":
            console.print(f"[yellow]No result after {wait_timeout:g} seconds;[/yellow] processing is still running.")
        else:
            report_gate(gate)
    if fail_on_gate:
        code = gate_exit_code(gate)
        if code:
            raise typer.Exit(code=code)
