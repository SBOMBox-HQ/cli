"""Authentication commands: login, logout, whoami."""
from __future__ import annotations

import typer
from rich.console import Console
from rich.markup import escape

app = typer.Typer(help="Authentication commands.")
console = Console()


@app.command()
def login() -> None:
    """Log in via OAuth device flow."""
    from sbombox_cli.auth import device_flow
    from sbombox_cli.config import load_config, refuse_credentials_on_conflict

    config = load_config()
    refuse_credentials_on_conflict(config)  # do not sign in to an API the repository did not mean
    try:
        device_flow(config.api_url)
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Login failed:[/red] {escape(str(exc))}")
        raise typer.Exit(code=5) from exc
    console.print(f"[green]Login successful[/green] ({config.api_url}).")


@app.command()
def logout() -> None:
    """Revoke this API host's credentials, then delete them locally."""
    from sbombox_cli.auth import clear_token, load_refresh_token, load_token, revoke_token
    from sbombox_cli.config import load_config

    config = load_config()
    # Each token goes back only to the host that issued it.
    revoke_token(config.api_url, load_token(config.api_url) or "")
    revoke_token(config.api_url, load_refresh_token(config.api_url) or "")
    clear_token(config.api_url)
    console.print(f"[green]Logged out[/green] of {config.api_url}.")


@app.command()
def whoami() -> None:
    """Show current user info."""
    from sbombox_cli.api_client import EXIT_AUTH, ApiClient
    from sbombox_cli.config import load_config

    config = load_config()
    if not config.token:
        console.print(f"[red]Not logged in[/red] to {config.api_url}. {not_logged_in_hint()}")
        raise typer.Exit(code=EXIT_AUTH)
    try:
        with ApiClient(config) as client:
            info = client.whoami()
    except Exception as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=getattr(exc, "exit_code", 3)) from exc
    console.print(f"Logged in as: [bold]{info.get('email', 'unknown')}[/bold]")


def not_logged_in_hint() -> str:
    """How to sign in, mentioning credentials from older versions that are no longer used."""
    from sbombox_cli.auth import has_legacy_credentials

    hint = "Run `sbombox login`, or set SBOMBOX_TOKEN."
    if has_legacy_credentials():
        hint = ("Credentials saved by sbombox 0.1.2 or earlier are no longer used, because they do not "
                "record which server issued them. " + hint)
    return hint
