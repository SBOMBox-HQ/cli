"""Entry point for the ``sbombox`` CLI."""
from __future__ import annotations
import typer
from sbombox_cli import __version__

app = typer.Typer(
    name="sbombox",
    help="Generate, assess and publish software bills of materials (SBOMs).",
    epilog="Documentation: https://sbombox.com/docs/cli",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
)

SETUP = "Set up"
ASSESS = "Create and assess SBOMs"
PUBLISH = "Publish"
CONFIGURE = "Configure"

_UPDATE_CHECK_REGISTERED = False
# Set by the callback for run(): which command ran, and the --no-telemetry flag.
_INVOKED: dict = {"command": None, "no_telemetry": False, "api_url": None, "repo_config": None}


def version_callback(value: bool) -> None:
    """Print the CLI version and exit."""
    if value:
        typer.echo(f"sbombox {__version__}")
        raise typer.Exit()

@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V",
        callback=version_callback, is_eager=True,
        help="Show the sbombox version and exit.",
    ),
    no_telemetry: bool = typer.Option(
        False, "--no-telemetry",
        help="Send no anonymous usage data for this run. To stop for good: sbombox config --telemetry off.",
    ),
) -> None:
    """Generate, assess and publish software bills of materials (SBOMs)."""
    # Advisory update notice, at most one network check a day, printed when the
    # command finishes so it never interleaves with command output.
    import atexit

    from sbombox_cli.config import ConfigError, load_config
    from sbombox_cli.update_check import check_for_updates

    try:
        config = load_config()
        api_url = config.api_url
    except ConfigError as exc:
        # An unsafe SBOMBOX_API_URL or user api_url (not https, credentials in it) stops every command.
        typer.echo(f"sbombox: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except Exception:  # noqa: BLE001 - a broken config is reported by the command itself
        return

    from sbombox_cli import telemetry

    _INVOKED.update(command=ctx.invoked_subcommand, no_telemetry=no_telemetry, api_url=api_url,
                    repo_config=dict(config._raw))
    telemetry.ask_once(ctx.invoked_subcommand, _INVOKED["repo_config"], no_telemetry)
    telemetry.notice_in_ci(ctx.invoked_subcommand, _INVOKED["repo_config"], no_telemetry)
    global _UPDATE_CHECK_REGISTERED
    if not _UPDATE_CHECK_REGISTERED:
        _UPDATE_CHECK_REGISTERED = True
        atexit.register(check_for_updates, api_url)

# Register commands
from sbombox_cli.commands.login import login, logout, whoami
from sbombox_cli.commands.generate import generate
from sbombox_cli.commands.score import score
from sbombox_cli.commands.compliance import compliance
from sbombox_cli.commands.list import list_components
from sbombox_cli.commands.fix import fix
from sbombox_cli.commands.share import share
from sbombox_cli.commands.config_cmd import config_cmd
from sbombox_cli.commands.init import init
from sbombox_cli.commands.push import push
from sbombox_cli.commands.status import status

app.command("login", rich_help_panel=SETUP, help="Sign in to SBOMBox in your browser.")(login)
app.command("logout", rich_help_panel=SETUP, help="Sign out and delete stored credentials.")(logout)
app.command("whoami", rich_help_panel=SETUP, help="Show the account you are signed in as.")(whoami)
app.command("init", rich_help_panel=SETUP, help="Set up a repository: choose a project, trust its CI, write the workflow.")(init)

from sbombox_cli.commands import projects as projects_mod
projects_app = typer.Typer(help="List projects or choose the active one.", no_args_is_help=True)
projects_app.command("list", help="List the projects you can access.")(projects_mod.list_projects)
projects_app.command("use", help="Set the active project in .sbombox.yml.")(projects_mod.use)
app.add_typer(projects_app, name="projects", rich_help_panel=SETUP)

from sbombox_cli.commands.ci import app as ci_app
app.add_typer(ci_app, name="ci", rich_help_panel=SETUP)

from sbombox_cli.commands.check import check
app.command("generate", rich_help_panel=ASSESS, help="Generate an SBOM for a project directory.")(generate)
app.command("check", rich_help_panel=ASSESS, help="Generate and score an SBOM locally without uploading (for pre-commit).")(check)
from sbombox_cli.commands.scan import scan
app.command("scan", rich_help_panel=ASSESS, help="Find known vulnerabilities and unsupported versions, without uploading.")(scan)
app.command("score", rich_help_panel=ASSESS, help="Score an SBOM's quality from 0 to 10.")(score)
app.command("compliance", rich_help_panel=ASSESS, help="Check an SBOM against a compliance ruleset.")(compliance)
app.command("list", rich_help_panel=ASSESS, help="List the components in an SBOM.")(list_components)
app.command("fix", rich_help_panel=ASSESS, help="Repair common SBOM defects automatically.")(fix)
app.command("share", rich_help_panel=ASSESS, help="Write a report with aggregate scores only, safe to share.")(share)

app.command("push", rich_help_panel=PUBLISH, help="Upload an SBOM to SBOMBox (with its signature, if present).")(push)
from sbombox_cli.commands.sign import sign as sign_cmd, verify as verify_cmd
app.command("sign", rich_help_panel=PUBLISH, help="Sign an SBOM keylessly with Sigstore.")(sign_cmd)
app.command("verify", rich_help_panel=PUBLISH, help="Verify an SBOM's Sigstore signature and show who signed it.")(verify_cmd)
app.command("status", rich_help_panel=PUBLISH, help="Show the active project's latest SBOM, score and vulnerabilities.")(status)

from sbombox_cli.commands.mcp import mcp
app.command("mcp", rich_help_panel=CONFIGURE, help="Serve SBOMBox to a local AI agent over MCP (stdio).")(mcp)

from sbombox_cli.commands.upgrade import upgrade
app.command("upgrade", rich_help_panel=CONFIGURE, help="Upgrade to the current version published by SBOMBox.")(upgrade)
app.command("config", rich_help_panel=CONFIGURE, help="Print the default .sbombox.yml, or write it with --init.")(config_cmd)

def run() -> None:
    """Console entry point: runs the app, then records the command for usage telemetry."""
    import time

    started = time.monotonic()
    exit_code = 1
    try:
        app()
        exit_code = 0
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        raise
    finally:
        if _INVOKED["command"] and _INVOKED["api_url"]:
            from sbombox_cli import telemetry

            telemetry.record(_INVOKED["command"], exit_code, time.monotonic() - started, _INVOKED["api_url"],
                             _INVOKED["repo_config"], _INVOKED["no_telemetry"])


if __name__ == "__main__":  # pragma: no cover
    run()
