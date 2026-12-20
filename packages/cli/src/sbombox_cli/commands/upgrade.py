"""``sbombox upgrade`` - install the version the server says is current.

Only a plain ``X.Y.Z`` version is taken from the server; the command that
installs it is always built here, never taken from the server's answer. The
optional extras already installed (``sigstore``, ``yocto``) are kept.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess

import typer
from rich.console import Console

console = Console()

#: Optional extras, and a module that is importable only when the extra is installed.
_EXTRAS = (("sigstore", "sigstore"), ("yocto", "zstandard"))
_INSTALL_SCRIPT = "curl -fsSL https://sbombox.com/install.sh | sh"


def installed_extras() -> list[str]:
    """The optional extras present in this installation."""
    return [extra for extra, module in _EXTRAS if importlib.util.find_spec(module) is not None]


def requirement(version: str, extras: list[str] | None = None) -> str:
    """``sbombox[extra,...]==version``."""
    extras = installed_extras() if extras is None else extras
    return f"sbombox[{','.join(extras)}]=={version}" if extras else f"sbombox=={version}"


def upgrade() -> None:
    """Upgrade the CLI to the current version published by SBOMBox."""
    from sbombox_cli import __version__
    from sbombox_cli.config import load_config
    from sbombox_cli.update_check import fetch_policy, parse_version, plain_version

    policy = fetch_policy(load_config().api_url)
    latest = plain_version((policy or {}).get("latest_version"))
    if not latest:
        console.print("[red]Could not get the current version from SBOMBox.[/red]")
        raise typer.Exit(code=3)
    current, target = parse_version(__version__), parse_version(latest)
    if current and target and current >= target:
        console.print(f"sbombox {__version__} is up to date.")
        return

    spec = requirement(latest)
    console.print(f"Upgrading sbombox {__version__} -> {latest}")
    uv = shutil.which("uv")
    if uv and _installed_with_uv(uv):
        result = subprocess.run([uv, "tool", "install", "--force", "--python", ">=3.12", spec])
        if result.returncode != 0:
            raise typer.Exit(code=4)
        console.print(f"[green]Upgraded to sbombox {latest}.[/green]")
        return
    if shutil.which("pipx"):
        console.print(f"Run: pipx install --force '{spec}'", markup=False)
    else:
        console.print(f"Run: {_INSTALL_SCRIPT}", markup=False)
    raise typer.Exit(code=2)


def _installed_with_uv(uv: str) -> bool:
    try:
        listing = subprocess.run([uv, "tool", "list"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return any(line.startswith("sbombox ") for line in listing.splitlines())
