"""``sbombox sign`` and ``sbombox verify`` - keyless Sigstore signatures for SBOMs.

``sign`` writes ``<file>.sigstore.json`` next to the SBOM using the CI job's
OIDC identity (GitHub Actions with ``id-token: write``, a GitLab ``id_tokens``
entry with ``aud: sigstore``, or ``SIGSTORE_ID_TOKEN``). ``sbombox push``
uploads the bundle automatically, and SBOMBox records the upload as P3
(signed) once the signer matches the project's CI trust rules.

Exit codes: 0 success, 2 usage (including no ``--identity``), 5 no identity /
signing unavailable, 7 signature does not verify.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

console = Console(stderr=True)
EXIT_USAGE = 2
EXIT_AUTH = 5
EXIT_VERIFY = 7


def identity_token() -> str | None:
    """OIDC token with audience ``sigstore`` from the environment or the CI system."""
    explicit = os.environ.get("SIGSTORE_ID_TOKEN")
    if explicit:
        return explicit
    from sbombox_cli.ci_auth import CiAuthError, _github_id_token

    try:
        return _github_id_token("sigstore")
    except CiAuthError:
        return None


def sign_sbom(path: Path, *, staging: bool = False) -> Path:
    """Sign ``path`` and return the bundle path, exiting with a clear message on failure."""
    from sbombox_core.sign import SigningUnavailable, sign_file

    try:
        bundle = sign_file(path, identity_token(), staging=staging)
    except SigningUnavailable as exc:
        console.print(f"[red]Cannot sign:[/red] {escape(str(exc))}")
        raise typer.Exit(code=EXIT_AUTH) from exc
    except Exception as exc:  # noqa: BLE001 - network or Fulcio/Rekor errors
        console.print(f"[red]Signing failed:[/red] {escape(str(exc))}")
        raise typer.Exit(code=EXIT_AUTH) from exc
    console.print(f"[green]Signed[/green] {path} → {bundle}")
    return bundle


def sign(
    sbom_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="SBOM file to sign."),
    staging: bool = typer.Option(False, "--staging", help="Use Sigstore's staging instance (testing only)."),
) -> None:
    """Sign an SBOM keylessly with Sigstore and write <file>.sigstore.json."""
    sign_sbom(sbom_path, staging=staging)


def verify(
    sbom_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="SBOM file to verify."),
    bundle: Path = typer.Option(None, "--bundle", help="Bundle path. Default: <file>.sigstore.json."),
    identity: str = typer.Option(
        None, "--identity",
        help="Required. Exact signer identity, e.g. https://github.com/OWNER/REPO/.github/workflows/sbom.yml"
        "@refs/heads/main.",
    ),
    issuer: str = typer.Option(
        None, "--issuer",
        help="OIDC issuer required. Default: the bundle's, if it is GitHub Actions or GitLab.com.",
    ),
    staging: bool = typer.Option(False, "--staging", help="Verify against Sigstore staging."),
    as_json: bool = typer.Option(False, "--json", help="Print the verified identity as JSON on stdout."),
) -> None:
    """Verify an SBOM's Sigstore bundle against the signer you expect."""
    from sbombox_core.sign import DEFAULT_ISSUERS, VerificationFailed, bundle_path_for, claimed_identity, verify_bundle

    bundle_path = bundle or bundle_path_for(sbom_path)
    if not bundle_path.exists():
        console.print(f"[red]No bundle at {bundle_path}.[/red] Sign with `sbombox sign {sbom_path}`.")
        raise typer.Exit(code=EXIT_USAGE)
    bundle_text = bundle_path.read_text()
    if not identity or not issuer:
        try:
            claimed_subject, claimed_issuer = claimed_identity(bundle_text)
        except VerificationFailed as exc:
            console.print(f"[red]Signature does not verify:[/red] {escape(str(exc))}")
            raise typer.Exit(code=EXIT_VERIFY) from exc
        if not identity:
            # Any GitHub or GitLab user can produce a valid signature; only the identity says whose it is.
            console.print(
                "[red]Pass --identity with the signer you expect.[/red] A valid signature alone proves "
                "nothing: anyone can sign with their own CI identity."
            )
            console.print(f"This bundle claims to be signed by {claimed_subject} ({claimed_issuer}). "
                          "If that is who you expect, run:", markup=False, highlight=False)
            console.print(f"  sbombox verify {sbom_path} --identity '{claimed_subject}'", markup=False,
                          highlight=False)
            raise typer.Exit(code=EXIT_USAGE)
        if claimed_issuer not in DEFAULT_ISSUERS:
            console.print(f"[red]The bundle was issued by {claimed_issuer!r}.[/red] Pass --issuer to accept it.",
                          markup=True, highlight=False)
            raise typer.Exit(code=EXIT_USAGE)
        issuer = claimed_issuer
    try:
        who = verify_bundle(
            sbom_path.read_bytes(), bundle_text, issuers=(issuer,), identity=identity, staging=staging
        )
    except VerificationFailed as exc:
        console.print(f"[red]Signature does not verify:[/red] {escape(str(exc))}")
        raise typer.Exit(code=EXIT_VERIFY) from exc
    if as_json:
        typer.echo(json.dumps(who.as_dict()))
        return
    console.print(f"[green]Verified.[/green] Signed by [bold]{who.subject}[/bold] ({who.issuer})")
    repo = who.extensions.get("source_repository_uri")
    if repo:
        console.print(f"Repository {repo} at {who.extensions.get('source_repository_ref', '?')}")
    if who.rekor_url:
        console.print(f"Transparency log: {who.rekor_url}")
