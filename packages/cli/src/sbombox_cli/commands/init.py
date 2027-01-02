"""``sbombox init`` - set a repository up for SBOMBox in one command.

1. Pick the project (``--project``, ``.sbombox.yml``, or a choice from your projects).
2. Trust this repository's CI to upload keylessly from its default branch
   (``sbombox ci trust --branch``).
3. Write the CI workflow (GitHub) or print the snippet to include (GitLab).

Then commit and push. No tokens or secrets to create.
"""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

app = typer.Typer(help="Initialize SBOMBox in a repository.")
console = Console()

#: actions/checkout pinned by commit, so a moved tag cannot change what runs.
CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1"

GITHUB_WORKFLOW = """\
# SBOMBox: generate, score and upload an SBOM on every push.
# Keyless: no secrets needed. The job's OIDC identity is checked against the
# project's trust rule, which `sbombox init` set to the {branch} branch only:
# pull requests are scored, but their uploads are refused.
name: SBOM
on:
  push:
    branches: [{branch}]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  id-token: write  # lets the job prove its identity to SBOMBox

jobs:
  sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: {checkout}
        with:
          persist-credentials: false  # keep the GITHUB_TOKEN out of .git/config
      - uses: SBOMBox-HQ/action@v1
        with:
          project: {project}
"""

GITLAB_SNIPPET = """\
include:
  - remote: 'https://raw.githubusercontent.com/SBOMBox-HQ/action/v1/gitlab/sbombox-component.yml'

variables:
  SBOMBOX_PROJECT: "{project}"
"""


def _pick_project(explicit: str | None) -> tuple[str | None, str]:
    """Return ``(project_id, "")``, or ``(None, why)`` with a message the user can act on."""
    from sbombox_cli.api_client import EXIT_USAGE, ApiClient, ApiError
    from sbombox_cli.config import load_config

    config = load_config()
    chosen = explicit or (str(config.project_id) if config.project_id else "")
    if chosen:
        if not config.token or config.api_url_conflict:
            return chosen, ""  # nobody to ask: the upload says if the name is wrong
        try:
            with ApiClient(config) as client:
                # A name alone can be in several organizations; the id cannot.
                return client.resolve_project(chosen), ""
        except ApiError as exc:
            if exc.exit_code == EXIT_USAGE:
                return None, str(exc)
            console.print(f"[yellow]Could not look up {chosen}[/yellow] ({escape(str(exc))}). Using it as it is.")
            return chosen, ""
    if not config.token:
        return None, "Not signed in. Run `sbombox login`, or pass --project <uuid>."
    if config.api_url_conflict:
        return None, "Pass --project <uuid>: your projects are not listed while .sbombox.yml names another API."
    try:
        with ApiClient(config) as client:
            projects = client.list_projects()
    except ApiError as exc:
        return None, f"Could not list your projects ({exc}). Pass --project <uuid>, or try again."
    if not projects:
        return None, "You have no projects yet. Create one in the SBOMBox dashboard, then run `sbombox init` again."
    if len(projects) == 1:
        return str(projects[0]["id"]), ""
    for index, project in enumerate(projects, start=1):
        console.print(f"  {index}. {project.get('name')} ({project.get('slug')})")
    choice = typer.prompt("Which project should this repository upload to?", type=int, default=1)
    if not 1 <= choice <= len(projects):
        raise typer.BadParameter(f"Choose 1-{len(projects)}.")
    return str(projects[choice - 1]["id"]), ""


def _custom_api_url() -> str | None:
    """The API URL when it is not SBOMBox's own (self-hosted), so generated files point at it."""
    from sbombox_cli.config import _DEFAULT_API_URL, load_config

    url = (load_config().api_url or "").rstrip("/")
    return url if url and url != _DEFAULT_API_URL else None


def _write_project_config(directory: Path, project_id: str) -> None:
    """Write the repository's .sbombox.yml. It never holds the API URL: a repository cannot set it."""
    path = directory / ".sbombox.yml"
    if path.exists():
        return
    from sbombox_cli.commands.config_cmd import TEMPLATE

    path.write_text(TEMPLATE.replace('project_id: ""', f'project_id: "{project_id}"'))
    console.print("[green]Created[/green] .sbombox.yml")


def default_branch(directory: Path) -> str:
    """The repository's default branch: origin's HEAD, else the current branch, else ``main``."""
    from sbombox_cli.ci_detect import _git_output

    head = _git_output("-C", str(directory), "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    if head and "/" in head:
        return head.split("/", 1)[1]
    current = _git_output("-C", str(directory), "rev-parse", "--abbrev-ref", "HEAD")
    if current and current != "HEAD":
        return current
    return "main"


@app.command()
def init(
    directory: Path = typer.Option(".", "--dir", help="Repository directory."),
    project: str = typer.Option(None, "--project", "-p", help="Project UUID or org/project. Default: .sbombox.yml, or choose from your projects."),
    no_trust: bool = typer.Option(False, "--no-trust", help="Do not change the project's CI trust rules (e.g. if you are not a project admin)."),
    branch: str = typer.Option(
        None, "--branch", help="Branch whose pipelines may upload. Default: the repository's default branch."
    ),
) -> None:
    """Pick a project, trust this repository's CI, and write the workflow."""
    from sbombox_cli.ci_detect import _git_output, forge_of, repository_slug

    repo_url = _git_output("-C", str(directory), "remote", "get-url", "origin")
    forge = forge_of(repo_url) or ("github" if (directory / ".github").is_dir() else None)
    if (directory / ".gitlab-ci.yml").exists():
        forge = forge or "gitlab"
    console.print(f"Repository: [bold]{repository_slug(repo_url) or directory.resolve().name}[/bold]"
                  f" ({forge or 'no CI detected'})")

    project_id, problem = _pick_project(project)
    if not project_id:
        console.print(f"[red]No project.[/red] {problem}", markup=True)
        raise typer.Exit(code=2)
    _write_project_config(directory, project_id)
    branch = branch or default_branch(directory)

    from sbombox_cli.config import load_config

    if not no_trust and forge and load_config().api_url_conflict:
        console.print("[yellow]Did not trust the repository[/yellow]: .sbombox.yml names another API. "
                      "Remove api_url from it, then run `sbombox ci trust`.")
    elif not no_trust and forge:
        from sbombox_cli.api_client import ApiError
        from sbombox_cli.commands.ci import trust_repository

        try:
            trust_repository(project_id, repo=repository_slug(repo_url), provider=forge, branch=branch)
        except (ApiError, typer.Exit) as exc:
            console.print(f"[yellow]Could not trust the repository yet[/yellow] ({escape(str(exc))}). "
                          "A project admin can run `sbombox ci trust` later.")

    if forge == "gitlab":
        console.print("\nAdd this to [bold].gitlab-ci.yml[/bold]:\n")
        snippet = GITLAB_SNIPPET.format(project=project_id)
        if _custom_api_url():
            snippet += f'  SBOMBOX_API_URL: "{_custom_api_url()}"\n'
        console.print(snippet, markup=False, highlight=False)
    else:
        workflow = directory / ".github" / "workflows" / "sbombox.yml"
        if workflow.exists():
            console.print(f"[yellow]Kept existing[/yellow] {workflow.relative_to(directory)}")
        else:
            workflow.parent.mkdir(parents=True, exist_ok=True)
            text = GITHUB_WORKFLOW.format(project=project_id, branch=branch, checkout=CHECKOUT_ACTION)
            if _custom_api_url():
                text += f"          api-url: {_custom_api_url()}\n"
            workflow.write_text(text)
            console.print(f"[green]Created[/green] {workflow.relative_to(directory)}")

    console.print("\n[bold]Done.[/bold] Commit and push - every push now gets a scored, audited SBOM.")
