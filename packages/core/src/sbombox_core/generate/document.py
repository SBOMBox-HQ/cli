"""Fill what an SBOM says about itself: who made it, when, and who supplies the software.

Generators leave these fields out, and CISA's minimum elements ask for them.
Nothing is made up. The author is the one configured, or in CI the account
that owns the repository; without either the field stays empty. The supplier of
the project comes from the configuration, its manifest, or, marked as inferred,
the owner of its repository.

Usage::

    from sbombox_core.generate.document import DocumentInfo, describe_document
    describe_document(sbom, DocumentInfo(author="Acme Ltd"), Path("."))
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, _dict, _json, _str, _toml
from sbombox_core.generate.python import _read_text
from sbombox_core.model.common import Contact, LicenseChoice, Supplier
from sbombox_core.model.metadata import Tool, split_name_email
from sbombox_core.util.supplier import (
    SOURCE_PACKAGE_METADATA,
    SOURCE_REPOSITORY_OWNER,
    SUPPLIER_SOURCE,
    fill_supplier,
    has_supplier,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from sbombox_core.model.component import Component
    from sbombox_core.model.sbom import Sbom

__all__ = ["DocumentInfo", "describe_document"]

_MAX_NAME = 200
#: CI variables that hold the account a repository belongs to.
_CI_OWNERS = ("GITHUB_REPOSITORY_OWNER", "CI_PROJECT_ROOT_NAMESPACE", "BITBUCKET_WORKSPACE")
_REMOTE = re.compile(r'^\[remote "origin"\]\s*$(?P<body>(?:\n(?!\[).*)*)', re.M)
_FORGE = re.compile(
    r"(?:^|[/@.])(?P<host>github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)[/:]+(?P<owner>[\w.-]+)/"
)


@dataclass
class DocumentInfo:
    """What the user configured about their SBOMs."""

    #: Who makes the SBOM: ``Acme Ltd``, or a person as ``Jane Doe <jane@acme.com>``.
    author: str | None = None
    #: Who supplies the software the SBOM is about.
    supplier: str | None = None
    #: The licence of the SBOM file itself, as an SPDX expression.
    sbom_license: str | None = None


def describe_document(sbom: Sbom, info: DocumentInfo | None, project_path: Path | None, *, phase: str) -> None:
    """Complete the document's own fields in place; what the generator wrote stays.

    ``phase`` is the CycloneDX lifecycle phase the SBOM was made in: ``pre-build``
    for source, ``post-build`` for an image. ``project_path`` is ``None`` for an image.
    """
    from sbombox_core import __version__

    info = info or DocumentInfo()
    metadata = sbom.metadata
    metadata.lifecycles = metadata.lifecycles or [phase]
    if not any(t.name == "sbombox" for t in metadata.tools):
        metadata.tools = [*metadata.tools, Tool(name="sbombox", version=__version__)]
    if info.sbom_license:
        metadata.licenses = [LicenseChoice(expression=info.sbom_license)]
    _author(sbom, info)
    root = metadata.component
    if root is not None:
        if info.supplier:
            root.supplier = Supplier(name=info.supplier)
            root.properties.pop(SUPPLIER_SOURCE, None)
        elif project_path is not None and not has_supplier(root):
            _supplier(root, project_path)
    for component in [*([root] if root is not None else []), *sbom.components]:
        _acknowledge(component)


def _author(sbom: Sbom, info: DocumentInfo) -> None:
    metadata = sbom.metadata
    named = split_name_email(info.author) if info.author else {}
    if not named.get("name"):
        if metadata.authors or metadata.manufacture:
            return
        named = {"name": next((v for n in _CI_OWNERS if (v := os.environ.get(n, "").strip())), None)}
    name, email = named.get("name"), named.get("email")
    if not name:
        return
    metadata.authors = [Contact(name=name, email=email)]
    # A name with an address is a person; a name alone is an organisation.
    metadata.manufacture = None if email else Supplier(name=name)


def _supplier(root: Component, project_path: Path) -> None:
    for name in _manifest_owners(project_path):
        if fill_supplier(root, name, SOURCE_PACKAGE_METADATA):
            return
    match = _FORGE.search(_repository(project_path) or "")
    if match:
        owner = match["owner"]
        fill_supplier(root, owner, SOURCE_REPOSITORY_OWNER, f"https://{match['host']}/{owner}")


def _manifest_owners(path: Path) -> Iterator[str]:
    """Who the project's own manifests say it is from: an organisation where there is a field for one, else authors."""
    package = _dict(_json(path / "package.json"))
    yield from _names([package.get("author") or package.get("contributors")])
    yield from _names(_dict(_json(path / "composer.json")).get("authors"))
    yield from _names(_dict(_toml(path / "Cargo.toml").get("package")).get("authors"))
    pyproject = _toml(path / "pyproject.toml")
    yield from _names(_dict(pyproject.get("project")).get("authors"))
    yield from _names(_dict(_dict(pyproject.get("tool")).get("poetry")).get("authors"))
    pom = _read_text(path / "pom.xml", MAX_MANIFEST_BYTES) or ""
    organisation = re.search(r"<organization>\s*<name>([^<$]+)</name>", pom)
    if organisation:
        yield organisation[1].strip()
    projects = [p for pattern in ("*.csproj", "*.fsproj", "Directory.Build.props") for p in path.glob(pattern)]
    for project in projects if len(projects) <= 3 else []:
        company = re.search(r"<(?:Company|Authors)>([^<$]+)</", _read_text(project, MAX_MANIFEST_BYTES) or "")
        if company:
            yield company[1].strip()


def _names(values: Any) -> Iterator[str]:
    """One text naming everybody listed: ``Jane Doe, Acme``; nothing when nobody is."""
    names = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, list):
            value = value[0] if value else None
        name = _str(value.get("name")) if isinstance(value, dict) else value
        if isinstance(name, str):
            name = re.sub(r"\s*[<(].*$", "", name, flags=re.S).strip()
            if name.isprintable() and name:
                names.append(name)
    if names:
        yield ", ".join(names[:5])[:_MAX_NAME]


def _repository(path: Path) -> str | None:
    """The address of the project's repository: from its Git remote, else its ``package.json``."""
    for directory in (path, *path.parents):
        git = directory / ".git"
        if git.is_file():  # a worktree: .git names the real directory
            pointer = (_read_text(git, 4096) or "").partition("gitdir:")[2].strip()
            common = Path(pointer).parent.parent if pointer else None
            git = common if common is not None and common.name == ".git" else git
        config = _read_text(git / "config", MAX_MANIFEST_BYTES) if git.is_dir() else None
        if config is not None:
            section = _REMOTE.search(config)
            url = re.search(r"^\s*url\s*=\s*(\S+)", section["body"], re.M) if section else None
            if url:
                return f"{url[1]}/"
            break
    repository = _dict(_json(path / "package.json")).get("repository")
    address = repository.get("url") if isinstance(repository, dict) else repository
    if not isinstance(address, str):
        return None
    return f"github.com/{address}/" if re.fullmatch(r"[\w.-]+/[\w.-]+", address) else f"{address}/"


def _acknowledge(component: Component) -> None:
    """Say whether a licence was stated by its authors or worked out from their files.

    A Go module has no licence field: what tools report was recognised in its
    LICENSE file. Everywhere else the licence is the one the package declares.
    """
    worked_out = (component.purl or "").startswith("pkg:golang/")
    for choice in component.licenses:
        if choice.acknowledgement is None and (choice.license is None or choice.license.acknowledgement is None):
            choice.acknowledgement = "concluded" if worked_out else "declared"
