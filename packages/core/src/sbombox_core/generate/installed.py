"""Read licences and suppliers from the copies of packages installed on this machine.

Private packages are not looked up (see :mod:`sbombox_core.generate.sources`),
but a machine that has installed one also has the metadata its author wrote.
Nothing is asked over the network and no credential is used:

* **npm**: ``package.json`` in the project's ``node_modules`` folders, nested
  ones and pnpm's and Bun's stores included.
* **NuGet**: the ``.nuspec`` in ``NUGET_PACKAGES`` or ``~/.nuget/packages``.
* **Maven and Gradle**: the ``.pom`` in Maven's local repository or Gradle's cache,
  and the SHA-256 of the jar next to it (see :class:`JavaCopies`).

Only the copy of the exact version is used. Python packages are read from
``.venv`` by :mod:`sbombox_core.generate.python`. Files are only parsed, and
symlinks inside the project are not followed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.enrich.registries import PackageFacts, _maven, _npm, _nuget, is_license_file
from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, _dict, _json
from sbombox_core.generate.python import _read_text
from sbombox_core.util.licenses import is_valid_spdx_license
from sbombox_core.util.supplier import SOURCE_PACKAGE_METADATA

if TYPE_CHECKING:
    from collections.abc import Iterator

    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["INSTALLED_TYPES", "InstalledPackages", "JavaCopies"]

#: purl types whose installed copies can be read here.
INSTALLED_TYPES = frozenset({"npm", "nuget", "maven"})
#: Most package folders listed in one project's ``node_modules``.
MAX_FOLDERS = 100_000
_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
#: A name or version used as a folder name; anything else could lead out of the cache.
_SEGMENT = re.compile(r"(?!\.+$)[A-Za-z0-9._+~-]{1,214}")
_REPOSITORY_OPTION = re.compile(r"-Dmaven\.repo\.local=(?:[\"']([^\"']+)[\"']|([^\s\"']+))")
_REPOSITORY_SETTING = re.compile(r"<localRepository>([^<]+)</localRepository>")


class _Given:
    """Stands in for a registry whose answer is already here, so one parser serves both."""

    feeds: tuple[str, ...] = ()

    def __init__(self, content: Any, folder: Path | None = None) -> None:
        self._content = content
        self._folder = folder

    def get(self, url: str, *, accept_json: bool = True) -> Any:
        return self._content

    def file_in(self, archive: str, path: str) -> str | None:
        """A file of the package, which is unpacked in ``folder``."""
        parts = [p for p in re.split(r"[\\/]", path) if p not in ("", ".")]
        if self._folder is None or ".." in parts or ":" in path:
            return None
        return _read_text(self._folder.joinpath(*parts), MAX_MANIFEST_BYTES)

    def licenses_in(self, archive: str) -> list[str]:
        """The licence files at the top of ``folder``."""
        if self._folder is None:
            return []
        try:
            names = sorted(e.name for e in os.scandir(self._folder) if is_license_file(e.name))
        except OSError:
            return []
        return [t for n in names[:5] if (t := _read_text(self._folder / n, MAX_MANIFEST_BYTES))]

    def page(self, url: str) -> None:
        return None


class InstalledPackages:
    """The installed copies a project's packages can be read from."""

    def __init__(self, files: ProjectFiles) -> None:
        self._files = files
        self._java = JavaCopies(files.root)
        self._npm_folders: dict[str, list[Path]] | None = None

    def facts(
        self, purl_type: str, namespace: str | None, name: str, version: str
    ) -> tuple[PackageFacts, list[str]] | None:
        """What the installed copy says, and its licence if that is not SPDX; ``None`` without a copy."""
        facts = PackageFacts()
        unclear: list[str] = []
        wanted = {"license", "supplier"}
        if purl_type == "npm":
            manifest = self._npm_manifest(f"{namespace}/{name}" if namespace else name, version)
            if manifest is None:
                return None
            unclear = _npm(facts, namespace, name, version, _given(manifest))
        elif purl_type in ("nuget", "maven"):
            folder = _nuget_folder(name, version) if purl_type == "nuget" else None
            text = _nuspec(name, version) if purl_type == "nuget" else self._java.pom(namespace or "", name, version)
            if text is None:
                return None
            read = _nuget if purl_type == "nuget" else _maven
            read(facts, namespace, name, version, _given(text, folder), wanted)
        else:
            return None
        if facts.licenses and not all(is_valid_spdx_license(v) for v in facts.licenses):
            unclear, facts.licenses = facts.licenses, []
        # A file inside a package cannot vouch for its archive, but Maven keeps the archive itself.
        facts.hash = self._java.digest(namespace or "", name, version) if purl_type == "maven" else None
        facts.supplier_source = SOURCE_PACKAGE_METADATA
        return facts, [] if facts.licenses else unclear

    def _npm_manifest(self, name: str, version: str) -> dict[str, Any] | None:
        if self._npm_folders is None:
            self._npm_folders = {}
            roots = {p.parent for p in self._files.named("package.json")} | {self._files.root}
            entries = (entry for root in sorted(roots) for entry in _node_modules(root / "node_modules"))
            for found, folder in islice(entries, MAX_FOLDERS):
                self._npm_folders.setdefault(found, []).append(folder)
        for folder in self._npm_folders.get(name, []):
            manifest = _dict(_json(folder / "package.json"))
            if manifest.get("name") == name and manifest.get("version") == version:
                return manifest
        return None


def _given(content: Any, folder: Path | None = None) -> Any:
    return _Given(content, folder)


def _folders(path: Path) -> list[Path]:
    """The real folders in ``path``; none if it is itself a symlink or cannot be read."""
    if path.is_symlink():
        return []
    try:
        with os.scandir(path) as entries:
            return sorted(Path(e.path) for e in entries if e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def _node_modules(path: Path) -> Iterator[tuple[str, Path]]:
    """``(package name, folder)`` for every package in a ``node_modules`` folder and those nested in it."""
    pending = [path]
    while pending:
        for folder in _folders(pending.pop()):
            if folder.name in (".pnpm", ".bun"):  # one folder per package version, each with a node_modules
                pending += [store / "node_modules" for store in _folders(folder)]
            elif folder.name.startswith("@"):
                for scoped in _folders(folder):
                    yield f"{folder.name}/{scoped.name}", scoped
                    pending.append(scoped / "node_modules")
            elif not folder.name.startswith("."):
                yield folder.name, folder
                pending.append(folder / "node_modules")


def _nuget_folder(name: str, version: str) -> Path | None:
    name, version = name.lower(), version.lower()
    if not (_SEGMENT.fullmatch(name) and _SEGMENT.fullmatch(version)):
        return None
    configured = os.environ.get("NUGET_PACKAGES")
    packages = Path(configured) if configured else Path.home() / ".nuget" / "packages"
    return packages / name / version


def _nuspec(name: str, version: str) -> str | None:
    folder = _nuget_folder(name, version)
    return _read_text(folder / f"{name.lower()}.nuspec", MAX_MANIFEST_BYTES) if folder is not None else None


class JavaCopies:
    """What Maven and Gradle have downloaded to this machine, wherever the build in ``folder`` keeps it.

    Maven's place is ``~/.m2/repository``, unless ``settings.xml``, ``.mvn``, ``MAVEN_OPTS`` or ``MAVEN_ARGS`` names
    another one, as builds in CI do to keep it between runs. Gradle's is ``GRADLE_USER_HOME`` or ``~/.gradle``, and
    ``GRADLE_RO_DEP_CACHE`` for one that several builds share.
    """

    def __init__(self, folder: Path) -> None:
        home = Path.home()
        self._folder = folder
        self._maven = list(dict.fromkeys([*_maven_repositories(folder), home / ".m2" / "repository"]))
        gradle = [Path(os.environ.get("GRADLE_USER_HOME") or home / ".gradle") / "caches"]
        if shared := os.environ.get("GRADLE_RO_DEP_CACHE"):
            gradle.append(Path(shared))
        self._gradle = [g / "modules-2" / "files-2.1" for g in gradle]

    def _copies(self, group: str, name: str, version: str, ending: str) -> Iterator[Path]:
        """Where a package's file would be."""
        if not all(_SEGMENT.fullmatch(s) for s in (*group.split("."), name, version)):
            return
        file = f"{name}-{version}.{ending}"
        for store in self._maven:
            yield store.joinpath(*group.split("."), name, version, file)
        for store in self._gradle:
            for folder in _folders(store / group / name / version):
                yield folder / file
                if version.endswith("-SNAPSHOT"):  # named after the build: billing-1.2-20261229.024906-9.pom
                    yield from sorted(_files(folder, f"{name}-{version.removesuffix('SNAPSHOT')}", f".{ending}"))

    def _text(self, group: str, name: str, version: str, ending: str) -> str | None:
        texts = (_read_text(p, MAX_MANIFEST_BYTES) for p in self._copies(group, name, version, ending))
        return next((t for t in texts if t is not None), None)

    def pom(self, group: str, name: str, version: str) -> str | None:
        return self._text(group, name, version, "pom")

    def module(self, group: str, name: str, version: str) -> Any:
        """What Gradle's own file about the package says, or ``None``."""
        text = self._text(group, name, version, "module")
        try:
            return json.loads(text) if text else None
        except (ValueError, RecursionError):
            return None

    def catalog(self, group: str, name: str, version: str) -> str | None:
        return self._text(group, name, version, "toml")

    def versions(self, group: str, name: str) -> list[str]:
        """The versions of a package whose archive is here, if the build in the folder has run.

        A build that just ran answers what a version range became better than the registry does later.
        """
        if not any((self._folder / f).is_dir() for f in ("target", "build", ".gradle")):
            return []
        if not all(_SEGMENT.fullmatch(s) for s in (*group.split("."), name)):
            return []
        places = [s.joinpath(*group.split("."), name) for s in self._maven] + [s / group / name for s in self._gradle]
        found = dict.fromkeys(f.name for place in places for f in _folders(place) if _SEGMENT.fullmatch(f.name))
        return [v for v in found if any(p.is_file() for e in ("jar", "aar") for p in self._copies(group, name, v, e))]

    def digest(self, group: str, name: str, version: str) -> tuple[str, str] | None:
        """The SHA-256 of the archive a build downloaded; Maven Central has one for few packages."""
        for ending in ("jar", "aar"):
            for path in self._copies(group, name, version, ending):
                try:
                    if path.is_file() and path.stat().st_size <= _MAX_ARCHIVE_BYTES:
                        with path.open("rb") as file:
                            return "SHA-256", hashlib.file_digest(file, "sha256").hexdigest()
                except OSError:
                    continue
        return None


def _files(folder: Path, start: str, ending: str) -> list[Path]:
    try:
        return [p for p in folder.iterdir() if p.name.startswith(start) and p.name.endswith(ending)]
    except OSError:
        return []


def _maven_repositories(folder: Path) -> Iterator[Path]:
    """The folders that Maven is told to keep its downloads in, the one that wins first."""
    told = [os.environ.get("MAVEN_ARGS"), *(_read_text(folder / ".mvn" / f, MAX_MANIFEST_BYTES) for f in ("maven.config", "jvm.config")), os.environ.get("MAVEN_OPTS")]
    settings = _read_text(Path.home() / ".m2" / "settings.xml", MAX_MANIFEST_BYTES) or ""
    places = [(m[1] or m[2]) for text in told for m in _REPOSITORY_OPTION.finditer(text or "")]
    places += [m[1].strip() for m in _REPOSITORY_SETTING.finditer(re.sub(r"(?s)<!--.*?-->", "", settings))]
    for place in places:
        place = place.replace("${user.home}", str(Path.home()))
        place = re.sub(r"\$\{env\.(\w+)\}", lambda m: os.environ.get(m[1], m[0]), place)
        if place and "${" not in place:
            yield folder / place  # which is the place itself if that is absolute
