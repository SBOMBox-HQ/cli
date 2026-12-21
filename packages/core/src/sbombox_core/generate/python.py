"""Complete a Python SBOM from the project's lockfile and package metadata.

Generators leave Python components thin: ``cyclonedx-py`` in requirements
mode records no versions for unpinned lines, and no generator writes licences
or suppliers from a lockfile alone. This module fills, in order of trust:

1. **Versions and SHA-256 hashes** from ``uv.lock`` (the project's own, or the
   uv workspace's when the project is a workspace member) or from a
   requirements file pinned with ``==`` and ``--hash``.
2. **Licence, supplier and author** of the project's own packages (uv
   workspace members) from their ``pyproject.toml``.
3. The same for third-party packages from an installed environment
   (``.venv`` in the project or workspace root), when its version matches.
4. Optionally, what is still missing from PyPI's JSON API (one request per
   package, escaped and with a timeout; stops at the first network failure).

Nothing already in a component is overwritten. Files from the scanned
repository are only parsed, never executed, and symlinks are not followed.
"""

from __future__ import annotations

import logging
import os
import re
import stat
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email.parser import HeaderParser
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.enrich.pypi_metadata import apply_metadata, metadata_from_pypi_json, sdist_sha256
from sbombox_core.model.common import Hash
from sbombox_core.util.purl import parse_purl

if TYPE_CHECKING:
    from sbombox_core.model.component import Component
    from sbombox_core.model.sbom import Sbom

__all__ = [
    "PythonDetails",
    "UvProject",
    "complete_python_sbom",
    "find_uv_project",
    "read_requirements",
    "read_uv_lock",
]

_log = logging.getLogger(__name__)

#: Largest lockfile or requirements file read, in bytes.
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
#: Largest ``METADATA`` file read from an installed environment, in bytes.
MAX_METADATA_BYTES = 1024 * 1024
#: Parent directories searched for a uv workspace's ``uv.lock``.
MAX_WORKSPACE_DEPTH = 8
#: PyPI's JSON API, and the index uv records for packages that came from PyPI.
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
PYPI_INDEXES = ("https://pypi.org/simple", "https://pypi.org/simple/")
#: Concurrent PyPI requests and the timeout of each, in seconds.
PYPI_WORKERS = 8
PYPI_TIMEOUT = 10.0


@dataclass
class LockedRelease:
    """One package as a lockfile pins it."""

    name: str
    version: str | None = None
    #: The digest that identifies the release: the sdist's, else the only one.
    sha256: str | None = None
    #: Every digest the lockfile accepts for this release (all its files).
    hashes: set[str] = field(default_factory=set)
    #: For the project's own packages (uv workspace members), their directory.
    local_path: Path | None = None
    #: The index the package came from, when the lockfile says.
    registry: str | None = None


@dataclass
class UvProject:
    """Where a project's ``uv.lock`` is, and which workspace member the project is."""

    root: Path
    #: Set when the project is a member of a workspace rooted above it.
    package: str | None = None

    @property
    def lockfile(self) -> Path:
        return self.root / "uv.lock"


@dataclass
class PythonDetails:
    """What :func:`complete_python_sbom` found, for the user and the audit trail."""

    packages: int = 0
    with_version: int = 0
    with_hash: int = 0
    with_license: int = 0
    with_supplier: int = 0
    from_lockfile: int = 0
    from_environment: int = 0
    from_registry: int = 0
    registry_error: str | None = None


def canonical_name(name: str) -> str:
    """PEP 503 normalised name."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------------------------------------------ discovery


def find_uv_project(project_path: str | Path) -> UvProject | None:
    """The uv project that locks ``project_path``, or ``None``.

    ``uv.lock`` in the project itself wins. Otherwise, a project with a
    ``pyproject.toml`` may be a member of a uv workspace: the nearest parent
    (within the same git repository) that has a ``uv.lock`` and declares
    ``[tool.uv.workspace]`` is used, but only if that lock lists this exact
    directory as a member.
    """
    project = Path(project_path).resolve()
    if _is_regular_file(project / "uv.lock"):
        return UvProject(root=project)
    name = _project_name(project / "pyproject.toml")
    if not name or (project / ".git").exists():
        return None
    for depth, parent in enumerate(project.parents):
        if depth >= MAX_WORKSPACE_DEPTH:
            break
        lock = parent / "uv.lock"
        if _is_regular_file(lock) and _declares_uv_workspace(parent / "pyproject.toml"):
            for release in read_uv_lock(lock).get(canonical_name(name), []):
                if release.local_path == project:
                    return UvProject(root=parent, package=release.name)
            return None
        if (parent / ".git").exists():
            break
    return None


def read_uv_lock(path: Path) -> dict[str, list[LockedRelease]]:
    """Packages pinned in a ``uv.lock``, by canonical name (a name can be locked at several versions)."""
    data = _read_toml(path)
    packages: dict[str, list[LockedRelease]] = {}
    root = path.parent.resolve()
    for entry in data.get("package", []) if isinstance(data.get("package"), list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        release = LockedRelease(name=canonical_name(entry["name"]))
        if isinstance(entry.get("version"), str):
            release.version = entry["version"]
        source: dict[str, Any] = entry["source"] if isinstance(entry.get("source"), dict) else {}
        if isinstance(source.get("registry"), str):
            release.registry = source["registry"]
        for key in ("editable", "directory", "virtual"):
            if isinstance(source.get(key), str):
                release.local_path = (root / source[key]).resolve()
        sdist = _sha256(entry.get("sdist", {}).get("hash") if isinstance(entry.get("sdist"), dict) else None)
        wheels = [
            _sha256(w.get("hash")) for w in entry.get("wheels", []) if isinstance(w, dict)
        ] if isinstance(entry.get("wheels"), list) else []
        release.hashes = {h for h in [sdist, *wheels] if h}
        release.sha256 = sdist or (next(iter(release.hashes)) if len(release.hashes) == 1 else None)
        packages.setdefault(release.name, []).append(release)
    return packages


def read_requirements(path: Path) -> dict[str, LockedRelease]:
    """Requirements pinned with ``==`` (and their ``--hash`` values), by canonical name."""
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return {}
    pinned: dict[str, LockedRelease] = {}
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([^\s;\\]+)", line)
        if not match:
            continue
        hashes = {h.lower() for h in re.findall(r"--hash[=\s]+sha256:([0-9a-fA-F]{64})\b", line)}
        release = LockedRelease(
            name=canonical_name(match.group(1)),
            version=match.group(3),
            hashes=hashes,
            sha256=next(iter(hashes)) if len(hashes) == 1 else None,
        )
        pinned[release.name] = release
    return pinned


# ------------------------------------------------------------------ completion


def complete_python_sbom(
    sbom: Sbom,
    project_path: str | Path,
    *,
    registry: bool = False,
    requirements: Path | None = None,
    client: Any = None,
) -> PythonDetails:
    """Fill Python components' versions, hashes, licences and suppliers (see the module docstring).

    Args:
        sbom: The generated SBOM; changed in place.
        project_path: The scanned project.
        registry: Also ask PyPI for what local files do not say.
        requirements: A pinned requirements file to read; default
            ``requirements.txt`` in the project, if there is one.
        client: An ``httpx.Client`` for PyPI (one is made if ``None``).
    """
    project = Path(project_path).resolve()
    uv = find_uv_project(project)
    locked = read_uv_lock(uv.lockfile) if uv else {}
    if requirements is None and _is_regular_file(project / "requirements.txt"):
        requirements = project / "requirements.txt"
    pinned = read_requirements(requirements) if requirements else {}

    details = PythonDetails()
    targets: list[tuple[Component, LockedRelease | None]] = []
    root = sbom.metadata.component if sbom.metadata else None
    for component in ([root] if root is not None else []) + list(sbom.components):
        name = _python_name(component, locked)
        if name is None:
            continue
        release = _release_for(component, name, pinned, locked)
        if release is not None and _apply_lock(component, release):
            details.from_lockfile += component is not root
        if release is not None and release.local_path is not None:
            meta = _pyproject_metadata(release.local_path / "pyproject.toml")
            if meta:
                apply_metadata(component, meta)
        if component is not root:
            targets.append((component, release))

    installed = _installed_metadata([project, *([uv.root] if uv else [])])
    for component, _release in targets:
        found = installed.get((canonical_name(component.name), component.version or ""))
        if found and apply_metadata(component, found):
            details.from_environment += 1

    if registry:
        _from_pypi(targets, details, client)

    for component, _release in targets:
        details.packages += 1
        details.with_version += bool(component.version)
        details.with_hash += bool(component.hashes)
        details.with_license += bool(component.licenses)
        details.with_supplier += bool(component.supplier and component.supplier.name)
    return details


def _python_name(component: Component, locked: dict[str, list[LockedRelease]]) -> str | None:
    """Canonical name of a Python package component, or ``None`` for anything else."""
    if component.purl:
        parsed = parse_purl(component.purl)
        return canonical_name(parsed.name) if parsed is not None and parsed.type == "pypi" else None
    # Workspace members have no purl (they are not from an index).
    name = canonical_name(component.name)
    return name if any(r.local_path for r in locked.get(name, [])) else None


def _release_for(
    component: Component,
    name: str,
    pinned: dict[str, LockedRelease],
    locked: dict[str, list[LockedRelease]],
) -> LockedRelease | None:
    candidates = ([pinned[name]] if name in pinned else []) + locked.get(name, [])
    if component.version:
        return next((r for r in candidates if r.version == component.version), None)
    versions = {r.version for r in candidates if r.version}
    return candidates[0] if len(versions) == 1 else None


def _apply_lock(component: Component, release: LockedRelease) -> bool:
    """Version and hash from the lockfile, where the component has none."""
    changed = False
    if not component.version and release.version:
        component.version = release.version
        parsed = parse_purl(component.purl or "")
        if parsed is not None and not parsed.version:
            component.purl = parsed._replace(version=release.version).to_string()
        changed = True
    if not component.hashes and release.sha256:
        component.hashes = [Hash(alg="SHA-256", content=release.sha256)]
        changed = True
    return changed


def _from_pypi(targets: list[tuple[Component, LockedRelease | None]], details: PythonDetails, client: Any) -> None:
    """Ask PyPI for what is still missing, one request per package, in parallel."""
    todo = [
        (component, release)
        for component, release in targets
        if component.version
        and component.purl
        and (release is None or release.local_path is None)
        and (release is None or release.registry is None or release.registry in PYPI_INDEXES)
        and not (component.licenses and component.supplier and component.supplier.name and component.hashes)
    ]
    if not todo:
        return
    import httpx

    owned = client is None
    http = client if client is not None else httpx.Client(timeout=PYPI_TIMEOUT, follow_redirects=False)
    stop = threading.Event()
    lock = threading.Lock()

    def fetch(item: tuple[Component, LockedRelease | None]) -> None:
        component, release = item
        if stop.is_set():
            return
        from sbombox_core.enrich import _seg

        url = PYPI_JSON.format(name=_seg(component.name), version=_seg(component.version))
        try:
            resp = http.get(url)
        except httpx.TransportError as exc:
            with lock:
                details.registry_error = details.registry_error or f"PyPI unreachable: {exc}"
            stop.set()
            return
        if resp.status_code != 200:
            _log.info("PyPI returned %s for %s", resp.status_code, url)
            return
        try:
            data = resp.json()
        except ValueError:
            return
        info = data.get("info") if isinstance(data, dict) else None
        if not isinstance(info, dict):
            return
        with lock:
            changed = apply_metadata(component, metadata_from_pypi_json(info))
            if not component.description and isinstance(info.get("summary"), str):
                component.description = info["summary"][:500]
            if not component.hashes:
                allowed = release.hashes if release is not None and release.hashes else None
                files = data.get("urls") if isinstance(data.get("urls"), list) else []
                digest = sdist_sha256(files, allowed)
                if digest is not None:
                    component.hashes = [digest]
                    changed = True
            details.from_registry += changed

    try:
        with ThreadPoolExecutor(max_workers=PYPI_WORKERS) as pool:
            list(pool.map(fetch, todo))
    finally:
        if owned:
            http.close()


# ------------------------------------------------------------------ local metadata


def _pyproject_metadata(path: Path) -> dict[str, Any]:
    """A workspace member's ``[project]`` table in the shape of package metadata."""
    project = _read_toml(path).get("project")
    if not isinstance(project, dict):
        return {}
    license_value = project.get("license")
    meta: dict[str, Any] = {
        "license_expression": license_value if isinstance(license_value, str) else None,
        "license": license_value.get("text") if isinstance(license_value, dict) else None,
        "classifiers": [c for c in project.get("classifiers", []) if isinstance(c, str)]
        if isinstance(project.get("classifiers"), list) else [],
    }
    for role in ("author", "maintainer"):
        people = project.get(f"{role}s")
        people = [p for p in people if isinstance(p, dict)] if isinstance(people, list) else []
        names = [p["name"] for p in people if isinstance(p.get("name"), str)]
        meta[role] = ", ".join(names) or None
        meta[f"{role}_email"] = ", ".join(p["email"] for p in people if isinstance(p.get("email"), str)) or None
    return meta


def _installed_metadata(roots: list[Path]) -> dict[tuple[str, str], dict[str, Any]]:
    """``METADATA`` of packages installed in ``.venv`` below each root, by (name, version)."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    seen: set[Path] = set()
    for root in roots:
        venv = root / ".venv"
        if venv in seen or venv.is_symlink() or not venv.is_dir():
            continue
        seen.add(venv)
        for site in [*venv.glob("lib/python*/site-packages"), venv / "Lib" / "site-packages"]:
            if site.is_symlink() or not site.is_dir():
                continue
            for dist_info in site.glob("*.dist-info"):
                meta = _read_core_metadata(dist_info / "METADATA")
                if meta and meta.get("name") and meta.get("version"):
                    found.setdefault((canonical_name(meta["name"]), meta["version"]), meta)
    return found


def _read_core_metadata(path: Path) -> dict[str, Any] | None:
    text = _read_text(path, MAX_METADATA_BYTES)
    if text is None:
        return None
    headers = HeaderParser().parsestr(text.split("\n\n", 1)[0] + "\n\n")
    return {
        "name": headers.get("Name"),
        "version": headers.get("Version"),
        "license_expression": headers.get("License-Expression"),
        "license": headers.get("License"),
        "classifiers": headers.get_all("Classifier") or [],
        "author": headers.get("Author"),
        "author_email": headers.get("Author-email"),
        "maintainer": headers.get("Maintainer"),
        "maintainer_email": headers.get("Maintainer-email"),
    }


# ------------------------------------------------------------------ file helpers


def _project_name(pyproject: Path) -> str | None:
    project = _read_toml(pyproject).get("project")
    name = project.get("name") if isinstance(project, dict) else None
    return name if isinstance(name, str) and name else None


def _declares_uv_workspace(pyproject: Path) -> bool:
    tool = _read_toml(pyproject).get("tool")
    uv = tool.get("uv") if isinstance(tool, dict) else None
    return isinstance(uv, dict) and isinstance(uv.get("workspace"), dict)


def _read_toml(path: Path) -> dict[str, Any]:
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return {}
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return {}


def _read_text(path: Path, limit: int) -> str | None:
    """A regular file's text (never through a symlink), or ``None`` if absent or too large."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        return handle.read(limit + 1).decode("utf-8", errors="replace")


def _is_regular_file(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def _sha256(value: Any) -> str | None:
    if isinstance(value, str) and (m := re.fullmatch(r"sha256:([0-9a-fA-F]{64})", value)):
        return m.group(1).lower()
    return None
