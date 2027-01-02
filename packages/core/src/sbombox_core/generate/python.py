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
4. Optionally, for packages that are from PyPI as far as
   :mod:`sbombox_core.generate.sources` can tell, what is still missing: from deps.dev, up to 100 packages per request, and then
   from PyPI's JSON API (one request per package, escaped and with a timeout; stops at the first network failure)
   or from the local cache of its answers.

Nothing already in a component is overwritten. Files from the scanned
repository are only parsed, never executed, and symlinks are not followed.
"""

from __future__ import annotations

import contextlib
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
from sbombox_core.model.common import Hash, LicenseChoice
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression
from sbombox_core.util.links import add_source_link
from sbombox_core.util.purl import parse_purl
from sbombox_core.util.supplier import SOURCE_PACKAGE_METADATA, fill_supplier

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.generate.sources import PackageSources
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
_NAME = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")
#: PyPI's JSON API.
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
#: The ``info`` fields of a PyPI answer that are used, and so kept in the cache.
_PYPI_FIELDS = ("license_expression", "license", "author", "author_email", "maintainer", "maintainer_email", "summary")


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
    #: It came from a Git repository, a URL or a file, not from an index.
    elsewhere: bool = False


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
    #: Lookups answered by the local cache instead of PyPI.
    from_cache: int = 0
    registry_error: str | None = None
    #: Packages that could have been looked up but are not from PyPI, by where they come from.
    withheld: dict[str, int] = field(default_factory=dict)
    #: ``"name version"`` of releases whose PyPI answer has none of the locked files, and so was not used.
    mismatched: list[str] = field(default_factory=list)
    #: Hosts whose rate limit made us skip lookups, and those that answered after a wait.
    throttled: list[str] = field(default_factory=list)
    #: Hosts that did not answer every lookup.
    unreachable: list[str] = field(default_factory=list)
    slowed: list[str] = field(default_factory=list)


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
        release.elsewhere = any(key in source for key in ("git", "url", "path"))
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
    cache: LookupCache | None = None,
    sources: PackageSources | None = None,
) -> PythonDetails:
    """Fill Python components' versions, hashes, licences and suppliers (see the module docstring).

    Args:
        sbom: The generated SBOM; changed in place.
        project_path: The scanned project.
        registry: Also ask PyPI for what local files do not say.
        requirements: A pinned requirements file to read; default
            ``requirements.txt`` in the project, if there is one.
        client: An ``httpx.Client`` for PyPI (one is made if ``None``).
        cache: Where PyPI's answers are kept between runs, if anywhere.
        sources: Which packages may be looked up; read from the project if ``None``.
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
                apply_metadata(component, meta, SOURCE_PACKAGE_METADATA)
        if component is not root:
            targets.append((component, release))

    installed = _installed_metadata([project, *([uv.root] if uv else [])])
    for component, _release in targets:
        found = installed.get((canonical_name(component.name), component.version or ""))
        if found and apply_metadata(component, found, SOURCE_PACKAGE_METADATA):
            details.from_environment += 1

    if registry:
        if sources is None:
            from sbombox_core.generate.sources import PackageSources, ProjectFiles

            sources = PackageSources(ProjectFiles(project))
        _from_pypi(targets, details, client, cache, sources)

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


def _from_pypi(
    targets: list[tuple[Component, LockedRelease | None]],
    details: PythonDetails,
    client: Any,
    cache: LookupCache | None,
    sources: PackageSources,
) -> None:
    """Ask PyPI for what is still missing, one request per package, in parallel."""
    from sbombox_core.generate.sources import purl_origins, release_origins

    todo = []
    for component, release in targets:
        if not (component.version and component.purl) or (release is not None and release.local_path is not None):
            continue
        if component.licenses and component.supplier and component.supplier.name and component.hashes:
            continue
        # The lockfile can be a workspace's, above the project, so what it says is passed on.
        known = [*purl_origins(component), *(release_origins(release) if release is not None else [])]
        source = sources.withheld("pypi", None, component.name, component.version, purl=component.purl, origins=known)
        if source is None:
            todo.append((component, release))
        else:
            details.withheld[source] = details.withheld.get(source, 0) + 1
    if not todo:
        return
    from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError, host_limit
    from sbombox_core.enrich.registries import facts_from_address, lookup, prefetch

    lock = threading.Lock()

    def batched(component: Component, release: LockedRelease | None) -> bool:
        """Whether deps.dev is asked first. It has no digests, which PyPI's one answer has with everything else.

        They also show whether a package is the public one of that name, where a file does not say it is from PyPI.
        """
        certain = not details.withheld and (release is None or release.registry is not None or not release.hashes)
        return certain and "hash" not in _missing(component) and _NAME.fullmatch(canonical_name(component.name)) is not None

    def from_deps_dev(component: Component, http: RegistryClient) -> bool:
        """Fill what deps.dev knows; whether that is all."""
        needs = _missing(component)
        facts = lookup("pypi", None, canonical_name(component.name), component.version or "", http, needs, cache)
        with lock:
            details.from_cache += facts.cached
            if not component.licenses and facts.licenses:
                stated = " AND ".join(f"({x})" if " " in x and len(facts.licenses) > 1 else x for x in facts.licenses)
                if is_valid_spdx_license(stated):
                    component.licenses = [LicenseChoice(expression=normalize_license_expression(stated))]
            changed = fill_supplier(component, facts.supplier, facts.supplier_source, facts.supplier_url)
            changed = add_source_link(component, facts.source_repo) or changed
            if not (missing := _missing(component)):
                details.from_registry += changed or missing != needs
        return not missing

    def fetch(item: tuple[Component, LockedRelease | None]) -> None:
        component, release = item
        if http.stopped:
            return
        try:
            if batched(component, release) and from_deps_dev(component, http):
                return
            answer, cached = _pypi_release(component.name, component.version or "", http, cache)
        except RegistryUnreachableError as exc:
            with lock:
                details.registry_error = details.registry_error or f"PyPI unreachable: {exc}"
            return
        if answer is None:
            return
        info = answer["info"]
        with lock:
            details.from_cache += cached
            published = {f["digests"]["sha256"].lower() for f in answer["files"]}
            if release is not None and release.hashes and published and published.isdisjoint(release.hashes):
                details.mismatched.append(f"{component.name} {component.version}")
                return
            metadata = metadata_from_pypi_json(info)
            owner = facts_from_address("pypi", None, component.name, metadata.get("source_repo"))
            changed = fill_supplier(component, owner.supplier, owner.supplier_source, owner.supplier_url)
            changed = apply_metadata(component, metadata) or changed
            if not component.description and isinstance(info.get("summary"), str):
                component.description = info["summary"][:500]
            if not component.hashes:
                allowed = release.hashes if release is not None and release.hashes else None
                digest = sdist_sha256(answer["files"], allowed)
                if digest is not None:
                    component.hashes = [digest]
                    changed = True
            details.from_registry += changed

    with (
        RegistryClient(client) as http,
        ThreadPoolExecutor(max_workers=host_limit("pypi.org")) as pool,
    ):
        with contextlib.suppress(RegistryUnreachableError):
            asked: list[tuple[str, str | None, str, str, set[str]]] = [
                ("pypi", None, canonical_name(c.name), c.version or "", _missing(c)) for c, r in todo if batched(c, r)
            ]
            prefetch(asked, http, cache)
        list(pool.map(fetch, todo))
    details.throttled, details.slowed = http.skipped_hosts, http.slowed_hosts
    if http.answered_hosts:  # else ``registry_error`` says it
        details.unreachable = http.unreachable_hosts


def _missing(component: Component) -> set[str]:
    has = {"license": component.licenses, "supplier": component.supplier and component.supplier.name, "hash": component.hashes}
    return {need for need, value in has.items() if not value}


def _pypi_release(
    name: str, version: str, http: RegistryClient, cache: LookupCache | None
) -> tuple[dict[str, Any] | None, bool]:
    """``{"info": ..., "files": ...}`` for one release, and whether the cache had it."""
    from sbombox_core.enrich import _seg

    key = f"pypi.org//{canonical_name(name)}@{version}"  # another answer than deps.dev's
    stored = _pypi_answer(cache.get(key)) if cache is not None else None
    if stored is not None:
        return stored, True
    data = http.fetch(PYPI_JSON.format(name=_seg(name), version=_seg(version))).value
    if not isinstance(data, dict):
        return None, False
    answer = _pypi_answer({"info": data.get("info"), "files": data.get("urls")})
    if answer is not None and cache is not None:
        cache.put(key, answer)
    return answer, False


def _pypi_answer(data: Any) -> dict[str, Any] | None:
    """The parts of a PyPI answer that are used, with anything of another type left out."""
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        return None
    kept: dict[str, Any] = {k: info[k] for k in _PYPI_FIELDS if isinstance(info.get(k), str)}
    text = kept.get("license", "").strip()
    if "\n" in text or len(text) > 200:  # a whole licence text, which metadata_license ignores
        del kept["license"]
    classifiers = info.get("classifiers")
    kept["classifiers"] = [c for c in classifiers if isinstance(c, str)] if isinstance(classifiers, list) else []
    links = info.get("project_urls")
    if isinstance(links, dict):
        kept["project_urls"] = {k: v for k, v in links.items() if isinstance(k, str) and isinstance(v, str)}
    files = []
    for f in data["files"] if isinstance(data.get("files"), list) else []:
        digests = f.get("digests") if isinstance(f, dict) else None
        if isinstance(digests, dict) and isinstance(digests.get("sha256"), str):
            files.append({"packagetype": f.get("packagetype"), "digests": {"sha256": digests["sha256"]}})
    return {"info": kept, "files": files}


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
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode):  # a folder of that name cannot even be opened as a file
            os.close(fd)
            return None
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > limit:
            return None
        return handle.read(limit + 1).decode("utf-8", errors="replace")


def _is_regular_file(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def _sha256(value: Any) -> str | None:
    if isinstance(value, str) and (m := re.fullmatch(r"sha256:([0-9a-fA-F]{64})", value)):
        return m.group(1).lower()
    return None
