"""Run ``npm sbom`` for projects whose packages have no usable version.

npm writes a purl for the project and for each workspace member, and refuses to
(``EINVALIDPURLTYPE``) when one has no ``version`` or one that is not semver.
Private apps often have none. :func:`copy_with_versions` mirrors what npm reads
into a temporary directory, with a stand-in version where one is needed, and
:meth:`NpmCopy.restore` takes the stand-ins out of the SBOM again, so it says
exactly what the project says. The project itself is never written to.

With ``--package-lock-only`` npm reads the lockfile, the root ``package.json``,
the ``package.json`` of each workspace member and linked ``file:`` package, and
the project's ``.npmrc`` (``omit`` and ``legacy-peer-deps`` change the result).
It does not read ``node_modules``, so that is not copied. Members must be copied
because npm finds them on disk: without them it recalculates which packages are
development-only, and lists those as shipped.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

__all__ = ["NpmCopy", "copy_with_versions", "declared_version", "needs_version"]

#: npm reads the first of these that exists.
_LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json")
_SKIP_DIRS = {".git", "node_modules"}
#: What npm accepts as a version (semver, with an optional leading ``v`` or ``=``).
_SEMVER = re.compile(
    r"\s*[v=\s]*\d+\.\d+\.\d+(?:-?[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\s*"
)


def needs_version(stderr: str) -> bool:
    """True when ``npm sbom`` failed because a package has no valid version."""
    return "EINVALIDPURLTYPE" in stderr or "Purl can only be generated for" in stderr


def declared_version(package_json: Path) -> str | None:
    """The version ``package_json`` declares, or ``None`` if it has none or cannot be read."""
    return _declared(_read(package_json))


@dataclass
class NpmCopy:
    """A temporary mirror of an npm project, and the stand-in versions in it."""

    path: Path
    #: Stand-in version -> what the project declares (``None``: nothing).
    stand_ins: dict[str, str | None] = field(default_factory=dict)
    #: The files that need a version, relative to the project.
    manifests: list[str] = field(default_factory=list)

    def restore(self, document: bytes) -> bytes:
        """``document`` (npm's CycloneDX JSON) with every stand-in replaced by what the project declares."""
        return json.dumps(self._restore(json.loads(document))).encode()

    def _restore(self, value: Any) -> Any:
        if isinstance(value, list):
            return [self._restore(item) for item in value]
        if isinstance(value, dict):
            return {
                key: self._restore(item)
                for key, item in value.items()
                if not (key == "version" and isinstance(item, str) and self.stand_ins.get(item, "") is None)
            }
        if isinstance(value, str):
            for stand_in, declared in self.stand_ins.items():
                if stand_in not in value:
                    continue
                version = declared or ""
                if value.startswith("pkg:"):
                    version = quote(version, safe="")
                value = value.replace(f"@{stand_in}", f"@{version}" if version else "").replace(stand_in, version)
        return value


def copy_with_versions(project_path: Path, workdir: Path) -> NpmCopy:
    """Mirror ``project_path`` below ``workdir`` with a version for every package that lacks one.

    Raises:
        ValueError: if the project's ``package.json`` or lockfile is not a JSON object.
    """
    # npm falls back to the directory's name for a package without one, so keep it.
    copy = NpmCopy(path=workdir / "npm" / (project_path.name or "project"))
    copy.path.mkdir(parents=True)

    root = _read(project_path / "package.json")
    lock_name = next((name for name in _LOCKFILES if (project_path / name).is_file()), _LOCKFILES[-1])
    lock = _read(project_path / lock_name)
    if root is None or lock is None:
        raise ValueError(f"package.json or {lock_name} is not valid JSON")
    packages = lock.get("packages")
    entries = {k: v for k, v in packages.items() if isinstance(v, dict)} if isinstance(packages, dict) else {}

    _give_version(copy, root, "package.json")
    if "" in entries and "version" in root:
        entries[""]["version"] = root["version"]
    _write(copy.path / "package.json", root)

    local = {location for location in entries if location and "node_modules" not in location.split("/")}
    members = set(local)
    if local or root.get("workspaces"):
        # Also those the lockfile does not know, so that npm still reports it as out of date.
        members |= _manifest_dirs(project_path)
    for location in sorted(members):
        target = Path(os.path.normpath(copy.path / location))
        if copy.path not in target.parents:
            continue  # A lockfile can name any path; never write outside the copy.
        manifest = _read(project_path / location / "package.json")
        if manifest is None:
            continue
        if location in local:
            _give_version(copy, manifest, f"{location}/package.json")
            entries[location]["version"] = manifest["version"]
        _write(target / "package.json", manifest)

    # What has no manifest in the copy, e.g. a linked directory outside the project.
    for location, entry in entries.items():
        if not entry.get("link"):
            _give_version(copy, entry, f"{location}/package.json" if location in local else f"{lock_name}: {location}")
    _write(copy.path / lock_name, lock)

    npmrc = project_path / ".npmrc"
    if npmrc.is_file():
        # Nothing is fetched, so credentials stay where they are.
        lines = npmrc.read_text(errors="replace").splitlines()
        kept = [line for line in lines if not re.match(r"\s*(//|_|(cert|key|username|email)\s*=)", line)]
        (copy.path / ".npmrc").write_text("\n".join(kept) + "\n")
    return copy


def _give_version(copy: NpmCopy, package: dict[str, Any], source: str) -> None:
    """Put a stand-in version in ``package`` unless it has one npm accepts."""
    declared = _declared(package)
    if declared is not None and _SEMVER.fullmatch(declared):
        return
    # Random, so it cannot be mistaken for a version that is really in the document.
    stand_in = f"0.0.0-sbombox-{secrets.token_hex(8)}"
    copy.stand_ins[stand_in] = declared
    copy.manifests.append(source)
    package["version"] = stand_in


def _declared(package: dict[str, Any] | None) -> str | None:
    version = package.get("version") if package else None
    return version.strip() or None if isinstance(version, str) else None


def _manifest_dirs(project_path: Path) -> set[str]:
    found = set()
    for dirpath, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        if "package.json" in files and Path(dirpath) != project_path:
            found.add(Path(dirpath).relative_to(project_path).as_posix())
    return found


def _read(path: Path) -> dict[str, Any] | None:
    """The JSON object in ``path``, or ``None``."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
