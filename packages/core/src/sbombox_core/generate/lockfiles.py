"""Read lockfiles and manifests of non-Python ecosystems.

Each reader returns the packages a lockfile pins, as :class:`LockedPackage`,
with what the file itself records: the version, the digest of the package
archive where the format keeps one, the packages each one requires, and, for
Composer, licences and authors. :func:`manifest_root` reads the project's own
name and version from its manifest.

Digests of the published archive are taken, plus one exception: Go modules
get the ``h1:`` value from ``go.sum`` (see :func:`_go_sum`), which is a
SHA-256 over the module's file list rather than over its ``.zip``, as cdxgen
records it; the component says so in a property. Other values that look like
hashes but identify something else are left out, because a consumer checking
them against the downloaded file would find a mismatch:

* ``Podfile.lock`` checksums hash the podspec, not the pod's sources;
* Conan recipe revisions and Swift/Git commit ids are not archive digests.

Files are parsed, never executed, symlinks are not followed and every file is
size-capped (see :func:`sbombox_core.generate.python._read_text`).
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import tomllib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.python import MAX_LOCKFILE_BYTES, _read_text
from sbombox_core.model.common import Hash

if TYPE_CHECKING:
    from pathlib import Path

__all__ = [
    "LockedPackage",
    "Lockfile",
    "ManifestRoot",
    "manifest_root",
    "package_key",
    "read_lockfiles",
]

_log = logging.getLogger(__name__)

#: Largest manifest read, in bytes.
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
#: Directory levels searched below the root for per-project NuGet lockfiles.
MAX_NESTED_DEPTH = 6
_SKIP_DIRS = {".git", "node_modules", ".venv", "target", "bin", "obj", "vendor", "Pods", ".build"}

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_HEX40 = re.compile(r"[0-9a-fA-F]{40}")


def package_key(purl_type: str, namespace: str | None, name: str) -> str:
    """The key packages are matched on: purl type, namespace and name, case-folded."""
    return f"{purl_type}:{(namespace or '').lower()}/{name.lower()}"


@dataclass
class LockedPackage:
    """One package as a lockfile pins it."""

    type: str
    name: str
    namespace: str = ""
    version: str | None = None
    hashes: list[Hash] = field(default_factory=list)
    #: ``(name, version or None)`` of the packages this one requires, in the
    #: lockfile's own naming (see :meth:`Lockfile.resolve`).
    requires: list[tuple[str, str | None]] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)
    authors: list[str] = field(default_factory=list)
    #: The project's own package (a Cargo workspace crate, for instance).
    local: bool = False
    #: Component properties to record with the hashes, e.g. where a digest came from.
    properties: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return package_key(self.type, self.namespace, self.name)


@dataclass
class Lockfile:
    """The packages of one lockfile and what it says about the graph."""

    path: Path
    type: str
    packages: list[LockedPackage] = field(default_factory=list)
    #: Whether :attr:`LockedPackage.requires` is the complete list for every package.
    graph: bool = False
    #: The root project's direct requirements, ``(name, version or None)``, when known.
    direct: list[tuple[str, str | None]] | None = None

    def resolve(self, name: str, version: str | None = None) -> LockedPackage | None:
        """The package ``name`` (at ``version`` when there are several)."""
        wanted = _split_name(self.type, name)
        found = [p for p in self.packages if p.key == package_key(self.type, *wanted)]
        if version is not None:
            exact = [p for p in found if p.version == version]
            if exact:
                return exact[0]
        return found[0] if len(found) == 1 else None


@dataclass
class ManifestRoot:
    """The project's own name and version, as its manifest declares them."""

    name: str
    version: str | None = None
    group: str | None = None
    source: str = ""


# ------------------------------------------------------------------ dispatch


def read_lockfiles(project_path: Path, ecosystems: list[str]) -> list[Lockfile]:
    """Every lockfile of ``ecosystems`` found in ``project_path``."""
    found: list[Lockfile] = []
    for eco in ecosystems:
        for reader in _READERS.get(eco, ()):
            try:
                lock = reader(project_path)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                _log.info("Cannot read the %s lockfile in %s: %s", eco, project_path, exc)
                continue
            if lock is not None:
                found.extend(lock if isinstance(lock, list) else [lock])
    return found


def manifest_root(project_path: Path, ecosystems: list[str]) -> ManifestRoot | None:
    """The project's name and version from the first manifest that gives a name."""
    for eco in ecosystems:
        reader = _ROOT_READERS.get(eco)
        if reader is None:
            continue
        try:
            root = reader(project_path)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            _log.info("Cannot read the %s manifest in %s: %s", eco, project_path, exc)
            continue
        if isinstance(root, ManifestRoot) and root.name:
            root.name = root.name.strip()[:200]
            root.version = root.version.strip()[:100] if root.version else None
            return root
    return None


# ------------------------------------------------------------------ lockfile readers


def _cargo(project_path: Path) -> Lockfile | None:
    path = project_path / "Cargo.lock"
    data = _toml(path)
    if not data:
        return None
    lock = Lockfile(path=path, type="cargo", graph=True)
    for entry in data.get("package") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        source = entry.get("source")
        package = LockedPackage(
            type="cargo",
            name=entry["name"],
            version=_str(entry.get("version")),
            local=source is None,
        )
        checksum = entry.get("checksum")
        if isinstance(checksum, str) and _HEX64.fullmatch(checksum):
            package.hashes.append(Hash(alg="SHA-256", content=checksum.lower()))
        for dep in entry.get("dependencies") or []:
            if isinstance(dep, str) and dep.split():
                parts = dep.split()
                package.requires.append((parts[0], parts[1] if len(parts) > 1 else None))
        lock.packages.append(package)
    manifest = _toml(project_path / "Cargo.toml").get("package")
    root_name = manifest.get("name") if isinstance(manifest, dict) else None
    root = next((p for p in lock.packages if p.local and p.name == root_name), None)
    if root is not None:
        lock.direct = list(root.requires)
    return lock


def _nuget(project_path: Path) -> list[Lockfile]:
    locks = []
    for path in _nested(project_path, "packages.lock.json"):
        data = _json(path)
        frameworks = data.get("dependencies") if isinstance(data, dict) else None
        if not isinstance(frameworks, dict):
            continue
        lock = Lockfile(path=path, type="nuget", graph=True, direct=[])
        seen: dict[str, LockedPackage] = {}
        for packages in frameworks.values():
            if not isinstance(packages, dict):
                continue
            resolved = {n.lower(): _str(p.get("resolved")) for n, p in packages.items() if isinstance(p, dict)}
            for name, entry in packages.items():
                if not isinstance(entry, dict) or entry.get("type") == "Project":
                    continue
                version = _str(entry.get("resolved"))
                package = seen.get(f"{name.lower()}@{version}")
                if package is None:
                    package = LockedPackage(type="nuget", name=name, version=version)
                    digest = _b64_hex(entry.get("contentHash"), 64)
                    if digest:
                        package.hashes.append(Hash(alg="SHA-512", content=digest))
                    seen[f"{name.lower()}@{version}"] = package
                    lock.packages.append(package)
                for dep in entry.get("dependencies") or {}:
                    pair = (dep, resolved.get(dep.lower()))
                    if pair not in package.requires:
                        package.requires.append(pair)
                if entry.get("type") == "Direct" and lock.direct is not None and (name, version) not in lock.direct:
                    lock.direct.append((name, version))
        locks.append(lock)
    return locks


_COMPOSER_PLATFORM = re.compile(r"^(php|hhvm|composer(-plugin|-runtime)?-api|ext-.*|lib-.*)$", re.I)


def _composer(project_path: Path) -> Lockfile | None:
    path = project_path / "composer.lock"
    data = _json(path)
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        return None
    lock = Lockfile(path=path, type="composer", graph=True)
    for entry in data["packages"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        namespace, name = _split_name("composer", entry["name"])
        package = LockedPackage(type="composer", namespace=namespace, name=name, version=_str(entry.get("version")))
        dist = _dict(entry.get("dist"))
        shasum = dist.get("shasum")
        if isinstance(shasum, str) and _HEX40.fullmatch(shasum):
            package.hashes.append(Hash(alg="SHA-1", content=shasum.lower()))
        package.licenses = [x for x in entry.get("license") or [] if isinstance(x, str)]
        package.authors = [
            a["name"] for a in entry.get("authors") or [] if isinstance(a, dict) and isinstance(a.get("name"), str)
        ]
        package.requires = [(dep, None) for dep in (entry.get("require") or {}) if not _COMPOSER_PLATFORM.match(dep)]
        lock.packages.append(package)
    manifest = _json(project_path / "composer.json")
    if isinstance(manifest, dict) and isinstance(manifest.get("require"), dict):
        lock.direct = [(dep, None) for dep in manifest["require"] if not _COMPOSER_PLATFORM.match(dep)]
    return lock


_GEM_SPEC = re.compile(r"^    ([^\s(]+) \(([^)]+)\)$")
_GEM_DEP = re.compile(r"^      ([^\s(]+)")
_GEM_TOP = re.compile(r"^  ([^\s(!]+)!?")
_GEM_CHECKSUM = re.compile(r"^  ([^\s(]+) \(([^)]+)\) sha256=([0-9a-fA-F]{64})$")


def _gem(project_path: Path) -> Lockfile | None:
    path = project_path / "Gemfile.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="gem", graph=True, direct=[])
    by_name: dict[str, LockedPackage] = {}
    checksums: dict[tuple[str, str], str] = {}
    section, current = "", None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section, current = line.strip(), None
            continue
        if section in ("GEM", "GIT", "PATH") and (m := _GEM_SPEC.match(line)):
            name, version = m.group(1), _gem_version(m.group(2))
            current = by_name.get(name)
            if current is None:
                current = LockedPackage(type="gem", name=name, version=version, local=section == "PATH")
                by_name[name] = current
                lock.packages.append(current)
        elif section in ("GEM", "GIT", "PATH") and current is not None and (m := _GEM_DEP.match(line)):
            if (m.group(1), None) not in current.requires:
                current.requires.append((m.group(1), None))
        elif section == "DEPENDENCIES" and (m := _GEM_TOP.match(line)) and lock.direct is not None:
            lock.direct.append((m.group(1), None))
        elif section == "CHECKSUMS" and (m := _GEM_CHECKSUM.match(line)):
            checksums.setdefault((m.group(1), _gem_version(m.group(2))), m.group(3).lower())
    for package in lock.packages:
        digest = checksums.get((package.name, package.version or ""))
        if digest:
            package.hashes.append(Hash(alg="SHA-256", content=digest))
    return lock


def _gem_version(value: str) -> str:
    """``1.16.0-x86_64-linux`` -> ``1.16.0``: platform gems share the gem's version."""
    return re.split(r"-(?=[a-z])", value.strip(), maxsplit=1)[0]


_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)(\s*//\s*indirect)?\s*$")


def _golang(project_path: Path) -> Lockfile | None:
    path = project_path / "go.mod"
    text = _read_text(path, MAX_MANIFEST_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="golang", direct=[])
    sums = _go_sum(project_path)
    block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        if not (block or line.startswith("require ")) or not (m := _GO_REQUIRE.match(line)):
            continue
        namespace, name = _split_name("golang", m.group(1))
        package = LockedPackage(type="golang", namespace=namespace, name=name, version=m.group(2))
        digest = sums.get((m.group(1), m.group(2)))
        if digest:
            package.hashes.append(Hash(alg="SHA-256", content=digest))
            package.properties[GO_HASH_PROPERTY] = GO_HASH_SOURCE
        lock.packages.append(package)
        if not m.group(3) and lock.direct is not None:
            lock.direct.append((m.group(1), m.group(2)))
    return lock


#: Component property naming where a Go module's SHA-256 came from.
GO_HASH_PROPERTY = "sbombox:hash:source"
GO_HASH_SOURCE = "go.sum h1 (dirhash)"
_GO_SUM = re.compile(r"^(\S+) (v[^\s/]+) h1:([A-Za-z0-9+/]{43}=)$")


def _go_sum(project_path: Path) -> dict[tuple[str, str], str]:
    """``go.sum``'s ``h1:`` value of each module, as hex, by ``(module, version)``.

    ``h1:`` is Go's dirhash: a SHA-256 over a sorted list of the SHA-256 of
    every file in the module, not a digest of the module's ``.zip``, so it
    cannot be checked with ``sha256sum`` on a download; ``go mod verify`` and
    the Go checksum database check it. cdxgen records it as the module's
    SHA-256 the same way. Only the module's own line is used, never the
    ``<version>/go.mod`` line, which hashes the ``go.mod`` file alone.
    """
    text = _read_text(project_path / "go.sum", MAX_LOCKFILE_BYTES)
    found: dict[tuple[str, str], str] = {}
    for line in (text or "").splitlines():
        m = _GO_SUM.match(line.strip())
        if m is None:  # includes every "<version>/go.mod h1:" line
            continue
        digest = _b64_hex(m.group(3), 32)
        if digest:
            found.setdefault((m.group(1), m.group(2)), digest)
    return found


def _pub(project_path: Path) -> Lockfile | None:
    path = project_path / "pubspec.lock"
    data = _yaml(path)
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return None
    lock = Lockfile(path=path, type="pub", direct=[])
    for name, entry in packages.items():
        if not isinstance(entry, dict) or not isinstance(name, str):
            continue
        package = LockedPackage(
            type="pub", name=name, version=_str(entry.get("version")), local=entry.get("source") in ("path", "sdk")
        )
        description = entry.get("description")
        digest = description.get("sha256") if isinstance(description, dict) else None
        if isinstance(digest, str) and _HEX64.fullmatch(digest):
            package.hashes.append(Hash(alg="SHA-256", content=digest.lower()))
        lock.packages.append(package)
        if entry.get("dependency") == "direct main" and lock.direct is not None:
            lock.direct.append((name, package.version))
    return lock


_POD = re.compile(r"^([^\s(]+) \(([^)]+)\)$")


def _cocoapods(project_path: Path) -> Lockfile | None:
    path = project_path / "Podfile.lock"
    data = _yaml(path)
    pods = data.get("PODS") if isinstance(data, dict) else None
    if not isinstance(pods, list):
        return None
    lock = Lockfile(path=path, type="cocoapods", graph=True, direct=[])
    by_name: dict[str, LockedPackage] = {}
    for item in pods:
        spec, deps = next(iter(item.items())) if isinstance(item, dict) and item else (item, [])
        if not isinstance(spec, str) or not (m := _POD.match(spec.strip())):
            continue
        name = m.group(1).split("/")[0]
        package = by_name.get(name)
        if package is None:
            package = LockedPackage(type="cocoapods", name=name, version=m.group(2))
            by_name[name] = package
            lock.packages.append(package)
        for dep in deps if isinstance(deps, list) else []:
            dep_name = str(dep).split(" ", 1)[0].split("/")[0]
            if dep_name != name and (dep_name, None) not in package.requires:
                package.requires.append((dep_name, None))
    for dep in data.get("DEPENDENCIES") or []:
        dep_name = str(dep).split(" ", 1)[0].split("/")[0]
        if lock.direct is not None and (dep_name, None) not in lock.direct:
            lock.direct.append((dep_name, None))
    return lock


_MIX_ENTRY = re.compile(
    r'^\s*"([^"]+)":\s*\{:hex,\s*:"?([\w.-]+)"?,\s*"([^"]+)",\s*"[0-9a-fA-F]*",\s*\[[^\]]*\],\s*'
    r'\[(.*)\],\s*"[^"]*",\s*"([0-9a-fA-F]{64})"\}',
)
_MIX_DEP = re.compile(r'\{:"?([\w.-]+)"?,')


def _mix(project_path: Path) -> Lockfile | None:
    path = project_path / "mix.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="hex", graph=True)
    for line in text.splitlines():
        if not (m := _MIX_ENTRY.match(line)):
            continue
        package = LockedPackage(type="hex", name=m.group(2), version=m.group(3))
        package.hashes.append(Hash(alg="SHA-256", content=m.group(5).lower()))
        package.requires = [(dep, None) for dep in _MIX_DEP.findall(m.group(4))]
        lock.packages.append(package)
    return lock if lock.packages else None


_REBAR_PKG = re.compile(r'\{<<"([^"]+)">>,\s*\{pkg,\s*<<"([^"]+)">>,\s*<<"([^"]+)">>(?:,[^}]*)?\},\s*(\d+)\}')
_REBAR_EXT = re.compile(r"\{pkg_hash_ext,\s*\[(.*?)\]\}", re.S)
_REBAR_HASH = re.compile(r'\{<<"([^"]+)">>,\s*<<"([0-9A-Fa-f]{64})">>\}')


def _rebar(project_path: Path) -> Lockfile | None:
    path = project_path / "rebar.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="hex", direct=[])
    ext = _REBAR_EXT.search(text)
    digests = dict(_REBAR_HASH.findall(ext.group(1))) if ext else {}
    for app, pkg, version, level in _REBAR_PKG.findall(text):
        package = LockedPackage(type="hex", name=pkg, version=version)
        if app in digests:
            package.hashes.append(Hash(alg="SHA-256", content=digests[app].lower()))
        lock.packages.append(package)
        if level == "0" and lock.direct is not None:
            lock.direct.append((pkg, version))
    return lock if lock.packages else None


def _swift(project_path: Path) -> Lockfile | None:
    path = project_path / "Package.resolved"
    data = _json(path)
    if not isinstance(data, dict):
        return None
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    lock = Lockfile(path=path, type="swift")
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        location = _str(pin.get("location") or pin.get("repositoryURL"))
        state = _dict(pin.get("state"))
        if not location:
            continue
        namespace, name = _split_name("swift", _swift_identity(location))
        lock.packages.append(
            LockedPackage(type="swift", namespace=namespace, name=name, version=_str(state.get("version")))
        )
    manifest = _read_text(project_path / "Package.swift", MAX_MANIFEST_BYTES)
    if manifest is not None:
        urls = re.findall(r'\.package\(\s*(?:name:\s*"[^"]*",\s*)?url:\s*"([^"]+)"', manifest)
        lock.direct = [(_swift_identity(url), None) for url in urls]
    return lock


def _swift_identity(location: str) -> str:
    """``https://github.com/apple/swift-nio.git`` -> ``github.com/apple/swift-nio``."""
    value = re.sub(r"^[a-z+]+://", "", location.strip(), flags=re.I)
    value = re.sub(r"^[^@/]+@", "", value).replace(":", "/", 1) if "@" in value.split("/")[0] else value
    return re.sub(r"\.git$", "", value.rstrip("/"))


_CONAN_REF = re.compile(r"^([\w.+-]+)/([\w.+-]+)")


def _conan(project_path: Path) -> Lockfile | None:
    path = project_path / "conan.lock"
    data = _json(path)
    if not isinstance(data, dict):
        return None
    lock = Lockfile(path=path, type="conan")
    for ref in data.get("requires") or []:
        if isinstance(ref, str) and (m := _CONAN_REF.match(ref)):
            lock.packages.append(LockedPackage(type="conan", name=m.group(1), version=m.group(2)))
    direct = _conanfile_requires(project_path)
    lock.direct = direct or None
    return lock if lock.packages else None


def _conanfile_requires(project_path: Path) -> list[tuple[str, str | None]]:
    text = _read_text(project_path / "conanfile.txt", MAX_MANIFEST_BYTES)
    refs: list[str] = []
    if text is not None:
        section = ""
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line.startswith("["):
                section = line
            elif section == "[requires]" and line:
                refs.append(line)
    else:
        text = _read_text(project_path / "conanfile.py", MAX_MANIFEST_BYTES) or ""
        refs = re.findall(r'self\.requires\(\s*["\']([^"\']+)["\']', text)
    return [(m.group(1), m.group(2)) for ref in refs if (m := _CONAN_REF.match(ref))]


def _gradle(project_path: Path) -> Lockfile | None:
    path = project_path / "gradle.lockfile"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="maven")
    for line in text.splitlines():
        coordinates = line.split("=", 1)[0].strip()
        parts = coordinates.split(":")
        if line.startswith("#") or len(parts) != 3:
            continue
        lock.packages.append(LockedPackage(type="maven", namespace=parts[0], name=parts[1], version=parts[2]))
    _gradle_verification(project_path, lock)
    build = (
        _read_text(project_path / "build.gradle", MAX_MANIFEST_BYTES)
        or _read_text(project_path / "build.gradle.kts", MAX_MANIFEST_BYTES)
        or ""
    )
    direct = re.findall(
        r'(?:implementation|api|runtimeOnly)\s*\(?\s*["\']([\w.-]+:[\w.-]+)(?::([\w.+-]+))?["\']', build
    )
    lock.direct = [(ga, v or None) for ga, v in direct] or None
    return lock


def _gradle_verification(project_path: Path, lock: Lockfile) -> None:
    """SHA-256 (or SHA-512) of each jar from ``gradle/verification-metadata.xml``."""
    text = _read_text(project_path / "gradle" / "verification-metadata.xml", MAX_LOCKFILE_BYTES)
    if text is None:
        return
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(text.encode(), parser)
    except etree.XMLSyntaxError:
        return
    by_coordinates = {(p.namespace, p.name, p.version): p for p in lock.packages}
    for component in root.iter("{*}component"):
        package = by_coordinates.get((component.get("group"), component.get("name"), component.get("version")))
        if package is None or package.hashes:
            continue
        for artifact in component.iter("{*}artifact"):
            if not (artifact.get("name") or "").endswith((".jar", ".aar")):
                continue
            for tag, alg, size in (("sha512", "SHA-512", 128), ("sha256", "SHA-256", 64)):
                node = artifact.find(f"{{*}}{tag}")
                value = node.get("value") if node is not None else None
                if value and re.fullmatch(rf"[0-9a-fA-F]{{{size}}}", value):
                    package.hashes.append(Hash(alg=alg, content=value.lower()))
                    break
            if package.hashes:
                break


_READERS: dict[str, tuple[Any, ...]] = {
    "cargo": (_cargo,),
    "nuget": (_nuget,),
    "composer": (_composer,),
    "gem": (_gem,),
    "golang": (_golang,),
    "pub": (_pub,),
    "cocoapods": (_cocoapods,),
    "hex": (_mix, _rebar),
    "swift": (_swift,),
    "conan": (_conan,),
    "maven": (_gradle,),
}


# ------------------------------------------------------------------ manifest roots


def _root_cargo(project_path: Path) -> ManifestRoot | None:
    data = _toml(project_path / "Cargo.toml")
    package = _dict(data.get("package"))
    version = package.get("version")
    if isinstance(version, dict):  # version.workspace = true
        workspace = _dict(data.get("workspace"))
        version = _dict(workspace.get("package")).get("version")
    name = package.get("name")
    return ManifestRoot(name, _str(version), source="Cargo.toml") if isinstance(name, str) else None


def _root_golang(project_path: Path) -> ManifestRoot | None:
    text = _read_text(project_path / "go.mod", MAX_MANIFEST_BYTES) or ""
    m = re.search(r"^module\s+\"?([^\s\"]+)\"?", text, re.M)
    return ManifestRoot(m.group(1), source="go.mod") if m else None


def _root_composer(project_path: Path) -> ManifestRoot | None:
    data = _json(project_path / "composer.json")
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return None
    return ManifestRoot(data["name"], _str(data.get("version")), source="composer.json")


def _root_npm(project_path: Path) -> ManifestRoot | None:
    data = _json(project_path / "package.json")
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return None
    return ManifestRoot(data["name"], _str(data.get("version")), source="package.json")


def _root_maven(project_path: Path) -> ManifestRoot | None:
    text = _read_text(project_path / "pom.xml", MAX_MANIFEST_BYTES)
    if text is not None:
        from lxml import etree

        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
        try:
            pom = etree.fromstring(text.encode(), parser)
        except etree.XMLSyntaxError:
            pom = None
        if pom is not None:

            def child(node: Any, tag: str) -> str | None:
                found = node.find(f"{{*}}{tag}") if node is not None else None
                return found.text.strip() if found is not None and found.text else None

            parent = pom.find("{*}parent")
            artifact = child(pom, "artifactId")
            if artifact:
                version = child(pom, "version") or child(parent, "version")
                if version and "${" in version:
                    version = None
                return ManifestRoot(artifact, version, child(pom, "groupId") or child(parent, "groupId"), "pom.xml")
    settings = (
        _read_text(project_path / "settings.gradle", MAX_MANIFEST_BYTES)
        or _read_text(project_path / "settings.gradle.kts", MAX_MANIFEST_BYTES)
        or ""
    )
    m = re.search(r'rootProject\.name\s*=\s*["\']([^"\']+)["\']', settings)
    if not m:
        return None
    props = _read_text(project_path / "gradle.properties", MAX_MANIFEST_BYTES) or ""
    version_match = re.search(r"^version\s*=\s*(\S+)", props, re.M)
    group = re.search(r"^group\s*=\s*(\S+)", props, re.M)
    return ManifestRoot(
        m.group(1),
        version_match.group(1) if version_match else None,
        group.group(1) if group else None,
        "settings.gradle",
    )


def _root_nuget(project_path: Path) -> ManifestRoot | None:
    projects = sorted(p for pattern in ("*.csproj", "*.fsproj", "*.vbproj") for p in project_path.glob(pattern))
    if len(projects) != 1:
        solutions = sorted(project_path.glob("*.sln")) + sorted(project_path.glob("*.slnx"))
        return ManifestRoot(solutions[0].stem, source=solutions[0].name) if len(solutions) == 1 else None
    text = _read_text(projects[0], MAX_MANIFEST_BYTES) or ""
    name = re.search(r"<PackageId>([^<$]+)</PackageId>", text) or re.search(
        r"<AssemblyName>([^<$]+)</AssemblyName>", text
    )
    version = re.search(r"<Version>([^<$]+)</Version>", text)
    return ManifestRoot(
        name.group(1) if name else projects[0].stem, version.group(1) if version else None, source=projects[0].name
    )


def _root_gem(project_path: Path) -> ManifestRoot | None:
    specs = sorted(project_path.glob("*.gemspec"))
    if len(specs) != 1:
        return None
    text = _read_text(specs[0], MAX_MANIFEST_BYTES) or ""
    name = re.search(r'\.name\s*=\s*["\']([^"\']+)["\']', text)
    version = re.search(r'\.version\s*=\s*["\']([^"\']+)["\']', text)
    return ManifestRoot(
        name.group(1) if name else specs[0].stem, version.group(1) if version else None, source=specs[0].name
    )


def _root_pub(project_path: Path) -> ManifestRoot | None:
    data = _yaml(project_path / "pubspec.yaml")
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return None
    return ManifestRoot(data["name"], _str(data.get("version")), source="pubspec.yaml")


def _root_hex(project_path: Path) -> ManifestRoot | None:
    text = _read_text(project_path / "mix.exs", MAX_MANIFEST_BYTES)
    if text is not None:
        name = re.search(r"\bapp:\s*:([\w]+)", text)
        version = re.search(r'\bversion:\s*"([^"]+)"', text)
        if name:
            return ManifestRoot(name.group(1), version.group(1) if version else None, source="mix.exs")
    for app_src in sorted((project_path / "src").glob("*.app.src")) if (project_path / "src").is_dir() else []:
        text = _read_text(app_src, MAX_MANIFEST_BYTES) or ""
        name = re.search(r"\{application,\s*'?([\w]+)'?", text)
        version = re.search(r'\{vsn,\s*"([^"]+)"\}', text)
        if name:
            return ManifestRoot(name.group(1), version.group(1) if version else None, source=app_src.name)
    return None


def _root_swift(project_path: Path) -> ManifestRoot | None:
    text = _read_text(project_path / "Package.swift", MAX_MANIFEST_BYTES) or ""
    m = re.search(r'Package\(\s*name:\s*"([^"]+)"', text)
    return ManifestRoot(m.group(1), source="Package.swift") if m else None


def _root_cocoapods(project_path: Path) -> ManifestRoot | None:
    specs = sorted(project_path.glob("*.podspec")) or sorted(project_path.glob("*.xcodeproj"))
    return ManifestRoot(specs[0].stem, source=specs[0].name) if len(specs) == 1 else None


def _root_conan(project_path: Path) -> ManifestRoot | None:
    text = _read_text(project_path / "conanfile.py", MAX_MANIFEST_BYTES) or ""
    name = re.search(r'^\s*name\s*=\s*["\']([^"\']+)["\']', text, re.M)
    version = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', text, re.M)
    return ManifestRoot(name.group(1), version.group(1) if version else None, source="conanfile.py") if name else None


def _root_pypi(project_path: Path) -> ManifestRoot | None:
    project = _toml(project_path / "pyproject.toml").get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str):
        return None
    return ManifestRoot(project["name"], _str(project.get("version")), source="pyproject.toml")


_ROOT_READERS: dict[str, Any] = {
    "cargo": _root_cargo,
    "golang": _root_golang,
    "composer": _root_composer,
    "npm": _root_npm,
    "maven": _root_maven,
    "nuget": _root_nuget,
    "gem": _root_gem,
    "pub": _root_pub,
    "hex": _root_hex,
    "swift": _root_swift,
    "cocoapods": _root_cocoapods,
    "conan": _root_conan,
    "pypi": _root_pypi,
}


# ------------------------------------------------------------------ helpers


def _split_name(purl_type: str, name: str) -> tuple[str, str]:
    """A lockfile name as purl ``(namespace, name)``."""
    if purl_type in ("golang", "swift") and "/" in name:
        namespace, _, last = name.rpartition("/")
        return namespace, last
    if purl_type == "composer" and "/" in name:
        namespace, _, last = name.partition("/")
        return namespace, last
    if purl_type == "maven" and ":" in name:
        namespace, _, last = name.partition(":")
        return namespace, last
    if purl_type == "cocoapods":
        return "", name.split("/")[0]
    return "", name


def _nested(project_path: Path, filename: str) -> list[Path]:
    """``filename`` in ``project_path`` and in project directories below it."""
    found = []
    root_depth = len(project_path.parts)
    for path in sorted(project_path.rglob(filename)):
        relative = path.parts[root_depth:-1]
        if len(relative) > MAX_NESTED_DEPTH or any(p in _SKIP_DIRS or p.startswith(".") for p in relative):
            continue
        if not path.is_symlink() and path.is_file():
            found.append(path)
    return found


def _toml(path: Path) -> dict[str, Any]:
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return {}
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return {}


def _json(path: Path) -> Any:
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return None


def _yaml(path: Path) -> Any:
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    try:
        return YAML(typ="safe", pure=True).load(text)
    except YAMLError as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _b64_hex(value: Any, size: int) -> str | None:
    """A base64 digest of ``size`` bytes as lowercase hex."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.hex() if len(raw) == size else None
