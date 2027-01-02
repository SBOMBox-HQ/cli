"""Read lockfiles and manifests of non-Python ecosystems.

Each reader returns the packages a lockfile pins, as :class:`LockedPackage`,
with what the file itself records: the version, the digest of the package
archive where the format keeps one, the packages each one requires, and, for
Composer and npm, licences (Composer also authors). :func:`manifest_root` reads the project's own
name and version from its manifest.

Digests of the published archive are taken, plus one exception: Go modules
get the ``h1:`` value from ``go.sum`` (see :func:`_go_sum`), which is a
SHA-256 over the module's file list rather than over its ``.zip``, as cdxgen
records it; the component says so in a property. Other values that look like
hashes but identify something else are left out, because a consumer checking
them against the downloaded file would find a mismatch:

* ``Podfile.lock`` checksums hash the podspec, not the pod's sources;
* Conan recipe revisions and Swift/Git commit ids are not archive digests;
* npm and pnpm digests of packages fetched from Git are of an archive built
  from a commit, not of the release published under that name and version.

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
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from sbombox_core.generate.python import MAX_LOCKFILE_BYTES, _read_text
from sbombox_core.model.common import Hash
from sbombox_core.util.plain_yaml import load_plain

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
#: Directories whose lockfiles do not make a repository a project of that language too.
NOT_THE_PRODUCT = re.compile(
    r"(?i)\..*|node_modules|venv|target|bin|obj|build|dist|vendor(?:ed|[_-]patched|[_-]prefixed)?|third[_-]?party|external|pods|site-packages|docs?|"
    r"documentation|website|(?:.*[_.-]|s3|unit|api|system|integration|functional|regression)?tests?(?:data|suites?)?|tests?[_-].*|__tests__|specs?|e2e|fixtures?|__fixtures__|snapshots?|"
    r"(?:.*[_-])?examples?|samples?|demos?|templates?|benchmarks?|benches|playgrounds?|fuzz"
)
#: Those of them that ``--include-tests`` reads.
TEST_FOLDERS = re.compile(
    r"(?i)(?:.*[_.-]|s3|unit|api|system|integration|functional|regression)?tests?(?:data|suites?)?|tests?[_-].*|__tests__|specs?|e2e|fixtures?|__fixtures__|snapshots?|"
    r"(?:.*[_-])?examples?|samples?|demos?|benchmarks?|benches|playgrounds?|fuzz"
)
#: What a Maven or Gradle build starts with.
JAVA_BUILDS = ("pom.xml", "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts")
#: How deep below the project a lockfile of another language is looked for.
NESTED_DEPTH = 7
#: Directory levels searched below the root for per-project NuGet lockfiles.
MAX_NESTED_DEPTH = 6
_SKIP_DIRS = {".git", "node_modules", ".venv", "target", "bin", "obj", "vendor", "Pods", ".build"}

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_HEX40 = re.compile(r"[0-9a-fA-F]{40}")


#: An origin that is not a registry, such as a file or a directory. A Git
#: repository whose address is known is its URL after ``git+`` instead.
ELSEWHERE = "elsewhere"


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
    #: Of a Yarn workspace member, those among them that it needs in production: the lockfile does not tell them apart.
    needs: list[tuple[str, str | None]] | None = None
    #: Names of those among them that it uses if something else brings them, and does without otherwise.
    optional: set[str] = field(default_factory=set)
    #: What the generator calls it, where the lockfile has another name beside that of the package.
    alias: str | None = None
    #: Whether it may require more than :attr:`requires` has, as nothing that was read says.
    unread: bool = False
    licenses: list[str] = field(default_factory=list)
    authors: list[str] = field(default_factory=list)
    #: The project's own package (a Cargo workspace crate, for instance).
    local: bool = False
    #: Component properties to record with the hashes, e.g. where a digest came from.
    properties: dict[str, str] = field(default_factory=dict)
    #: The registry URLs the lockfile says it came from, or :data:`ELSEWHERE`; empty when it does not say.
    origins: list[str] = field(default_factory=list)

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
    #: The packages a release contains, when the file and the manifests say; ``None`` when they do not.
    shipped: list[LockedPackage] | None = None
    #: Why the file's graph is not used, for the user; ``None`` when it is, or has none.
    graph_problem: str | None = None
    _index: dict[str, list[LockedPackage]] = field(default_factory=dict, init=False, repr=False)
    _indexed: int = field(default=0, init=False, repr=False)

    def resolve(self, name: str, version: str | None = None) -> LockedPackage | None:
        """The package ``name`` (at ``version`` when there are several)."""
        for package in self.packages[self._indexed :]:
            self._index.setdefault(package.key, []).append(package)
        self._indexed = len(self.packages)
        found = self._index.get(package_key(self.type, *_split_name(self.type, name)), [])
        if version is not None:
            exact = [p for p in found if p.version == version]
            if exact:
                return exact[0]
        elif self.type == "npm" and len(own := [p for p in found if p.version is None]) == 1:
            return own[0]  # a workspace member; the others are releases of it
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


def read_lockfile(path: Path) -> list[Lockfile]:
    """The one lockfile at ``path``, wherever in the project it is; empty if it cannot be read."""
    reader = LOCKFILES.get(path.name)
    if reader is None:
        return []
    try:
        lock = reader(path.parent)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        _log.info("Cannot read %s: %s", path, exc)
        return []
    locks = lock if isinstance(lock, list) else [lock] if lock is not None else []
    return [found for found in locks if found.path == path]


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
        if isinstance(source, str):
            package.origins = [re.sub(r"^(registry|sparse)\+", "", source)]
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
        # Packagist asks to be told of an installation; a private repository or a Git one has another address or none.
        package.origins = [_str(entry.get("notification-url")) or ELSEWHERE]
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
    remotes: list[str] = []
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section, current, remotes = line.strip(), None, []
            continue
        if section in ("GEM", "GIT") and line.startswith("  remote: "):
            remotes.append(("git+" if section == "GIT" else "") + line[10:].strip())
            continue
        if section in ("GEM", "GIT", "PATH") and (m := _GEM_SPEC.match(line)):
            name, version = m.group(1), _gem_version(m.group(2))
            current = by_name.get(name)
            if current is None:
                current = LockedPackage(type="gem", name=name, version=version, local=section == "PATH")
                current.origins = list(remotes) if section != "PATH" else [ELSEWHERE]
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


_GO_REPLACED = re.compile(r"^\s*(?:replace\s+)?([^\s()]+)(?:\s+v\S+)?\s+=>\s+\.{0,2}/")
_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)(\s*//\s*indirect)?\s*$")


def _golang(project_path: Path) -> Lockfile | None:
    path = project_path / "go.mod"
    text = _read_text(path, MAX_MANIFEST_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="golang", direct=[])
    sums = _go_sum(project_path)
    replaced = {m.group(1) for line in text.splitlines() if (m := _GO_REPLACED.match(line))}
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
        if m.group(1) in replaced:  # by a directory
            package.origins = [ELSEWHERE]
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


#: What the packages of the Flutter SDK need, which are not on pub.dev.
_FLUTTER = {
    "flutter": {"characters", "collection", "material_color_utilities", "meta", "sky_engine", "vector_math"},
    "flutter_test": {
        "clock", "collection", "fake_async", "flutter", "leak_tracker_flutter_testing", "matcher", "meta", "path", "stack_trace",
        "stream_channel", "test_api", "vector_math",
    },
    "flutter_driver": {"file", "flutter", "flutter_test", "fuchsia_remote_debug_protocol", "matcher", "meta", "path", "vm_service", "webdriver"},
    "fuchsia_remote_debug_protocol": {"meta", "process", "vm_service"},
    "integration_test": {"flutter", "flutter_driver", "flutter_test", "path", "vm_service"},
    "flutter_localizations": {"flutter", "intl", "path"},
    "flutter_web_plugins": {"flutter"},
}  # fmt: skip


def _pub(project_path: Path) -> Lockfile | None:
    path = project_path / "pubspec.lock"
    data = _yaml(path)
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return None
    lock = Lockfile(path=path, type="pub", direct=[])
    resolved = _dict(_json(project_path / ".dart_tool" / "package_graph.json")).get("packages")  # of the last "pub get"
    graph = {(_str(p.get("name")), _str(p.get("version"))): p.get("dependencies") for p in resolved or [] if isinstance(p, dict)}
    for name, entry in packages.items():
        if not isinstance(entry, dict) or not isinstance(name, str):
            continue
        package = LockedPackage(
            type="pub", name=name, version=_str(entry.get("version")), local=entry.get("source") in ("path", "sdk")
        )
        description = entry.get("description")
        needs: Any = graph.get((name, package.version))  # None: not known
        if entry.get("source") == "sdk":
            needs = needs or _FLUTTER.get(name, ())
        elif entry.get("source") == "path" and (place := _str(_dict(description).get("path"))):
            own = _dict(_yaml(project_path / place / "pubspec.yaml"))
            needs = (own.get("dependencies") or ()) if own else needs
        package.requires, package.unread = [(str(n), None) for n in needs or ()], needs is None
        hosted = _str(_dict(description).get("url")) if entry.get("source") == "hosted" else ELSEWHERE
        package.origins = [hosted] if hosted else []
        digest = description.get("sha256") if isinstance(description, dict) else None
        if isinstance(digest, str) and _HEX64.fullmatch(digest):
            package.hashes.append(Hash(alg="SHA-256", content=digest.lower()))
        lock.packages.append(package)
        if entry.get("dependency") == "direct main" and lock.direct is not None:
            lock.direct.append((name, package.version))
    lock.graph = bool(lock.packages) and not any(p.unread for p in lock.packages)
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
    for repo, names in _dict(data.get("SPEC REPOS")).items():
        for name in names if isinstance(names, list) else []:
            if (package := by_name.get(str(name).split("/")[0])) is not None:
                package.origins.append(str(repo))
    for name in _dict(data.get("EXTERNAL SOURCES")):
        if (package := by_name.get(str(name).split("/")[0])) is not None:
            package.origins.append(ELSEWHERE)
    for dep in data.get("DEPENDENCIES") or []:
        dep_name = str(dep).split(" ", 1)[0].split("/")[0]
        if lock.direct is not None and (dep_name, None) not in lock.direct:
            lock.direct.append((dep_name, None))
    return lock


_MIX_ENTRY = re.compile(
    r'^\s*"([^"]+)":\s*\{:hex,\s*:"?([\w.-]+)"?,\s*"([^"]+)",\s*"[0-9a-fA-F]*",\s*\[[^\]]*\],\s*'
    r'\[(.*)\],\s*"([^"]*)",\s*"([0-9a-fA-F]{64})"\}',
)
#: An entry that is not from a Hex repository, such as ``"name": {:git, ...``.
_MIX_OTHER = re.compile(r'^\s*"([^"]+)":\s*\{:(?!hex\b)')
#: What a package requires: the application, the package it is in when that has another name, and whether it can do without.
_MIX_DEP = re.compile(r'\{:"?([\w.-]+)"?,(?:[^{}\[]*\[(?:hex: :"?([\w.-]+)"?)?[^\]]*?(optional: true)?\])?')


def _mix(project_path: Path) -> Lockfile | None:
    path = project_path / "mix.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    lock = Lockfile(path=path, type="hex", graph=True)
    for line in text.splitlines():
        if not (m := _MIX_ENTRY.match(line)):
            if other := _MIX_OTHER.match(line):
                lock.packages.append(LockedPackage(type="hex", name=other.group(1), origins=[ELSEWHERE]))
            continue
        # The repository: "hexpm", or "hexpm:acme" for an organisation's private packages.
        alias = m.group(1) if m.group(1) != m.group(2) else None  # the application's name, not the package's
        package = LockedPackage(type="hex", name=m.group(2), version=m.group(3), origins=[m.group(5)], alias=alias)
        package.hashes.append(Hash(alg="SHA-256", content=m.group(6).lower()))
        needs = _MIX_DEP.findall(m.group(4))
        package.requires = [(name or application, None) for application, name, _ in needs]
        package.optional = {name or application for application, name, optional in needs if optional}
        lock.packages.append(package)
    return lock if lock.packages else None


_REBAR_PKG = re.compile(r'\{<<"([^"]+)">>,\s*\{pkg,\s*<<"([^"]+)">>,\s*<<"([^"]+)">>(?:,[^}]*)?\},\s*(\d+)\}')
#: Any other kind of entry: ``{<<"name">>,{git,...``.
_REBAR_OTHER = re.compile(r'\{<<"([^"]+)">>,\s*\{(?!pkg\b)[a-z_]+,')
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
    lock.packages += [LockedPackage(type="hex", name=n, origins=[ELSEWHERE]) for n in _REBAR_OTHER.findall(text)]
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
            LockedPackage(type="swift", namespace=namespace, name=name, version=_str(state.get("version")) or _str(state.get("revision")))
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
            # "name/version@user/channel": Conan Center has no packages with a user.
            owned = [ELSEWHERE] if "@" in ref.split("#", 1)[0].rstrip("@") else []
            lock.packages.append(LockedPackage(type="conan", name=m.group(1), version=m.group(2), origins=owned))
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


# npm and pnpm


@dataclass
class _NpmNode:
    """One installed copy of a package: a ``node_modules`` path, or a pnpm snapshot."""

    name: str
    version: str | None
    integrity: Any = None
    license: Any = None
    local: bool = False
    #: A workspace member whose ``package.json`` was read.
    member: bool = False
    #: Where it was fetched from (see :attr:`LockedPackage.origins`).
    origin: str | None = None
    #: Keys of the nodes this one requires.
    requires: list[str] = field(default_factory=list)
    #: Those that a member needs in production, where ``requires`` has its development packages too.
    needs: list[str] | None = None


#: Longest ``node_modules`` path followed in a ``package-lock.json``. It bounds the
#: walk up the tree for each dependency; real paths stay far below it.
_MAX_NPM_PATH = 1024
_SRI_ALGORITHMS = (("sha512-", "SHA-512", 64), ("sha384-", "SHA-384", 48), ("sha256-", "SHA-256", 32))


def _sri(value: Any) -> Hash | None:
    """The strongest digest of an ``integrity`` value; ``None`` for SHA-1 alone.

    SHA-1 is left out rather than recorded: it would look like the package has a
    digest and keep the registry step from fetching the SHA-512.
    """
    tokens = value[:4096].split() if isinstance(value, str) else []
    for prefix, alg, size in _SRI_ALGORITHMS:
        for token in tokens:
            if token.startswith(prefix) and (digest := _b64_hex(token[len(prefix) :].split("?", 1)[0], size)):
                return Hash(alg=alg, content=digest)
    return None


def _npm_origin(resolved: str | None) -> str | None:
    """The URL a package was fetched from; ``None`` when all that is recorded is its version."""
    if not resolved or resolved[0].isdigit() or resolved.startswith("npm:"):
        return None
    return resolved if resolved.startswith(("https://", "http://", "git+")) else ELSEWHERE


def _npm_licenses(value: Any) -> list[str]:
    """``license`` as npm records it: a string, or the old ``{type}`` and list forms."""
    values = value if isinstance(value, list) else [value]
    names = [_str(v.get("type") if isinstance(v, dict) else v) for v in values[:10]]
    # "SEE LICENSE IN <file>" points at a licence without naming it.
    return [n for n in names if n and not n.upper().startswith("SEE LICENSE")]


def _npm_lockfile(
    path: Path, nodes: dict[str, _NpmNode], production: list[str], development: list[str], problem: str | None,
    *, members: Iterable[str] = (), shipped: Iterable[str] | None = None,
) -> Lockfile:  # fmt: skip
    """A :class:`Lockfile` from installed copies, one package per name and version.

    An SBOM has one component per name and version, so the requirements of
    several copies are united; each edge goes to the version that copy really
    gets. If a requirement cannot be resolved (``problem``), the file does not
    describe one consistent tree and its graph is left out altogether.

    A development requirement is a direct dependency only where production code
    does not already pull the package in: release SBOMs leave development
    dependencies out, and should not gain an edge that exists only in development.

    ``members`` is what workspace members require in production. ``shipped``
    has every copy that ships, for a lockfile that says so.
    """
    lock = Lockfile(path=path, type="npm", graph=problem is None, direct=[], graph_problem=problem)
    packages: dict[tuple[str, str | None], LockedPackage] = {}
    requires: dict[tuple[str, str | None], dict[tuple[str, str | None], None]] = {}
    digests: dict[tuple[str, str | None], dict[tuple[str, str], Hash]] = {}
    for node in nodes.values():
        # Case-folded, as components are matched on case-folded names.
        key = (node.name.lower(), node.version)
        package = packages.get(key)
        if package is None:
            namespace, name = _split_name("npm", node.name)
            package = LockedPackage(type="npm", namespace=namespace, name=name, version=node.version, local=node.local)
            packages[key] = package
            lock.packages.append(package)
        digest = _sri(node.integrity)
        if digest is not None:
            digests.setdefault(key, {})[(digest.alg, digest.content)] = digest
        if node.origin and node.origin not in package.origins:
            package.origins.append(node.origin)
        package.licenses = package.licenses or _npm_licenses(node.license)
        wanted = requires.setdefault(key, {})
        for target in node.requires:
            wanted[(nodes[target].name, nodes[target].version)] = None
        if node.needs is not None:
            package.needs = list(dict.fromkeys((nodes[target].name, nodes[target].version) for target in node.needs))
    for key, package in packages.items():
        found = list(digests.get(key, {}).values())
        if len(found) == 1:  # several: the same name and version from two sources, no single right answer
            package.hashes = found
        if lock.graph:
            package.requires = list(requires[key])

    if shipped is None:
        shipped = set(queue := [*production, *members])
        while queue:
            node = nodes[queue.pop()]
            for target in () if node.member else node.requires:  # what a member needs to ship is in ``production``
                if target not in shipped:
                    shipped.add(target)
                    queue.append(target)
    shipped = set(shipped)
    released = dict.fromkeys((nodes[key].name.lower(), nodes[key].version) for key in shipped)
    lock.shipped = [packages[key] for key in released]
    if not lock.graph:
        return lock
    direct = [*production, *(key for key in development if key not in shipped)]
    lock.direct = list(dict.fromkeys((nodes[key].name, nodes[key].version) for key in direct))
    return lock


def _npm(project_path: Path) -> Lockfile | None:
    """``npm-shrinkwrap.json``, which npm prefers when both exist, or ``package-lock.json``."""
    return _npm_file(project_path, "npm-shrinkwrap.json") or _npm_file(project_path, "package-lock.json")


def _npm_file(project_path: Path, *names: str) -> Lockfile | None:
    for path in (project_path / name for name in names):
        data = _json(path)
        if not isinstance(data, dict):
            continue
        if isinstance(data.get("packages"), dict):  # npm 7 and later
            entries = {k: v for k, v in data["packages"].items() if isinstance(v, dict) and len(k) <= _MAX_NPM_PATH}
        elif isinstance(data.get("dependencies"), dict):  # npm 5 and 6
            entries = _npm_v1_entries(data["dependencies"])
            entries[""] = _dict(_json(project_path / "package.json"))
        else:
            continue
        return _npm_tree(path, entries)
    return None


def npm_members(path: Path) -> dict[tuple[str, str | None], tuple[str, str | None]]:
    """What a generator calls the workspace members of a ``package-lock.json`` -> their name and version.

    A member has two entries: a link with its name and no version, and its
    folder, which has a ``name`` only when that differs from the folder's.
    """
    packages = _dict(_dict(_json(path)).get("packages"))
    found: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    for key, entry in packages.items():
        folder, name = _str(_dict(entry).get("resolved")), key.rpartition("node_modules/")[2]
        if not _dict(entry).get("link") or not folder or not name:
            continue
        member = _dict(packages.get(folder))
        version = _str(member.get("version"))
        found[name, None] = (name, version)
        if not member.get("name"):
            found[folder, version] = (name, version)
    return found


def _npm_v1_entries(dependencies: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """A ``lockfileVersion: 1`` tree as the flat, path-keyed entries of later versions."""
    entries: dict[str, dict[str, Any]] = {}
    stack = [("", dependencies)]
    while stack:
        parent, children = stack.pop()
        for name, entry in children.items():
            path = f"{parent}node_modules/{name}"
            if not isinstance(entry, dict) or len(path) > _MAX_NPM_PATH:
                continue
            version = _str(entry.get("version")) or ""
            converted = {
                "version": version if version[:1].isdigit() else None,
                "resolved": entry.get("resolved") or version,
                "integrity": entry.get("integrity"),
                "dependencies": _dict(entry.get("requires")),
                "dev": entry.get("dev"),
            }
            if version.startswith("npm:"):  # an alias: "npm:string-width@4.2.3"
                converted["name"], _, converted["version"] = version[4:].rpartition("@")
            entries[path] = converted
            if isinstance(entry.get("dependencies"), dict):
                stack.append((f"{path}/", entry["dependencies"]))
    return entries


def _npm_tree(path: Path, entries: dict[str, dict[str, Any]]) -> Lockfile:
    nodes: dict[str, _NpmNode] = {}
    #: Directories with a ``node_modules`` of their own, so the walk up skips the others.
    parents: set[str] = set()
    for key, entry in entries.items():
        before, found, installed_as = key.rpartition("node_modules/")
        if found:
            parents.add(before)
        if not key or entry.get("link"):
            continue
        # "name" is written when it differs from the path: aliases and workspace members.
        name = _str(entry.get("name")) or (installed_as if found else key.rpartition("/")[2])
        resolved = _str(entry.get("resolved")) or ""
        nodes[key] = _NpmNode(
            name=name,
            version=_str(entry.get("version")),
            integrity=None if resolved.startswith(("git", "github:")) else entry.get("integrity"),
            license=entry.get("license"),
            local=not found,
            origin=_npm_origin(resolved),
        )

    for key, node in nodes.items():
        # A package bundled in another came in that one's archive, wherever that is from.
        carrier = key
        while carrier in nodes and entries[carrier].get("inBundle"):
            carrier = carrier.rpartition("/node_modules/")[0]
        if carrier != key and carrier in nodes and node.origin is None:
            node.origin = nodes[carrier].origin

    def lookup(bases: list[str], name: str) -> str | None:
        """Node's own resolution: the nearest ``node_modules`` upwards that has ``name``."""
        for base in bases:
            key = f"{base}node_modules/{name}"
            if key in entries:
                target = entries[key].get("resolved") if entries[key].get("link") else key
                return target if isinstance(target, str) and target in nodes else None
        return None

    problem: str | None = None

    def targets(key: str, fields: tuple[str, ...]) -> list[str]:
        nonlocal problem
        bases, directory = [], key
        while directory:
            if f"{directory}/" in parents:
                bases.append(f"{directory}/")
            directory = directory.rpartition("/")[0]
        if "" in parents:
            bases.append("")
        entry = entries.get(key, {})
        optional = _dict(entry.get("optionalDependencies"))
        found: dict[str, None] = {}
        for section in fields:
            for name in _dict(entry.get(section)):
                target = lookup(bases, name)
                if target is not None:
                    found[target] = None
                elif section in ("dependencies", "devDependencies") and name not in optional and problem is None:
                    owner = _printable(key or "the project")
                    problem = f"{path.name} has no entry for {_printable(name)}, required by {owner}"
        return list(found)

    required = ("dependencies", "optionalDependencies", "peerDependencies")
    for key, node in nodes.items():
        node.requires = targets(key, required)
    production, development = targets("", required), targets("", ("devDependencies",))
    # npm marks what only development needs, also of workspace members.
    return _npm_lockfile(path, nodes, production, development, problem, shipped=[k for k in nodes if not entries[k].get("dev")])


def _pnpm(project_path: Path) -> list[Lockfile]:
    """``pnpm-lock.yaml``, formats 5 to 9. It records no licences.

    Newer pnpm may put a document that pins pnpm itself before the project's.
    Each is a tree of its own.
    """
    path = project_path / "pnpm-lock.yaml"
    return [_pnpm_tree(path, d) for d in _yaml_documents(path) if isinstance(d, dict) and "lockfileVersion" in d]


def _pnpm_tree(path: Path, data: dict[str, Any]) -> Lockfile:
    major = re.match(r"\d+", str(data["lockfileVersion"]))
    old_keys = major is not None and int(major.group()) < 6
    packages = _dict(data.get("packages"))
    # Format 9 keeps what each installed copy requires apart from the package; before, a copy is a package.
    split = major is not None and int(major.group()) >= 9
    snapshots = _dict(data.get("snapshots")) if split else packages

    nodes: dict[str, _NpmNode] = {}
    for key in dict.fromkeys([*snapshots, *packages]) if split else packages:
        if not isinstance(key, str):
            continue
        base = key.split("(", 1)[0]  # "react-dom@19.2.0(react@19.2.0)": the peers this copy got
        entry = _dict(packages.get(base if split else key))
        name, version = _pnpm_name(base, old_keys)
        name, version = _str(entry.get("name")) or name, _str(entry.get("version")) or version
        if not name:
            continue
        resolution = _dict(entry.get("resolution"))
        from_git = (
            resolution.get("gitHosted")
            or resolution.get("type") == "git"
            or str(resolution.get("tarball")).startswith("https://codeload.github.com/")
        )
        elsewhere = from_git or resolution.get("type") == "directory" or key.startswith("file:")
        # Before format 9, a key that does not start with "/" starts with the registry's host.
        named_host = None if split or key.startswith("/") else f"https://{key}"
        nodes[key] = _NpmNode(
            name=name,
            version=version,
            integrity=None if from_git else resolution.get("integrity"),
            # pnpm records the URL only when it is not the one its registry setting gives.
            origin=ELSEWHERE if elsewhere else _npm_origin(_str(resolution.get("tarball"))) or named_host,
        )

    problem = f"{path.name} lists packages without what they require" if packages and not snapshots else None

    def targets(owner: str, section: Any, required: bool) -> list[str]:
        nonlocal problem
        found: dict[str, None] = {}
        for name, value in _dict(section).items():
            ref = value.get("version") if isinstance(value, dict) else value
            ref = ref if isinstance(ref, str) else str(ref)
            if ref.startswith("link:"):  # a workspace member, which is not a package of the lockfile
                continue
            # A version, or for an alias or another source the key itself.
            own = f"/{name}/{ref}" if old_keys else f"{name}@{ref}" if split else f"/{name}@{ref}"
            target = own if own in nodes else ref if ref in nodes else None
            if target is not None:
                found[target] = None
            elif required:
                problem = problem or f"{path.name} has no entry for {_printable(f'{name}@{ref}')}, required by {_printable(owner)}"
                found.update(dict.fromkeys(key for key, node in nodes.items() if node.name == name))  # any of them could be the one that ships
        return list(found)

    for key, node in nodes.items():
        entry = _dict(snapshots.get(key))
        node.requires = [
            *targets(key, entry.get("dependencies"), True),
            *targets(key, entry.get("optionalDependencies"), False),
        ]
    # A project without workspaces has no "importers" before format 9.
    importers = _dict(data.get("importers"))
    root = _dict(importers.get(".")) if "importers" in data else data

    def production(project: dict[str, Any], owner: str) -> list[str]:
        return [*targets(owner, project.get("dependencies"), True), *targets(owner, project.get("optionalDependencies"), False)]

    members = [target for name, member in importers.items() if name != "." for target in production(_dict(member), str(name))]
    development = targets("the project", root.get("devDependencies"), True)
    lock = _npm_lockfile(path, nodes, production(root, "the project"), development, problem, members=members)
    if (packages and not snapshots) or not (importers or any(root.get(k) for k in (*_SHIPPED_FIELDS, "devDependencies"))):
        lock.shipped = None  # it does not say what the project asks for, or what that needs
    return lock


def _pnpm_name(key: str, old_keys: bool) -> tuple[str | None, str | None]:
    """Name and version from a package key: ``@s/n@1.0.0``, ``/@s/n@1.0.0`` or ``/@s/n/1.0.0_peers``.

    Keys of packages from elsewhere (``n@https://...``, ``github.com/...``)
    give no version; their entry has it.
    """
    if old_keys:
        m = re.match(r"^/((?:@[^/]+/)?[^/@]+)/(\d[^/_]*)", key)
    else:
        m = re.match(r"^/?((?:@[^/@]+/)?[^/@]+)@(?:(\d[^/:]*)$)?", key)
    return (m.group(1), m.group(2)) if m else (None, None)


_YARN_FIELD = re.compile(r'^  "?([^\s":]+)"?:?\s+"?([^"]*)"?$')
_YARN_DEP = re.compile(r'^    "?([^\s":]+)"?:?\s+"?([^"]*)"?$')
#: Most workspace members read.
_MAX_MEMBERS = 5000
_SHIPPED_FIELDS = ("dependencies", "optionalDependencies")


def npm_manifests(project_path: Path) -> list[dict[str, Any]]:
    """The project's ``package.json`` and those of its workspace members."""
    root = _dict(_json(project_path / "package.json"))
    declared = root.get("workspaces")
    globs = declared.get("packages") if isinstance(declared, dict) else declared
    wanted: dict[Path, None] = {}
    unwanted: set[Path] = set()
    top = project_path.resolve()
    for glob in globs if isinstance(globs, list) else []:
        parts = str(glob).lstrip("!").removeprefix("./").strip("/").split("/")
        if ".." in parts or not parts[0]:
            continue
        for path in project_path.glob("/".join([*parts, "package.json"])):
            if len(wanted) >= _MAX_MEMBERS:
                break
            if "node_modules" in path.relative_to(project_path).parts or not path.resolve().is_relative_to(top):
                continue
            if str(glob).startswith("!"):
                unwanted.add(path)
            else:
                wanted[path] = None
    return [root, *(_dict(_json(p)) for p in sorted(wanted) if p not in unwanted)]


def _yarn(project_path: Path) -> Lockfile | None:
    """``yarn.lock``, of Yarn 1 and later.

    Both formats are two-level lists that read the same line by line. An entry
    is headed by every requirement it answers: ``ms@^2.0.0, ms@^2.1.1:``. What
    the project itself requires is only in its ``package.json`` files.
    """
    path = project_path / "yarn.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    nodes: dict[str, _NpmNode] = {}
    answers: dict[str, str] = {}
    named_nodes: dict[str, list[str]] = {}
    wanted: list[tuple[_NpmNode, str, str, bool]] = []
    optional: dict[int, set[str]] = {}
    folders: dict[str, _NpmNode] = {}
    node: _NpmNode | None = None
    section, owner = "", ""
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" "):
            keys = [k.strip().strip('"') for k in line.rstrip(":").strip('"').split(",")]
            # "alias@npm:real@^1": the package is the one the alias stands for.
            found = [re.match(r"^(@?[^@]+)@(?:npm:(@?[^@]+)@)?", k) for k in keys]
            named = next((m for m in found if m and m[2]), found[0])  # Yarn 1 writes the range that a resolution replaced first
            node, section = None, ""
            if named and keys[0] != "__metadata":
                node = nodes[keys[0]] = _NpmNode(name=named.group(2) or named.group(1), version=None)
                named_nodes.setdefault(named.group(1), []).append(keys[0])
                answers.update(dict.fromkeys((k.replace("@npm:", "@") for k in keys), keys[0]))
                for k in keys:  # a patched or linked package also says for which member; what asks for it does not
                    answers.setdefault(k.partition("::")[0].replace("@npm:", "@"), keys[0])
        elif node is None:
            continue
        elif line.startswith("      "):
            if section == "dependenciesMeta" and line.strip() == "optional: true":
                optional.setdefault(id(node), set()).add(owner)
        elif line.startswith("    "):
            if section in _SHIPPED_FIELDS and (m := _YARN_DEP.match(line)):
                wanted.append((node, m.group(1), m.group(2), section == "dependencies"))
            owner = line.strip().rstrip(":").strip('"')
        elif m := _YARN_FIELD.match(line):
            section, value = "", m.group(2)
            if m.group(1) == "version":
                node.version = value
            elif m.group(1) == "resolved":
                node.origin = _npm_origin(value) or ELSEWHERE
            elif m.group(1) == "integrity":  # Yarn 1; later versions keep a digest of their own archive instead
                node.integrity = value
            elif m.group(1) == "resolution" and "::__archiveUrl=" in value:
                node.origin = unquote(value.partition("::__archiveUrl=")[2])
            elif m.group(1) == "resolution" and "@npm:" not in value:
                # A workspace member, a patch of a package, or one from elsewhere.
                if re.search(r"@(?:workspace|link|portal):", value):  # its version there, 0.0.0-use.local, is not its own
                    node.local, node.version = True, None
                    if folder := value.partition("@workspace:")[2]:
                        folders[folder] = node
                node.origin = ELSEWHERE
        else:
            section = line.strip().rstrip(":")

    manifests = npm_manifests(project_path)
    members = {m.get("name") for m in manifests}
    unread = []
    for folder, node in folders.items():
        if folder != "." and node.name not in members:  # a member of a member
            manifest = {} if ".." in folder.split("/") else _dict(_json(project_path / folder / "package.json"))
            if not manifest or manifest.get("name", node.name) != node.name:
                unread.append(node)
                continue
            manifests.append(manifest)
            members.add(node.name)
        node.member = True  # the lockfile has its development dependencies among the others
    resolutions = _yarn_resolutions(manifests[0])
    berry = re.search(r"^__metadata:", text[:5000], re.M) is not None
    problem: str | None = None
    settings = _dict(_yaml(project_path / ".yarnrc.yml")) if (project_path / ".yarnrc.yml").is_file() else {}

    def of_catalog(name: str, selector: str) -> str:
        """The range that ``catalog:`` or ``catalog:react18`` stands for, which ``.yarnrc.yml`` gives."""
        if not selector.startswith("catalog:"):
            return selector
        which = selector.removeprefix("catalog:")
        catalog = _dict(_dict(settings.get("catalogs")).get(which)) if which else _dict(settings.get("catalog"))
        return str(catalog.get(name) or selector)

    def forced(name: str, selector: str, requirer: str, version: str | None) -> str | None:
        """The range the project uses in the place of ``selector``: that of the first resolution that applies."""
        for parent, parent_range, asked, value in resolutions.get(name, []):
            if parent in ("", requirer) and parent_range in ("", version) and asked in ("", selector.removeprefix("npm:")):
                return value
        return None

    def target(name: str, selector: str, required: bool, requirer: str, version: str | None = None) -> str | None:
        nonlocal problem
        selector = of_catalog(name, selector.strip())  # what heads an entry has no spaces around it here
        given = forced(name, selector, requirer, version)
        # Yarn 1 keeps the range asked for in the entry that answers it, whichever resolution applied.
        for wanted_range in filter(None, (given, selector) if berry else (selector, given)):
            found = answers.get(f"{name}@{wanted_range}".replace("@npm:", "@")) or answers.get(f"{name}@{wanted_range}")
            if found is not None:
                return found
        candidates = named_nodes.get(name, [])
        if len(candidates) == 1:
            return candidates[0]
        if required and problem is None and name not in members:
            problem = (
                f"{path.name} has no entry for {_printable(f'{name}@{selector}')}, required by {_printable(requirer)}"
            )
        return None

    for requirer, name, selector, required in wanted:
        required = required and name not in optional.get(id(requirer), ())
        found = target(name, selector, required, requirer.name, requirer.version)
        # An answer the file does not give could be any version it has: what is shipped then includes them all.
        for answer in [found] if found is not None else named_nodes.get(name, []) if required else []:
            if answer not in requirer.requires:
                requirer.requires.append(answer)
    has_manifest = bool(manifests[0])

    def direct(fields: tuple[str, ...], manifests: list[dict[str, Any]] = manifests) -> list[str]:
        found = [
            (str(name), field, target(str(name), str(selector), field != "optionalDependencies", _str(manifest.get("name")) or "the project"))
            for manifest in manifests
            for field in fields
            for name, selector in _dict(manifest.get(field)).items()
        ]
        # One without an answer could be any version the file has, so what is shipped then includes them all.
        some = [[key] if key is not None else named_nodes.get(name, []) if field in _SHIPPED_FIELDS else [] for name, field, key in found]
        return list(dict.fromkeys(key for keys in some for key in keys))

    shipped, development = direct(_SHIPPED_FIELDS), direct(("devDependencies",))
    shipped += [key for node in unread for key in node.requires if key not in shipped]
    stated = {m.get("name"): m for m in reversed(manifests)}
    for node in folders.values():
        if node.member and node.name in stated:
            node.needs = direct(_SHIPPED_FIELDS, [stated[node.name]])
    lock = _npm_lockfile(path, nodes, _without_members(nodes, shipped), _without_members(nodes, development), problem)
    if not has_manifest:  # what the project requires is unknown, not nothing
        lock.direct = lock.shipped = None
    return lock


_RESOLUTION_PART = re.compile(r"((?:@[^/@]+/)?[^/@]+)(?:@(?:npm:)?([^/]*))?(?:/|$)")


def _yarn_resolutions(manifest: dict[str, Any]) -> dict[str, list[tuple[str, str, str, str]]]:
    """``"resolutions"``: package -> who must ask for it, that one's version, the range asked for, the range used.

    Keys are ``b``, ``b@npm:^1.0.0``, ``a/b`` and ``a@npm:2.0.0/b``, and in
    Yarn 1 also ``**/b`` and ``a/**/b``. What is not stated is empty.
    """
    found: dict[str, list[tuple[str, str, str, str]]] = {}
    for key, value in _dict(manifest.get("resolutions")).items():
        text = str(key)[:_MAX_NPM_PATH]
        parts = [(m.group(1), m.group(2) or "") for m in _RESOLUTION_PART.finditer(text)]
        if not parts:
            continue
        name, asked = parts[-1]
        parent, version = parts[-2] if len(parts) > 1 and parts[-2][0] != "**" else ("", "")
        found.setdefault(name, []).append((parent, version, asked, str(value)))
    return found


def _without_members(nodes: dict[str, _NpmNode], keys: list[str]) -> list[str]:
    """``keys`` without workspace members: what each needs is added from its own manifest.

    Of a folder linked from elsewhere (``portal:``) only the lockfile says that.
    """
    found: dict[str, None] = {}
    seen: set[str] = set()
    waiting = list(reversed(keys))
    while waiting:
        key = waiting.pop()
        if key in seen:
            continue
        seen.add(key)
        if not nodes[key].local:
            found[key] = None
        elif not nodes[key].member:
            waiting += reversed(nodes[key].requires)
    return list(found)


#: A string, or a comma before a closing bracket.
_TRAILING_COMMA = re.compile(r'("(?:[^"\\]+|\\.)*")|,(?=\s*[}\]])')


def _bun(project_path: Path) -> Lockfile | None:
    """``bun.lock``: JSON but for trailing commas.

    ``packages`` is keyed by where a copy is installed (``a/b`` is the ``b``
    that only ``a`` gets), ``workspaces`` holds what each member requires.
    """
    path = project_path / "bun.lock"
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    try:
        data = _dict(json.loads(_TRAILING_COMMA.sub(lambda m: m.group(1) or "", text)))
    except (ValueError, RecursionError) as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return None
    nodes: dict[str, _NpmNode] = {}
    meta: dict[str, dict[str, Any]] = {}
    for key, entry in _dict(data.get("packages")).items():
        named = re.match(r"^(@?[^@]+)@(.+)$", str(entry[0])) if isinstance(entry, list) and entry else None
        if named is None or len(key) > _MAX_NPM_PATH:
            continue
        node = nodes[key] = _NpmNode(name=named.group(1), version=named.group(2))
        meta[key] = next((x for x in entry[1:] if isinstance(x, dict)), {})
        if not named.group(2)[0].isdigit():  # "workspace:...", "github:...", "file:..."
            node.version, node.local = None, named.group(2).startswith("workspace:")
            node.origin = ELSEWHERE
            continue
        if len(entry) > 1 and isinstance(entry[1], str) and entry[1]:  # empty for the configured registry
            node.origin = entry[1]
        node.integrity = entry[-1] if isinstance(entry[-1], str) else None

    def lookup(installed_at: str, name: str) -> str | None:
        """The nearest copy upwards, as ``node_modules`` directories are searched."""
        while installed_at:
            if f"{installed_at}/{name}" in nodes:
                return f"{installed_at}/{name}"
            installed_at = re.sub(r"(^|/)(@[^/]+/)?[^/]+$", "", installed_at)
        return name if name in nodes else None

    problem: str | None = None

    def targets(owner: str, entry: dict[str, Any], fields: tuple[str, ...]) -> list[str]:
        nonlocal problem
        found: dict[str, None] = {}
        for section in fields:
            for name in _dict(entry.get(section)):
                target = lookup(owner, name)
                if target is not None:
                    found[target] = None
                elif section == "dependencies" and problem is None:
                    problem = f"{path.name} has no entry for {_printable(name)}, required by {_printable(owner)}"
        return list(found)

    for key, node in nodes.items():
        entry, optional = meta[key], meta[key].get("optionalPeers")
        peers = {n: v for n, v in _dict(entry.get("peerDependencies")).items() if not isinstance(optional, list) or n not in optional}
        node.requires = targets(key, {**entry, "peerDependencies": peers}, (*_SHIPPED_FIELDS, "peerDependencies"))
    production: dict[str, None] = {}
    development: dict[str, None] = {}
    for directory, member in _dict(data.get("workspaces")).items():
        name = (_str(_dict(member).get("name")) or "") if directory else ""
        production.update(dict.fromkeys(targets(name, _dict(member), _SHIPPED_FIELDS)))
        development.update(dict.fromkeys(targets(name, _dict(member), ("devDependencies",))))
    ships, development_only = (_without_members(nodes, list(found)) for found in (production, development))
    lock = _npm_lockfile(path, nodes, ships, development_only, problem)
    if not data.get("workspaces"):
        lock.shipped = None  # it does not say what the project asks for
    return lock


def _printable(value: str) -> str:
    """A name from the file, fit to print: one short line, no control characters."""
    return "".join(c for c in value if c.isprintable())[:120]


_READERS: dict[str, tuple[Any, ...]] = {
    "npm": (_npm, _pnpm, _yarn, _bun),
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
#: The reader of each lockfile, by file name, for lockfiles below the project's own.
LOCKFILES: dict[str, Any] = {
    "npm-shrinkwrap.json": lambda directory: _npm_file(directory, "npm-shrinkwrap.json"),
    "package-lock.json": lambda directory: _npm_file(directory, "package-lock.json"),
    "pnpm-lock.yaml": _pnpm,
    "yarn.lock": _yarn,
    "bun.lock": _bun,
    "Cargo.lock": _cargo,
    "composer.lock": _composer,
    "Gemfile.lock": _gem,
    "go.mod": _golang,
    "pubspec.lock": _pub,
    "Podfile.lock": _cocoapods,
    "mix.lock": _mix,
    "rebar.lock": _rebar,
    "Package.resolved": _swift,
    "conan.lock": _conan,
    "gradle.lockfile": _gradle,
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
    solutions = sorted(project_path.glob("*.sln")) + sorted(project_path.glob("*.slnx"))
    # A project beside a solution of another name only helps to build it.
    if len(projects) != 1 or (len(solutions) == 1 and solutions[0].stem != projects[0].stem):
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


def _root_native(project_path: Path) -> ManifestRoot | None:
    """vcpkg.json, else CMake's ``project(name VERSION 1.2)``."""
    vcpkg = _dict(_json(project_path / "vcpkg.json"))
    versions = (_str(vcpkg.get(k)) for k in ("version", "version-semver", "version-date", "version-string"))
    if name := _str(vcpkg.get("name")):
        return ManifestRoot(name, next((v for v in versions if v), None), None, "vcpkg.json")
    text = _read_text(project_path / "CMakeLists.txt", MAX_MANIFEST_BYTES) or ""
    m = re.search(r'^\s*project\s*\(\s*"?([\w.+-]+)"?(?:[^)]*?\bVERSION\s+"?(\d[\w.]*))?', text, re.M | re.I)
    return ManifestRoot(m[1], m[2], None, "CMakeLists.txt") if m else None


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
    "c/c++": _root_native,
}


# ------------------------------------------------------------------ helpers


def _split_name(purl_type: str, name: str) -> tuple[str, str]:
    """A lockfile name as purl ``(namespace, name)``."""
    if purl_type in ("golang", "swift") and "/" in name:
        namespace, _, last = name.rpartition("/")
        return namespace, last
    if purl_type in ("composer", "npm") and "/" in name:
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
    except (ValueError, RecursionError) as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return None


def _yaml(path: Path) -> Any:
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return None
    if (read := load_plain(text)) is not None and len(read) < 2:
        return read[0] if read else None
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    try:
        return YAML(typ="safe", pure=True).load(text)
    except YAMLError as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return None


#: What aliases may add to a YAML file that people write by hand.
_MAX_ALIASES = 5_000
_MAX_MERGED = 20_000


def _yaml_documents(path: Path, *, aliases: bool = False) -> list[Any]:
    """Every document of a YAML file.

    Aliases are refused unless ``aliases``: a few of them can stand for a
    structure far larger than the file, and no tool writes them to a lockfile.
    Where people use them, their number and what they merge is limited.
    """
    text = _read_text(path, MAX_LOCKFILE_BYTES)
    if text is None:
        return []
    if (read := load_plain(text)) is not None:
        return read
    from ruamel.yaml import YAML
    from ruamel.yaml.composer import Composer, ComposerError
    from ruamel.yaml.constructor import SafeConstructor
    from ruamel.yaml.error import YAMLError
    from ruamel.yaml.events import AliasEvent

    seen = 0

    class NoAliasComposer(Composer):
        def compose_node(self, parent: Any, index: Any) -> Any:
            nonlocal seen
            if self.parser.check_event(AliasEvent) and (seen := seen + 1) > (_MAX_ALIASES if aliases else 0):
                raise ComposerError(None, None, "aliases are not allowed", self.parser.peek_event().start_mark)
            return super().compose_node(parent, index)

    class Merging(SafeConstructor):
        def flatten_mapping(self, node: Any) -> Any:
            merged = super().flatten_mapping(node)
            if len(node.value) > _MAX_MERGED:
                raise ComposerError(None, None, "too much is merged", node.start_mark)
            return merged

    yaml = YAML(typ="safe", pure=True)
    yaml.Composer = NoAliasComposer
    if aliases:
        yaml.Constructor = Merging
        yaml.allow_duplicate_keys = True
    try:
        return list(yaml.load_all(text))
    except (YAMLError, ValueError, RecursionError) as exc:
        _log.info("Cannot parse %s: %s", path, exc)
        return []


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
