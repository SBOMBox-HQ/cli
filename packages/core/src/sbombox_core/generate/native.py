"""List the third-party code of C and C++ projects, which have no lockfile a generator reads.

* **vcpkg**: ``vcpkg.json`` names libraries, and a commit of Microsoft's vcpkg
  repository fixes the version of each and what it needs in turn.
* **Git submodules**: ``.gitmodules`` and the commit the project pins.
* **CMake**: ``FetchContent_Declare``, ``ExternalProject_Add`` and
  ``CPMAddPackage``.

Nothing of the project is run. Private repositories are listed, never looked
up: only vcpkg's own catalogue is asked, about names it is known to have, and
licences come from the checked-out files.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

from packageurl import PackageURL

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, _dict, _json, _str
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE
from sbombox_core.model.common import ExternalReference, Hash
from sbombox_core.model.component import Component
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.license_text import license_in
from sbombox_core.util.links import add_source_link, repository_url
from sbombox_core.util.substitute import substitute

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["NativeCode", "PLATFORMS_PROPERTY", "is_native", "read_native"]

#: Component property: the platforms a library is used on, when not on all.
PLATFORMS_PROPERTY = "sbombox:vcpkg:platforms"
_VCPKG = "https://raw.githubusercontent.com/microsoft/vcpkg/"
_MAX_PORTS = 3000
_MAX_SCRIPTS = 5000
_READERS = 24
_COMMIT = re.compile(r"[0-9a-f]{40}")
_BUILD_FILES = (
    "CMakeLists.txt", "vcpkg.json", "meson.build", "configure.ac", "configure", "Makefile", "GNUmakefile",
    "BUILD.bazel", "MODULE.bazel", "SConstruct", "premake5.lua", "conanfile.txt", "conanfile.py",
)  # fmt: skip
_BUILD_ENDINGS = (".sln", ".slnx", ".vcxproj", ".pro")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "build", "out", "_deps"}
_TEST_DIRS = re.compile(r"(?i)(?:unit[_-]?)?tests?|examples?|samples?|benchmarks?|benches|fuzz(?:ing|ers?)?")
#: Tools for testing and building, which are not part of what is shipped.
_TOOLS = {
    "googletest", "gtest", "googlemock", "catch2", "doctest", "benchmark", "google-benchmark", "vcpkg", "cmock",
    "unity", "cmocka", "greatest", "cpputest", "trompeloeil", "fakeit", "libfuzzer", "libprotobuf-mutator", "nuget", "nuget_exe", "clang-format", "run-clang-format",
}  # fmt: skip


@dataclass
class NativeCode:
    """The libraries found, and what needs what, by ``bom-ref``."""

    components: list[Component] = field(default_factory=list)
    edges: dict[str, list[str]] = field(default_factory=dict)
    direct: list[str] = field(default_factory=list)
    #: The files they were read from.
    sources: list[str] = field(default_factory=list)
    #: Names of libraries whose version could not be told.
    unversioned: list[str] = field(default_factory=list)

    def add(self, component: Component, *, direct: bool = True) -> None:
        component.bom_ref = component.bom_ref or component.purl
        if any(component.bom_ref == c.bom_ref for c in self.components):
            return
        self.components.append(component)
        if not component.version:
            self.unversioned.append(component.name)
        if direct and component.bom_ref:
            self.direct.append(component.bom_ref)


def is_native(root: Path) -> bool:
    """Whether ``root`` is built as C or C++, going by its build files."""
    if any((root / name).is_file() for name in _BUILD_FILES):
        return True
    try:
        return any(entry.name.endswith(_BUILD_ENDINGS) for entry in os.scandir(root) if entry.is_file())
    except OSError:
        return False


def read_native(
    files: ProjectFiles,
    client: RegistryClient | None = None,
    cache: LookupCache | None = None,
    may_ask: Callable[[str], bool] = lambda _: True,
) -> NativeCode:
    """The third-party code of the C or C++ project at the root of ``files``.

    ``may_ask`` says whether vcpkg's catalogue may be asked about a name;
    without a ``client`` it is asked nothing.
    """
    found = NativeCode()
    submodules = list(_submodules(files.root))
    vcpkg = next((s.commit for s in submodules if s.repository == "https://github.com/microsoft/vcpkg"), None)
    if (files.root / "vcpkg.json").is_file():
        _Vcpkg(files.root, client, cache, may_ask, vcpkg).read(found)
    for submodule in submodules:
        if not submodule.is_tool:
            found.add(submodule.component(files.root))
            _note(found, ".gitmodules")
    scripts = list(_cmake_scripts(files.root, {s.path for s in submodules}))
    shared = _settings(files.root) if scripts else {}
    for path, text in scripts:
        for component in _fetched(text, shared):
            found.add(component)
            _note(found, path.relative_to(files.root).as_posix())
    return found


def _settings(root: Path) -> dict[str, str]:
    """What the scripts at the top set for the others: a project often keeps the versions in one ``dependencies.cmake``."""
    values: dict[str, str] = {}
    for path in [root / "CMakeLists.txt", *sorted(root.glob("*.cmake")), *sorted((root / "cmake").glob("*.cmake"))][:300]:
        for m in _SET.finditer(re.sub(r"^\s*#[^\n]*", "", _read_text(path, MAX_MANIFEST_BYTES) or "", flags=re.M)):
            values.setdefault(m[1], m[2] or m[3])
    return values


def _note(found: NativeCode, source: str) -> None:
    if source not in found.sources:
        found.sources.append(source)


# ------------------------------------------------------------------ repositories


def _from_repository(address: str, revision: str | None) -> Component:
    """A component for code taken from a repository; ``revision`` is a commit or a tag."""
    revision = None if revision and "$" in revision else revision
    url = repository_url(address)
    host, _, path = (url or "").removeprefix("https://").partition("/")
    name = path.rpartition("/")[2] or re.split(r"[/:\\]", address.rstrip("/").removesuffix(".git"))[-1] or "unknown"
    if name in ("src", "source") and path.count("/"):  # chromium/src
        name = path.split("/")[-2]
    number = _number(revision)
    # A tag such as r63 or feb2024 is a version, though not a number; a name without digits is a branch.
    version = revision if revision and (_COMMIT.fullmatch(revision) or number is None and re.search(r"\d", revision)) else number
    version = version.removeprefix("refs/tags/") if version else None
    if host in ("github.com", "bitbucket.org") and path.count("/") == 1:
        kind = "github" if host == "github.com" else "bitbucket"
        purl = PackageURL(kind, path.partition("/")[0], name, revision if version else None).to_string()
    else:
        where = {"vcs_url": f"git+{url}@{revision}" if revision else f"git+{url}"} if url else None
        purl = PackageURL("generic", None, name, version, where).to_string()
    group = path.rpartition("/")[0] or None
    component = Component(name=name, group=group, version=version, purl=purl, cpe=known_cpe(name, number))
    add_source_link(component, url)
    return component


def _number(tag: str | None) -> str | None:
    """The version in a tag such as ``v1.2.3``, ``release-1.2.3`` or ``VER-2-13-3``."""
    if not tag or _COMMIT.fullmatch(tag):
        return None
    m = re.fullmatch(r"(?:refs/tags/)?(?:[A-Za-z][\w.+-]*?[-_/])?[vV]?(\d+(?:[._-]\d+)*(?:[-._]?[A-Za-z][\w.]*)?)", tag)
    if m is None:  # FFmpeg's n7.1 and lcms2.20 have the name next to the number
        m = re.fullmatch(r"(?:refs/tags/)?(?!rc|beta|alpha)[A-Za-z]{1,12}(\d+(?:\.\d+)+)", tag)
    if m is None:
        return None
    return re.sub(r"(?<=\d)[_-](?=\d)", ".", m[1])


def read_submodules(root: Path) -> Any:
    """The Git submodules of a project that is not built as C or C++, as a ``Listing``."""
    from sbombox_core.generate.formats.listing import Listing

    if is_native(root) or not (root / ".gitmodules").is_file():
        return None
    found = Listing("Git submodules", root / ".gitmodules")
    try:
        tags = json.loads(_read_text(root / "foundry.lock", MAX_MANIFEST_BYTES) or "{}")
    except ValueError:
        tags = {}
    for submodule in _submodules(root):
        if submodule.is_tool:
            continue
        component = submodule.component(root)
        tag = (tags.get(submodule.path) or {}).get("tag") if isinstance(tags, dict) else None
        if isinstance(tag, dict) and tag.get("rev") == submodule.commit and tag.get("name"):
            component.version = str(tag["name"])  # Foundry's own lockfile has the release of the commit
        found.add(component, key=submodule.path, direct=True)
    return found.finish() if found.components else None


def read_fetched(root: Path) -> Any:
    """What the CMake scripts of a project fetch that is not built as C or C++ at its root, as a ``Listing``."""
    from sbombox_core.generate.formats.listing import Listing

    if is_native(root):
        return None
    scripts = [
        (path, text) for path, text in _cmake_scripts(root, {s.path for s in _submodules(root)})
        if not any(_OTHERS_CODE.fullmatch(part) for part in path.relative_to(root).parts[:-2])
    ]  # fmt: skip
    if not scripts:
        return None
    found = Listing("CMake", scripts[0][0])
    shared = _settings(root)
    for path, text in scripts:
        for component in _fetched(text, shared):
            found.add(component, key=component.purl or component.name, direct=True)
    return found.finish() if found.components else None


#: Folders with whole projects of others. A script right in one, as in ``cmake/external``, is the project's own.
_OTHERS_CODE = re.compile(r"(?i)third[_-]?party|3rd[_-]?party|external|vendor(?:ed)?|deps|extern")


@dataclass
class _Submodule:
    path: str
    url: str
    commit: str

    @property
    def repository(self) -> str | None:
        return repository_url(self.url)

    @property
    def is_tool(self) -> bool:
        name = (self.repository or self.url).rstrip("/").rpartition("/")[2].removesuffix(".git").lower()
        return name in _TOOLS or any(_TEST_DIRS.fullmatch(p) for p in self.path.split("/")[:-1])

    def component(self, root: Path) -> Component:
        component = _from_repository(self.url, self.commit)
        component.properties["sbombox:component:source"] = ".gitmodules"
        component.properties["sbombox:submodule:path"] = self.path
        folder = root / self.path
        if folder.is_dir() and not folder.is_symlink() and folder.resolve().is_relative_to(root.resolve()):
            component.licenses = license_in(folder)
        return component


def _submodules(root: Path) -> Iterator[_Submodule]:
    text = _read_text(root / ".gitmodules", MAX_MANIFEST_BYTES)
    if not text:
        return
    commits = _pinned_commits(root)
    origin: str | None = None
    for block in re.split(r"^\s*\[submodule\b[^\n]*\]", text, flags=re.M)[1:]:
        values = dict(re.findall(r"^\s*(\w+)\s*=\s*(.*?)\s*$", block, re.M))
        path, url = values.get("path", "").strip("/"), values.get("url", "")
        if not url or path not in commits:
            continue
        if url.startswith(("./", "../")):  # next to the project's own repository
            origin = _git(root, "config", "--get", "remote.origin.url") if origin is None else origin
            base = repository_url((origin or "").strip())
            url = urljoin(f"{base}/", url) if base else url.rstrip("/").rpartition("/")[2]
        yield _Submodule(path, _without_credentials(url), commits[path])


def _pinned_commits(root: Path) -> dict[str, str]:
    """Path -> commit of each submodule in the current commit."""
    listed = _git(root, "ls-tree", "-r", "-z", "HEAD") or ""
    return {m[2]: m[1] for e in listed.split("\0") if (m := re.fullmatch(r"160000 commit ([0-9a-f]{40})\s+(.+)", e))}


def _git(root: Path, *args: str) -> str | None:
    """Git's answer, with the settings through which a repository can make it run something turned off."""
    command = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "--no-optional-locks", *args]
    try:
        done = subprocess.run(command, cwd=root, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.decode(errors="replace") if done.returncode == 0 else None


def _without_credentials(url: str) -> str:
    return re.sub(r"(?<=://)[^/@]+@", "", url)


# ------------------------------------------------------------------ CMake

_CALL = re.compile(r"\b(FetchContent_Declare|ExternalProject_Add|CPMAddPackage|CPMFindPackage)\s*\(", re.I)
_CMAKE_NAMES = ("CMakeLists.txt",)


def _cmake_scripts(root: Path, skip: set[str]) -> Iterator[tuple[Path, str]]:
    """The CMake scripts that fetch something, leaving out tests and other people's code."""
    count = 0
    for directory, folders, names in os.walk(root):
        here = Path(directory)
        below = here.relative_to(root)
        folders[:] = sorted(
            f for f in folders
            if f not in _SKIP_DIRS and not _TEST_DIRS.fullmatch(f) and (below / f).as_posix() not in skip
        )  # fmt: skip
        for name in sorted(names):
            if name in _CMAKE_NAMES or name.endswith(".cmake"):
                count += 1
                if count > _MAX_SCRIPTS:
                    return
                text = _read_text(here / name, MAX_MANIFEST_BYTES) or ""
                if _CALL.search(text):
                    yield here / name, text


_SET = re.compile(r'\bset\s*\(\s*([\w.-]+)\s+(?:"([^"]*)"|([^\s")]+))', re.I)


def _fetched(text: str, shared: dict[str, str] | None = None) -> Iterator[Component]:
    text = re.sub(
        r"#\[\[.*?\]\]|#[^\n]*", lambda m: "" if m[0].startswith("#[[") or '"' not in m[0] else m[0], text, flags=re.S
    )
    values = {**(shared or {}), **{m[1]: m[2] or m[3] for m in _SET.finditer(text)}}

    def fill(value: str) -> str:
        for _ in range(5):
            value = substitute(r"\$\{([\w.-]+)\}", lambda m: values.get(m[1], m[0]), value)
        return value

    for m in _CALL.finditer(text):
        end = text.find(")", m.end())
        words = [
            fill(a or b) for a, b in re.findall(r'"([^"]*)"|([^\s"()]+)', text[m.end() : end if end > 0 else None])
        ]
        component = _cpm_short(words[0]) if len(words) == 1 else _declared(words, cpm=m[1].lower().startswith("cpm"))
        if component is not None and component.name.lower() not in _TOOLS and "$" not in (component.purl or ""):
            component.properties["sbombox:component:source"] = "CMake"
            yield component


def _cpm_short(text: str) -> Component | None:
    """``gh:fmtlib/fmt#10.2.1`` or ``gh:nlohmann/json@3.11.3``."""
    m = re.fullmatch(r"(gh|gl|bb):([\w.-]+/[\w.-]+?)(?:[@#]([^@#]+))?(?:[@#].*)?", text)
    if m is None:
        return None
    host = {"gh": "github.com", "gl": "gitlab.com", "bb": "bitbucket.org"}[m[1]]
    return _of_branch(_from_repository(f"https://{host}/{m[2]}", m[3]), m[3])


#: Such as ``UPDATE_COMMAND``, where the value before it was left empty.
_KEYWORD = re.compile(r"[A-Z]+(?:_[A-Z]+)+")


def _declared(words: list[str], *, cpm: bool) -> Component | None:
    keys = {"GIT_REPOSITORY", "GIT_TAG", "URL", "URL_HASH", "URL_MD5", "NAME", "VERSION", "GITHUB_REPOSITORY",
            "GITLAB_REPOSITORY", "BITBUCKET_REPOSITORY"}  # fmt: skip
    given = {k: v for k, v in zip(words, words[1:], strict=False) if k in keys and v not in keys and not _KEYWORD.fullmatch(v)}
    name = given.get("NAME") if cpm else words[0] if words else None
    address = given.get("GIT_REPOSITORY")
    for key, host in (("GITHUB", "github.com"), ("GITLAB", "gitlab.com"), ("BITBUCKET", "bitbucket.org")):
        address = address or (f"https://{host}/{r}" if (r := given.get(f"{key}_REPOSITORY")) else None)
    if (name and name.lower() in _TOOLS) or "$" in (address or given.get("URL", "")):
        return None
    if address:
        tag = given.get("GIT_TAG") or (f"v{v}" if (v := given.get("VERSION")) else None)
        return _of_branch(_from_repository(_without_credentials(address), tag), tag)
    url = _without_credentials(given.get("URL", ""))
    if not url.startswith(("https://", "http://", "ftp://")):
        return None
    component = _from_archive(url, name)
    algorithm, _, digest = given.get("URL_HASH", "").partition("=")
    names = {"SHA256": "SHA-256", "SHA512": "SHA-512", "SHA384": "SHA-384", "SHA1": "SHA-1"}
    if algorithm.upper() in names and re.fullmatch(r"[0-9a-fA-F]{40,128}", digest):
        component.hashes = [Hash(alg=names[algorithm.upper()], content=digest.lower())]
    return component


def _of_branch(component: Component, branch: str | None) -> Component:
    """Note that what is built is the end of a branch, whatever that is on the day."""
    if not component.version and "$" not in (branch or ""):
        component.properties[RANGE] = branch or "HEAD"
    return component


#: A file where a Maven repository keeps it: ``/maven2/org/slf4j/slf4j-api/2.0.17/slf4j-api-2.0.17.jar``.
_IN_MAVEN = re.compile(
    r"(https?://[^/]+(?:/[\w.-]+)*?/(?:maven2|maven-central|m2|maven/[\w-]+|repository/[\w-]+|content/(?:groups|repositories)/[\w-]+))"
    r"/((?:[\w-]+/)+)([\w.-]+)/([\w.+-]+)/\3-\4(?:-[\w.-]+)?\.(?:jar|aar)$"
)
#: Those that have what Maven Central or Google's repository has.
_USUAL_MAVEN = re.compile(
    r"https?://(?:repo1?\.maven\.(?:apache\.)?org/maven2|maven-central[\w.-]*\.googleapis\.com/maven2|"
    r"cache-redirector\.jetbrains\.com/(?:maven-central|dl\.google\.com/.+)|dl\.google\.com/.+|maven\.google\.com/.+)"
)


def _from_archive(url: str, name: str | None) -> Component:
    if m := _IN_MAVEN.match(url):
        elsewhere = None if _USUAL_MAVEN.fullmatch(m[1]) else {"repository_url": m[1]}
        group = m[2].rstrip("/").replace("/", ".")
        return Component(
            name=m[3], group=group, version=m[4], purl=PackageURL("maven", group, m[3], m[4], elsewhere).to_string(),
            external_references=[ExternalReference(type="distribution", url=url)],
        )  # fmt: skip
    m = re.match(r"https://github\.com/([\w.-]+/[\w.-]+)/(?:archive/(?:refs/tags/)?|releases/download/)([^/]+)", url)
    if m:
        return _from_repository(f"https://github.com/{m[1]}", re.sub(r"\.(?:zip|tgz|tar\.\w+)$", "", m[2]))
    file = urlparse(url).path.rpartition("/")[2]
    stem = re.sub(r"\.(?:zip|tgz|tbz2|txz|7z|tar(?:\.\w+)?)$", "", file)
    version = m[1] if (m := re.search(r"(?:^|[-_v.])(\d+(?:[._]\d+)+[a-z]?)", stem)) else None
    if version is None and re.match(r"https://(?:codeberg\.org|gitlab\.[\w.]+|gitea\.[\w.]+)/.+/archive/", url):
        version = _number(stem) or (stem if re.search(r"\d", stem) else None)
        name = name or urlparse(url).path.split("/")[2]
    if version is None and (m := re.search(r"[-_]([0-9a-f]{40}|\d{8}(?:[-.]\d+)?)(?=\W|$)", stem)):  # a commit, or a day
        version = m[1]
    name = name or re.split(r"[-_]v?\d", stem)[0] or stem
    purl = PackageURL("generic", None, name, version, {"download_url": url}).to_string()
    return Component(
        name=name, version=version, purl=purl, cpe=known_cpe(name, version),
        external_references=[ExternalReference(type="distribution", url=url)],
    )  # fmt: skip


# ------------------------------------------------------------------ vcpkg

#: What holds on each platform vcpkg builds for most.
_PLATFORMS = {
    "windows": {"windows", "x64"},
    "linux": {"linux", "x64"},
    "macos": {"osx", "arm64", "arm"},
}
_ALL = frozenset(_PLATFORMS)
_ANY_FEATURE = "*"


@dataclass(frozen=True)
class _Port:
    name: str
    platforms: frozenset[str] = _ALL
    features: tuple[str, ...] = ()
    defaults: bool = True
    minimum: str | None = None


class _Vcpkg:
    """Reads a vcpkg manifest; see https://learn.microsoft.com/vcpkg/reference/vcpkg-json."""

    def __init__(
        self,
        root: Path,
        client: RegistryClient | None,
        cache: LookupCache | None,
        may_ask: Callable[[str], bool],
        submodule: str | None,
    ) -> None:
        self._root = root
        self._client = client
        self._cache = cache
        self._may_ask = may_ask
        self._manifest = _dict(_json(root / "vcpkg.json"))
        settings = _dict(_json(root / "vcpkg-configuration.json")) or _dict(self._manifest.get("vcpkg-configuration"))
        default = settings.get("default-registry", {"kind": "builtin"})
        public = isinstance(default, dict) and (
            default.get("kind") == "builtin"
            or repository_url(default.get("repository")) == "https://github.com/microsoft/vcpkg"
        )
        baseline = _str(_dict(default).get("baseline")) or _str(self._manifest.get("builtin-baseline")) or submodule
        self._commit = baseline if public and baseline and _COMMIT.fullmatch(baseline) else None
        #: Names and prefixes served by the project's other registries.
        self._elsewhere = [
            p for r in settings.get("registries") or [] if isinstance(r, dict)
            for p in r.get("packages") or [] if isinstance(p, str)
        ]  # fmt: skip
        overlays = [*_strings(settings.get("overlay-ports")), *_strings(self._manifest.get("overlay-ports"))]
        self._overlays = [f for o in overlays if (f := (root / o).resolve()).is_relative_to(root.resolve())]
        self._versions: dict[str, tuple[str, int]] = {}
        self._ports: dict[str, dict[str, Any]] = {}

    def read(self, found: NativeCode) -> None:
        _note(found, "vcpkg.json")
        self._versions = self._baseline()
        overrides = {
            o["name"]: _version_of(o) for o in self._manifest.get("overrides") or []
            if isinstance(o, dict) and isinstance(o.get("name"), str)
        }  # fmt: skip
        platforms: dict[str, frozenset[str]] = {}
        required: dict[str, frozenset[str]] = {}
        features: dict[str, set[str]] = {}
        minimum: dict[str, str] = {}
        links: dict[str, dict[str, None]] = {}
        # Features the project does not turn on by default are listed too, as optional.
        always = _defaults(self._manifest) if self._manifest.get("default-features") else set()
        direct = [(p, True) for p in _dependencies(self._manifest, always)]
        direct += [(p, False) for p in _dependencies(self._manifest, {_ANY_FEATURE})]
        todo: list[tuple[str | None, _Port, bool]] = [(None, p, needed) for p, needed in direct]
        with ThreadPoolExecutor(_READERS) as pool:
            while todo and len(platforms) < _MAX_PORTS:
                changed: dict[str, None] = {}
                for source, port, needed in todo:
                    if source is not None:
                        links.setdefault(source, {})[port.name] = None
                    before = (platforms.get(port.name), required.get(port.name), len(features.get(port.name, ())))
                    platforms[port.name] = platforms.get(port.name, frozenset()) | port.platforms
                    required[port.name] = required.get(port.name, frozenset()) | (
                        port.platforms if needed else frozenset()
                    )
                    features.setdefault(port.name, set()).update(port.features, ["default"] if port.defaults else [])
                    if port.minimum and _order(port.minimum) > _order(minimum.get(port.name, "")):
                        minimum[port.name] = port.minimum
                    if before != (platforms[port.name], required[port.name], len(features[port.name])):
                        changed[port.name] = None
                todo = []
                for name, manifest in zip(changed, pool.map(self._port, changed), strict=True):
                    wanted = set(features[name])
                    if "default" in wanted:
                        wanted |= _defaults(manifest)
                    for port in _dependencies(manifest, wanted):
                        if port.name == name:  # a feature that turns on another of its own
                            port = _Port(name, frozenset(), port.features, defaults=False)
                        for needed in (True, False):
                            reach = (required if needed else platforms)[name] & port.platforms
                            if reach or port.name == name:
                                limited = _Port(port.name, reach, port.features, port.defaults, port.minimum)
                                todo.append((name if port.name != name else None, limited, needed))

        refs: dict[str, str] = {}
        for name in platforms:
            component = self._component(name, overrides.get(name), minimum.get(name))
            if required[name] != _ALL:
                component.scope = "optional"
            else:
                component.scope = "required"
            if platforms[name] != _ALL:
                component.properties[PLATFORMS_PROPERTY] = ", ".join(sorted(platforms[name])) or "other"
            found.add(component, direct=False)
            refs[name] = component.bom_ref or ""
        for source, targets in links.items():
            found.edges[refs[source]] = [refs[t] for t in targets if t in refs]
        found.direct += dict.fromkeys(refs[p.name] for p, _ in direct if p.name in refs)

    def _component(self, name: str, override: tuple[str, int] | None, minimum: str | None) -> Component:
        version, revision = override or self._versions.get(name) or ("", 0)
        overlay = self._overlay(name)
        if overlay is not None:
            version, revision = _version_of(overlay)
        elif override is None and minimum and _order(minimum) > _order(version):
            version, revision = _version_of({"version": minimum})
        manifest = self._port(name)
        qualifiers = {"port_version": str(revision)} if revision else None
        component = Component(
            name=name, version=version or None, purl=PackageURL("vcpkg", None, name, version or None, qualifiers).to_string(),
            cpe=known_cpe(name, version),
            properties={"sbombox:component:source": "vcpkg.json"},
        )  # fmt: skip
        description = manifest.get("description")
        text = description[0] if isinstance(description, list) and description else description
        component.description = text[:500] if isinstance(text, str) else None
        homepage = manifest.get("homepage")
        if isinstance(homepage, str) and homepage.startswith("https://"):
            component.external_references = [ExternalReference(type="website", url=homepage)]
            if re.match(r"https://(?:github|gitlab)\.com/[^/]+/[^/]+/?$", homepage):
                add_source_link(component, repository_url(homepage))
        if isinstance(manifest.get("license"), str):
            from sbombox_core.generate.complete import _license_choices

            component.licenses = _license_choices([manifest["license"]])
        return component

    def _baseline(self) -> dict[str, tuple[str, int]]:
        """The version of every library in Microsoft's catalogue at the project's commit."""
        if self._client is None or self._commit is None:
            return {}
        key = f"vcpkg-baseline//{self._commit}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is None:
            answer = self._client.fetch(f"{_VCPKG}{self._commit}/versions/baseline.json").value
            entries = _dict(_dict(answer).get("default"))
            kept = {
                "versions": {
                    name: [e["baseline"], e.get("port-version") or 0]
                    for name, e in entries.items() if isinstance(e, dict) and isinstance(e.get("baseline"), str)
                }
            }  # fmt: skip
            if kept["versions"] and self._cache is not None:
                self._cache.put(key, kept)
        return {n: (str(v[0]), int(v[1])) for n, v in _dict(kept.get("versions")).items() if len(v) == 2}

    def _overlay(self, name: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[a-z0-9-]+", name):
            return None
        for folder in self._overlays:
            for path in (folder / name / "vcpkg.json", folder / "vcpkg.json"):
                manifest = _dict(_json(path))
                if manifest.get("name") == name:
                    return manifest
        return None

    def _port(self, name: str) -> dict[str, Any]:
        """What a library is and needs, from the project's own ports or Microsoft's catalogue."""
        if name not in self._ports:
            self._ports[name] = self._overlay(name) or self._fetch_port(name)
        return self._ports[name]

    def _fetch_port(self, name: str) -> dict[str, Any]:
        known = name in self._versions and re.fullmatch(r"[a-z0-9-]+", name)
        private = any(name == p or (p.endswith("*") and name.startswith(p[:-1])) for p in self._elsewhere if p != "*")
        if self._client is None or not known or private or not self._may_ask(name):
            return {}
        key = f"vcpkg-port//{self._commit}/{name}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is None:
            kept = _dict(self._client.fetch(f"{_VCPKG}{self._commit}/ports/{name}/vcpkg.json").value)
            if kept and self._cache is not None:
                self._cache.put(key, kept)
        return kept


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _version_of(manifest: dict[str, Any]) -> tuple[str, int]:
    text = next(
        (v for k in ("version", "version-semver", "version-date", "version-string") if (v := manifest.get(k))), ""
    )
    version, _, revision = str(text).partition("#")
    port_version = manifest.get("port-version")
    return version, port_version if isinstance(port_version, int) else int(revision) if revision.isdigit() else 0


def _defaults(manifest: dict[str, Any]) -> set[str]:
    listed = manifest.get("default-features")
    names = [f.get("name") if isinstance(f, dict) else f for f in listed] if isinstance(listed, list) else []
    return {n for n in names if isinstance(n, str)}


def _dependencies(manifest: dict[str, Any], features: set[str]) -> Iterator[_Port]:
    """What a manifest needs with ``features`` turned on, without the tools it is built with."""
    listed = list(manifest.get("dependencies") or [])
    for name, feature in _dict(manifest.get("features")).items():
        if name in features or _ANY_FEATURE in features:
            listed += _dict(feature).get("dependencies") or []
    for entry in listed:
        given = {"name": entry} if isinstance(entry, str) else _dict(entry)
        port = given.get("name")
        if not isinstance(port, str) or given.get("host") is True or port in _TOOLS or port.startswith("vcpkg-"):
            continue
        wanted = [
            (f, True) if isinstance(f, str) else (_dict(f).get("name"), True) for f in given.get("features") or []
        ]
        minimum = given.get("version>=")
        yield _Port(
            name=port,
            platforms=_where(given["platform"]) if isinstance(given.get("platform"), str) else _ALL,
            features=tuple(f for f, _ in wanted if isinstance(f, str)),
            defaults=given.get("default-features") is not False,
            minimum=minimum if isinstance(minimum, str) else None,
        )


def _where(expression: str) -> frozenset[str]:
    """The platforms on which an expression such as ``!windows | mingw`` holds."""
    tokens = re.findall(r"[!&|,()]|[\w-]+", expression[:500])

    def holds(facts: set[str]) -> bool:
        position = 0

        def atom() -> bool:
            nonlocal position
            token = tokens[position] if position < len(tokens) else ""
            position += 1
            if token == "!":
                return not atom()
            if token == "(":
                value = either()
                position += 1
                return value
            if token == "not":
                return not atom()
            return token in facts

        def both() -> bool:
            nonlocal position
            value = atom()
            while position < len(tokens) and tokens[position] in ("&", "and"):
                position += 1
                value = atom() and value
            return value

        def either() -> bool:
            nonlocal position
            value = both()
            while position < len(tokens) and tokens[position] in ("|", ",", "or"):
                position += 1
                value = both() or value
            return value

        return either()

    try:
        return frozenset(name for name, facts in _PLATFORMS.items() if holds(facts))
    except RecursionError:
        return _ALL


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(n[:18]) for n in re.findall(r"\d+", version[:200]))
