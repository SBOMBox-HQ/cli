"""Eclipse plug-ins, features and products: the bundles they need, and which release of each a build takes.

A plug-in's ``MANIFEST.MF`` names bundles and packages, seldom with an exact
version. Tycho finds them in the p2 repositories ("update sites") that a target
definition or a ``pom.xml`` names, and so does :func:`resolve_eclipse`:

* The project's own bundles, features and products are where it starts. Those
  for tests count as development.
* What they need, and what that needs, is taken from the repositories: a bundle
  that is there already, then one the target definition asks for, then the
  newest that fits.
* Units of the target definition that nothing needs are build-time only.

A repository's index is read whole, which tells its server nothing about what
is used. Only repositories known to be public are read. A project that names
none it can be found with (its parent is elsewhere, say) gets the versions of
the newest Eclipse release, marked as chosen from a range.
"""

from __future__ import annotations

import io
import lzma
import os
import re
import zipfile
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import urljoin

from lxml import etree

from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import NESTED_DEPTH, NOT_THE_PRODUCT, TEST_FOLDERS
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE
from sbombox_core.model.common import Hash
from sbombox_core.util.substitute import substitute
from sbombox_core.util.supplier import SOURCE_REGISTRY, fill_supplier

if TYPE_CHECKING:
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.generate.java import JavaProject
    from sbombox_core.model.component import Component

__all__ = ["EclipseProject", "read_eclipse", "resolve_eclipse"]

#: Where the newest simultaneous release of Eclipse is, and each one by its month.
_RELEASES = "https://download.eclipse.org/releases/"
_MAX_FILE = 4 * 1024 * 1024
#: Most of an index that is read, as it arrives and unpacked, and most repositories read for one project.
_MAX_INDEX = 64 * 1024 * 1024
_MAX_UNPACKED = 512 * 1024 * 1024
_MAX_REPOSITORIES = 60
_BUNDLE, _PACKAGE, _UNIT = "osgi.bundle", "java.package", "org.eclipse.equinox.p2.iu"
_FEATURE = ".feature.group"
_TEST_NAME = re.compile(r"(?i)(?:.*[._-])?(?:tests?|testing|uitests?|swtbot|benchmarks?|examples?)(?:[._-].*)?")


class Need(NamedTuple):
    """One thing a bundle or feature asks for."""

    space: str
    name: str
    range: str = "0.0.0"
    optional: bool = False
    filter: str = ""


@dataclass(slots=True)
class Unit:
    """An installable unit of a repository."""

    id: str
    version: str
    repository: str
    provides: list[tuple[str, str, str]] = field(default_factory=list)
    needs: list[Need] = field(default_factory=list)
    #: Classifier, id and version of the file it installs.
    artifact: tuple[str, str, str] | None = None
    #: Group, name and version of the Maven Central artifact it is.
    maven: tuple[str, str, str] | None = None
    provider: str | None = None
    license: str | None = None
    homepage: str | None = None


# ------------------------------------------------------------------ versions, ranges and filters


@lru_cache(maxsize=65536)
def _version(text: str) -> tuple[int, int, int, str]:
    parts = text.strip().split(".", 3)
    numbers = [int(p) if p.isdecimal() else 0 for p in parts[:3]] + [0, 0, 0]
    return numbers[0], numbers[1], numbers[2], parts[3] if len(parts) > 3 else ""


def _fits(version: str, wanted: str) -> bool:
    """Whether an OSGi version is in a range: ``1.2`` and later, or ``[1.2,2)``."""
    wanted = wanted.strip().strip('"')
    m = re.fullmatch(r"([\[(])\s*([^,\s]+)\s*,\s*([^,\s]+)\s*([\])])", wanted)
    has = _version(version)
    if m is None:
        return not wanted or has >= _version(wanted)
    low, high = _version(m[2]), _version(m[3])
    return (has >= low if m[1] == "[" else has > low) and (has <= high if m[4] == "]" else has < high)


def _holds(expression: str, facts: dict[str, str]) -> bool:
    """An LDAP filter such as ``(&(osgi.os=linux)(!(a=true)))``."""
    text = re.sub(r"\s+", "", expression)
    place = 0

    def term() -> bool:
        nonlocal place
        place += 1  # the opening bracket
        sign = text[place]
        if sign in "&|!":
            place += 1
            values = []
            while text[place] == "(":
                values.append(term())
            place += 1
            return all(values) if sign == "&" else any(values) if sign == "|" else not values[0]
        end = text.index(")", place)
        name, _, value = text[place:end].partition("=")
        place = end + 1
        return name in facts and (value == "*" or facts[name] == value)

    try:
        return term() if text else True
    except (IndexError, ValueError, RecursionError):
        return True


# ------------------------------------------------------------------ the project


def _clauses(value: str) -> list[tuple[str, dict[str, str]]]:
    """The names in a manifest header, each with its attributes and directives."""
    found = []
    for clause in re.findall(r'(?:[^,"]|"[^"]*")+', value):
        name, *more = [p.strip() for p in re.findall(r'(?:[^;"]|"[^"]*")+', clause)]
        given = {}
        for part in more:
            key, _, text = part.partition("=")
            given[key.strip().rstrip(":")] = text.strip().strip('"')
        if name:
            found.append((name, given))
    return found


def _headers(text: str) -> dict[str, str]:
    text = re.sub(r"\r\n?", "\n", text).replace("\n ", "")
    return {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in text.split("\n")) if v}


def _xml(path: Path) -> Any:
    text = _read_text(path, _MAX_FILE)
    if not text:
        return None
    try:
        root = etree.fromstring(text.encode(), etree.XMLParser(resolve_entities=False, no_network=True, recover=True, remove_comments=True))
    except (etree.XMLSyntaxError, ValueError):
        return None
    if root is not None:
        for node in root.iter(etree.Element):
            node.tag = etree.QName(node).localname
    return root


def _text(node: Any, path: str) -> str:
    return (node.findtext(path) or "").strip()


@dataclass
class Location:
    """One ``<location>`` of a target definition."""

    repositories: list[str] = field(default_factory=list)
    units: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class EclipseProject:
    """What the plug-ins, features and products below a folder say."""

    root: Path
    path: Path
    #: Names of the project's own bundles and features, and the packages they export.
    own: set[str] = field(default_factory=set)
    exports: set[str] = field(default_factory=set)
    #: What the software needs, and what only its tests need.
    needs: list[Need] = field(default_factory=list)
    test_needs: list[Need] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)
    #: Maven artifacts of the target definition: group, name, version, and whether what they need comes too.
    maven: list[tuple[str, str, str, bool]] = field(default_factory=list)
    #: Names of bundles that came with those.
    brought: set[str] = field(default_factory=set)
    #: Operating system, window system and processor it is built for; every one there is if it does not say.
    platforms: list[tuple[str, str, str]] = field(default_factory=list)

    def maven_project(self) -> JavaProject | None:
        """The Maven artifacts of the target definition, as a project that needs them."""
        from sbombox_core.generate.java import JavaProject
        from sbombox_core.generate.poms import Dependency, Pom

        shipped, tested = self.users()
        dependencies = [
            Dependency(e[0], e[1], e[2], scope="compile" if e in shipped else "test" if e in tested else "provided") for e in self.maven if e[3]
        ]
        return JavaProject("maven", self.path, [Pom("", "", "", dependencies=dependencies)]) if dependencies else None

    def users(self) -> tuple[set[tuple[str, str, str, bool]], set[tuple[str, str, str, bool]]]:
        """The Maven artifacts of the target definition that the software needs, and those only its tests do."""
        shipped, tested = ({e for n in needs if n.space == _BUNDLE and (e := _maven_for(n.name, self))} for needs in (self.needs, self.test_needs))
        return shipped, tested - shipped

    def brings(self, name: str) -> bool:
        """Whether the software needs the bundle made of the Maven artifact ``name``, which is then not looked for elsewhere."""
        wanted = {f"wrapped.{name}", name}
        found = {n.name for n in self.needs if n.space == _BUNDLE and n.name in wanted}
        if self.maven:
            self.brought |= found
        return bool(self.maven and found)


def _walk(root: Path) -> Iterator[tuple[Path, bool]]:
    """Every file, and whether it is of a test or example."""
    for directory, folders, names in os.walk(root):
        parts = Path(directory).relative_to(root).parts
        tests = any(TEST_FOLDERS.fullmatch(p) or _TEST_NAME.fullmatch(p) for p in parts)
        folders[:] = sorted(
            f for f in folders if not NOT_THE_PRODUCT.fullmatch(f) or TEST_FOLDERS.fullmatch(f) or f == ".mvn"
        ) if len(parts) < NESTED_DEPTH else []  # fmt: skip
        # A project that tests a tool holds whole other projects.
        if any(p in ("projects", "resources", "testdata", "test-data", "fixtures") for p in parts) and tests:
            folders[:] = []
            continue
        for name in sorted(names):
            yield Path(directory, name), tests


def read_eclipse(root: Path) -> EclipseProject | None:
    """The Eclipse project below ``root``, or ``None``."""
    manifests: list[tuple[dict[str, str], bool, Path]] = []
    features: list[tuple[Any, bool, Path]] = []
    products: list[tuple[Any, bool]] = []
    targets: list[Path] = []
    poms: list[Path] = []
    settings: dict[str, str] = {}
    for path, tests in _walk(root):
        if path.name == "MANIFEST.MF" and path.parent.name == "META-INF":
            headers = _headers(_read_text(path, _MAX_FILE) or "")
            if "bundle-symbolicname" in headers:
                name = headers["bundle-symbolicname"].partition(";")[0].strip()
                manifests.append((headers, tests or bool(_TEST_NAME.fullmatch(name)), path))
        elif path.name == "feature.xml" and (node := _xml(path)) is not None and node.tag == "feature":
            features.append((node, tests or bool(_TEST_NAME.fullmatch(node.get("id") or "")), path))
        elif path.suffix == ".product" and path.is_file() and (node := _xml(path)) is not None and node.tag == "product":
            products.append((node, tests))
        elif path.suffix == ".target" and path.is_file():
            targets.append(path)
        elif path.name == "pom.xml" and not tests:
            poms.append(path)
        elif path.name == "maven.config" and path.parent.name == ".mvn":
            settings.update(re.findall(r"-D([\w.-]+)=(\S+)", _read_text(path, _MAX_FILE) or ""))
    if not features and not targets and not any("require-bundle" in h for h, _, _ in manifests):
        return None  # a library that is a bundle too: its build tool knows what it needs
    if not manifests and not features and not products:
        return None
    first = next((p for _, tests, p in manifests if not tests), None) or next((f[2] for f in features), None) or next(iter(targets), None)
    if first is None:  # bundles that only tests use
        return None
    project = EclipseProject(root, first)
    for headers, tests, _ in manifests:
        project.own.add(headers["bundle-symbolicname"].partition(";")[0].strip())
        needs = project.test_needs if tests else project.needs
        for name, given in _clauses(headers.get("require-bundle", "")):
            needs.append(Need(_BUNDLE, name, given.get("bundle-version", "0.0.0"), given.get("resolution") == "optional"))
        for name, given in _clauses(headers.get("fragment-host", "")):
            needs.append(Need(_BUNDLE, name, given.get("bundle-version", "0.0.0")))
        for name, given in _clauses(headers.get("import-package", "")):
            needs.append(Need(_PACKAGE, name, given.get("version", "0.0.0"), given.get("resolution") == "optional"))
        project.exports.update(name for name, _ in _clauses(headers.get("export-package", "")))
    for node, tests, _ in features:
        project.own.add(name := node.get("id") or "")
        project.own.add(name + _FEATURE)
        _read_feature(node, project.test_needs if tests else project.needs)
    for node, tests in products:
        _read_product(node, project.test_needs if tests else project.needs)
    chosen = _read_poms(project, poms, settings)
    if target := _target(targets, chosen):
        _read_target(project, target, {target})
    return project


def _exact(version: str | None) -> str:
    """The range a feature means by a version."""
    if not version or version == "0.0.0" or version.endswith("qualifier"):
        return "0.0.0"
    return f"[{version},{version}]"


def _read_feature(node: Any, needs: list[Need]) -> None:
    for plugin in node.iter("plugin"):
        facts = [(k, plugin.get(a)) for k, a in (("osgi.os", "os"), ("osgi.ws", "ws"), ("osgi.arch", "arch")) if plugin.get(a)]
        condition = "".join(f"(|{''.join(f'({k}={v})' for v in text.split(','))})" for k, text in facts)
        needs.append(Need(_BUNDLE, plugin.get("id") or "", _exact(plugin.get("version")), False, f"(&{condition})" if condition else ""))
    for part in node.iter("includes"):
        needs.append(Need(_UNIT, (part.get("id") or "") + _FEATURE, _exact(part.get("version")), part.get("optional") == "true"))
    for wanted in node.iter("import"):
        version = wanted.get("version") or "0.0.0"
        m = re.match(r"(\d+)\.?(\d+)?", version)
        if m and wanted.get("match") == "compatible":
            version = f"[{version},{int(m[1]) + 1})"
        elif m and wanted.get("match") == "equivalent":
            version = f"[{version},{m[1]}.{int(m[2] or 0) + 1})"
        elif wanted.get("match") == "perfect":
            version = f"[{version},{version}]"
        if name := wanted.get("plugin"):
            needs.append(Need(_BUNDLE, name, version))
        elif name := wanted.get("feature"):
            needs.append(Need(_UNIT, name + _FEATURE, version))


def _read_product(node: Any, needs: list[Need]) -> None:
    by_features = node.get("type") == "features" or node.get("useFeatures") == "true"
    for part in node.findall("features/feature") if by_features or node.get("type") == "mixed" else []:
        needs.append(Need(_UNIT, (part.get("id") or "") + _FEATURE, _exact(part.get("version"))))
    for part in node.findall("plugins/plugin") if not by_features else []:
        needs.append(Need(_BUNDLE, part.get("id") or "", _exact(part.get("version"))))
    if node.get("includeLaunchers") != "false":
        needs.append(Need(_BUNDLE, "org.eclipse.equinox.launcher", "0.0.0", True))


def _read_poms(project: EclipseProject, poms: list[Path], settings: dict[str, str]) -> list[str]:
    """Add the p2 repositories and platforms of the POMs; the names a target definition may have."""
    chosen: list[str] = []
    trees = [t for p in poms if (t := _xml(p)) is not None]
    known: dict[str, str] = {}
    for tree in trees:
        for properties in [tree.find("properties"), *tree.findall("profiles/profile/properties")]:
            for node in properties if properties is not None else []:
                known.setdefault(node.tag, (node.text or "").strip())
    known.update(settings)

    def fill(text: str) -> str:
        for _ in range(8):
            new = substitute(r"\$\{([\w.-]+)\}", lambda m: known.get(m[1], m[0]), text)
            if new == text:
                break
            text = new
        return text

    found: dict[str, None] = {}
    platforms: dict[tuple[str, str, str], None] = {}
    for tree in trees:
        profiles = [p for p in tree.findall("profiles/profile") if _text(p, "activation/activeByDefault") == "true"]
        for place in [tree, *profiles]:
            for repository in place.findall("repositories/repository"):
                if _text(repository, "layout") == "p2" and "${" not in (url := fill(_text(repository, "url"))):
                    found[url] = None
        for plugin in tree.iter("plugin"):
            if _text(plugin, "artifactId") != "target-platform-configuration":
                continue
            for target in plugin.iter("target"):
                for artifact in target.findall("artifact"):
                    chosen += [fill(_text(artifact, "classifier")), fill(_text(artifact, "artifactId"))]
                chosen += [Path(fill((f.text or "").strip())).stem for f in target.findall("file")]
            for e in plugin.iter("environment"):
                platforms[(fill(_text(e, "os")), fill(_text(e, "ws")), fill(_text(e, "arch")))] = None
    if found:
        project.locations.append(Location(repositories=list(found)))
    project.platforms = [p for p in platforms if all(p)]
    return [name for name in chosen if name and "${" not in name]


def _target(targets: list[Path], chosen: list[str]) -> Path | None:
    """The target definition the build uses: the one it names, else the one with the highest name."""
    for name in chosen:
        if found := next((t for t in targets if t.stem == name), None):
            return found
    return max(targets, key=lambda t: [(int(p), "") if p.isdecimal() else (-1, p) for p in re.split(r"(\d+)", t.stem)], default=None)


def _read_target(project: EclipseProject, path: Path, seen: set[Path]) -> None:
    tree = _xml(path)
    if tree is None:
        return
    for node in tree.iter("location"):
        kind = node.get("type")
        if kind == "InstallableUnit":
            place = Location([r.get("location") or "" for r in node.findall("repository")])
            place.units = [(u.get("id") or "", u.get("version") or "0.0.0") for u in node.findall("unit")]
            project.locations.append(place)
        elif kind == "Maven":
            depth = node.get("includeDependencyDepth") or node.get("dependencyDepth") or "none"
            entries = node.findall("dependencies/dependency") or [node]
            for entry in entries:
                group, name, version = (_text(entry, f) for f in ("groupId", "artifactId", "version"))
                if group and name and version and "${" not in version and _text(entry, "type") in ("", "jar"):
                    project.maven.append((group, name, version, depth not in ("none", "direct")))
        elif kind == "Target" and (uri := node.get("uri") or "").startswith("file:"):
            other = (path.parent / re.sub(r"^file:(?:\$\{project_loc\}/?)?", "", uri)).resolve()
            if other not in seen and other.is_relative_to(project.root) and other.is_file():
                _read_target(project, other, seen | {other})


# ------------------------------------------------------------------ p2 repositories


def _unpack(data: bytes, name: str) -> bytes | None:
    """The XML in a file of a repository."""
    try:
        if name.endswith(".xz"):
            unpacker = lzma.LZMADecompressor()
            found = unpacker.decompress(data, _MAX_UNPACKED)
            return found if unpacker.eof else None
        if name.endswith(".jar"):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                inside = next((i for i in archive.infolist() if i.filename.endswith(".xml")), None)
                return archive.read(inside) if inside is not None and inside.file_size <= _MAX_UNPACKED else None
    except (lzma.LZMAError, zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
        return None
    return data


def _nodes(xml: bytes, tag: str) -> Iterator[Any]:
    """Every ``tag`` element, one at a time."""
    try:
        for _, node in etree.iterparse(io.BytesIO(xml), tag=tag, resolve_entities=False, no_network=True, huge_tree=True):
            yield node
            node.clear()
            while node.getprevious() is not None:
                del node.getparent()[0]
    except etree.XMLSyntaxError:
        return


def _license(texts: Iterable[str]) -> str | None:
    """The SPDX identifier of the licence a unit shows."""
    text = " ".join(" ".join(texts).split())
    for pattern, spdx in (
        (r"(?i)epl-?v?-?2\.?0|Eclipse Public License\W+(?:-\s*)?v(?:ersion)?\s*2\.0", "EPL-2.0"),
        (r"(?i)epl-?v?-?1\.?0|Eclipse Public License\W+(?:-\s*)?v(?:ersion)?\s*1\.0", "EPL-1.0"),
        (r"(?i)Apache License,?\W+Version\s+2\.0|licenses/LICENSE-2\.0", "Apache-2.0"),
        (r"(?i)Eclipse Distribution License\W+v(?:ersion)?\s*1\.0", "BSD-3-Clause"),
    ):
        if re.search(pattern, text):
            return spdx
    return None


def _unit(node: Any, repository: str) -> Unit:
    unit = Unit(node.get("id") or "", node.get("version") or "0.0.0", repository)
    given = {p.get("name"): p.get("value") or "" for p in node.findall("properties/property")}

    def said(name: str) -> str | None:
        value = given.get(name, "")
        if value.startswith("%"):
            value = given.get(f"df_LT.{value[1:]}", "")
        return value.strip() or None

    unit.provider, unit.homepage = said("org.eclipse.equinox.p2.provider"), said("org.eclipse.equinox.p2.doc.url")
    for prefix in ("maven-wrapped-", "maven-"):
        group, name, version = (given.get(prefix + k) for k in ("groupId", "artifactId", "version"))
        if group and name and version and given.get(prefix + "repository" if prefix == "maven-" else prefix + "groupId"):
            if not version.endswith("-SNAPSHOT") and not given.get("maven-classifier"):
                unit.maven = (group, name, version)
                break
    unit.provides = [(p.get("namespace") or "", p.get("name") or "", p.get("version") or "0.0.0") for p in node.findall("provides/provided")]
    for need in node.findall("requires/required"):
        if need.get("name") and need.get("max") != "0":
            optional = need.get("optional") == "true"
            if optional and need.get("greedy") == "false":
                continue  # used if it is there, but not installed for this
            unit.needs.append(Need(need.get("namespace") or "", need.get("name"), need.get("range") or "0.0.0", optional, _text(need, "filter")))
    for need in node.findall("requires/requiredProperties"):
        space = need.get("namespace") or ""
        m = re.search(rf"\({re.escape(space)}=([^()*]+)\)", need.get("match") or "")
        if m and space not in ("osgi.ee", "osgi.service") and need.get("greedy") != "false" and need.get("optional") != "true":
            unit.needs.append(Need(space, m[1], "0.0.0", True, _text(need, "filter")))
    files = [(a.get("classifier") or "", a.get("id") or "", a.get("version") or "") for a in node.findall("artifacts/artifact")]
    unit.artifact = files[0] if files else None
    texts = [t for entry in node.findall("licenses/license") for t in (entry.get("uri") or "", entry.text or "")]
    unit.license = _license(given.get(f"df_LT.{re.sub('^(?:%25|%)', '', t.strip())}", t) if t.strip().startswith("%") else t for t in texts)
    return unit


class Repositories:
    """Reads p2 repositories, each once."""

    def __init__(self, http: RegistryClient, is_public: Callable[[str], bool]) -> None:
        self._http = http
        self._is_public = is_public
        self._read: dict[str, list[Unit] | None] = {}

    def units(self, address: str) -> list[Unit] | None:
        """What is in the repository at ``address`` and those it is made of; ``None`` when it cannot be read."""
        address = re.sub(r"^http://(?=(?:download|archive)\.eclipse\.org/)", "https://", address.strip()).rstrip("/") + "/"
        if address not in self._read:
            self._read[address] = None
            if address.startswith("https://") and self._is_public(address) and len(self._read) <= _MAX_REPOSITORIES:
                self._read[address] = self._load(address)
        return self._read[address]

    def _get(self, url: str) -> tuple[bytes, str] | None:
        """The file, and where it was in the end: old releases are moved to the archive."""
        for _ in range(3):
            answer = self._http.fetch(url, raw=_MAX_INDEX)
            if answer.moved is None:
                return (answer.value, url) if isinstance(answer.value, bytes) else None
            url = re.sub(r"^http:", "https:", urljoin(url, answer.moved))
            if not self._is_public(url):
                return None
        return None

    def _load(self, address: str) -> list[Unit] | None:
        index = self._get(address + "p2.index")
        order = re.search(rb"metadata\.repository\.factory\.order\s*=\s*([^\r\n]+)", index[0]) if index else None
        names = [n.strip() for n in order[1].decode("ascii", "replace").split(",") if n.strip() != "!"] if order else []
        if index:
            address = index[1].removesuffix("p2.index")
        tried = []
        for name in names:  # named without saying how it is packed
            tried += [name] if name.endswith(".xz") else [name.removesuffix(".xml") + ".jar", name]
        for name in tried or ["compositeContent.jar", "content.jar", "compositeContent.xml", "content.xml", "content.xml.xz"]:
            if not re.fullmatch(r"[\w.]+", name):
                continue
            got = self._get(address + name)
            xml = _unpack(got[0], name) if got else None
            if got is None or xml is None:
                continue
            address = got[1].removesuffix(name)
            if not name.startswith("composite"):
                return [_unit(node, address) for node in _nodes(xml, "unit")]
            found: list[Unit] = []
            for child in [node.get("location") or "" for node in _nodes(xml, "child")]:
                found += self.units(urljoin(address, child)) or []
            return found
        return None

    def digests(self, address: str, wanted: set[tuple[str, str, str]]) -> dict[tuple[str, str, str], str]:
        """The SHA-256 of the files ``wanted`` of a repository, by classifier, id and version."""
        for name in ("artifacts.xml.xz", "artifacts.jar"):
            got = self._get(address + name)
            xml = _unpack(got[0], name) if got else None
            if xml is None:
                continue
            found = {}
            for node in _nodes(xml, "artifact"):
                key = (node.get("classifier") or "", node.get("id") or "", node.get("version") or "")
                given = {p.get("name"): p.get("value") or "" for p in node.findall("properties/property")}
                digest = given.get("download.checksum.sha-256", "")
                if key in wanted and not given.get("format") and re.fullmatch(r"[0-9a-f]{64}", digest):
                    found[key] = digest
            return found
        return {}


# ------------------------------------------------------------------ choosing


class _Pool:
    """The units there are, by what they provide."""

    def __init__(self, units: Iterable[Unit]) -> None:
        self.by: dict[tuple[str, str], list[tuple[str, Unit]]] = {}
        seen: set[tuple[str, str]] = set()
        for unit in units:
            if (unit.id, unit.version) in seen:
                continue
            seen.add((unit.id, unit.version))
            for space, name, version in unit.provides:
                self.by.setdefault((space, name), []).append((version, unit))

    def fitting(self, need: Need) -> list[tuple[str, Unit]]:
        return [(v, u) for v, u in self.by.get((need.space, need.name), []) if _fits(v, need.range)]


def _is_java(unit: Unit) -> bool:
    return unit.id.startswith(("a.jre", "config.a.jre"))


class _Resolution:
    """What a set of needs comes to."""

    def __init__(self, project: EclipseProject, preferred: _Pool | None, pool: _Pool) -> None:
        self._project = project
        self._pools = [p for p in (preferred, pool) if p is not None]
        self._facts = [
            {"osgi.os": o, "osgi.ws": w, "osgi.arch": a, "org.eclipse.update.install.features": "true"} for o, w, a in project.platforms
        ]
        self.chosen: dict[tuple[str, str], Unit] = {}
        self.edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        self.direct: list[tuple[str, str]] = []
        self.missing: dict[tuple[str, str], Need] = {}
        #: Those only what is optional asks for.
        self.optional: set[tuple[str, str]] = set()
        self._provided: dict[tuple[str, str], list[tuple[str, Unit]]] = {}

    def applies(self, need: Need) -> bool:
        if not need.filter:
            return True
        if self._facts:
            return any(_holds(need.filter, f) for f in self._facts)
        platforms = re.findall(r"\((osgi\.(?:os|ws|arch))=([^()]+)\)", need.filter)
        return _holds(need.filter, {**dict(platforms), "org.eclipse.update.install.features": "true"})

    def _find(self, need: Need) -> Unit | None:
        """A unit already chosen, else the newest that fits."""
        have = [(v, u) for v, u in self._provided.get((need.space, need.name), []) if _fits(v, need.range)]
        if have:
            return max(have, key=lambda x: _version(x[0]))[1]
        for pool in self._pools:
            if found := pool.fitting(need):
                java = [x for x in found if _is_java(x[1])]
                if java and need.space == _PACKAGE:
                    return java[0][1]
                # The package's own bundle before one that repackages it: the most of its name in common.
                return max(found, key=lambda x: (_version(x[0]), len(os.path.commonprefix([x[1].id, need.name])), _version(x[1].version), x[1].id))[1]
        return None

    def add(self, needs: Iterable[Need]) -> None:
        """Choose units for ``needs`` of the project, and for what those need. Packages come last, when most bundles are known."""
        own, exports = self._project.own, self._project.exports
        bundles: deque[tuple[tuple[str, str] | None, Need, bool]] = deque()
        packages: deque[tuple[tuple[str, str] | None, Need, bool]] = deque()

        def later(source: tuple[str, str] | None, wanted: Iterable[Need], optional: bool) -> None:
            for n in wanted:
                (bundles if n.space in (_BUNDLE, _UNIT) else packages).append((source, n, optional or n.optional and source is None))

        later(None, needs, False)
        while bundles or packages:
            source, need, optional = bundles.popleft() if bundles else packages.popleft()
            if not need.name or need.name in own or need.space == _PACKAGE and (need.name in exports or need.name.startswith("java.")):
                continue
            if need.name == "system.bundle":
                need = need._replace(name="org.eclipse.osgi")
            if not self.applies(need):
                continue
            unit = self._find(need)
            if unit is None:
                if source is None and need.space in (_BUNDLE, _UNIT):
                    self.missing.setdefault((need.space, need.name), need)
                continue
            if _is_java(unit):
                continue
            key = (unit.id, unit.version)
            if source is None:
                if key not in self.direct:
                    self.direct.append(key)
            elif key != source and key not in self.edges[source]:
                self.edges[source].append(key)
            if key not in self.chosen or key in self.optional and not optional:
                again = key in self.chosen
                self.chosen[key] = unit
                (self.optional.add if optional else self.optional.discard)(key)
                self.edges.setdefault(key, [])
                if not again:
                    for space, name, version in unit.provides:
                        self._provided.setdefault((space, name), []).append((version, unit))
                later(key, unit.needs, optional)


def _tokens(text: str) -> set[str]:
    return set(re.split(r"[._-]+", text.lower()))


def _maven_for(name: str, project: EclipseProject) -> tuple[str, str, str, bool] | None:
    """The Maven artifact of the target definition that is the bundle ``name``: p2 gives those names of its own."""
    for entry in project.maven:
        group, artifact = entry[:2]
        if name in (f"wrapped.{group}.{artifact}", f"{group}.{artifact}", artifact):
            return entry
    fitting = [e for e in project.maven if _tokens(e[1]) <= _tokens(name)]
    return max(fitting, key=lambda e: len(_tokens(e[1])), default=None)


def _latest(as_of: datetime | None) -> str:
    """The newest Eclipse release then: they come in the second week of each quarter's last month."""
    if as_of is None or as_of >= datetime.now(UTC):
        return _RELEASES + "latest/"
    year, month = as_of.year, as_of.month - as_of.month % 3
    if as_of.month % 3 == 0 and as_of.day < 15:
        month -= 3
    return f"{_RELEASES}{year if month else year - 1}-{month or 12:02d}/"


# ------------------------------------------------------------------ the listings


def declared(project: EclipseProject, *, include_dev: bool = False) -> Listing:
    """What the project names, without asking anyone what comes with it."""
    found = Listing("Eclipse", project.path)
    asked = {(n, i) for place in project.locations for n, i in place.units}
    for needs, development in ((project.needs, False), (project.test_needs, True)):
        for need in needs:
            if need.space in (_BUNDLE, _UNIT) and need.name and need.name not in project.own and (include_dev or not development):
                if not (need.space == _BUNDLE and _maven_for(need.name, project)):
                    _missing(found, need, project, development)
    for name, version in sorted(asked):
        if name not in project.own and version != "0.0.0":
            _add(found, name, version, None, optional=True)
    _add_maven(found, project, include_dev=include_dev)
    return found.finish()


def _add(found: Listing, name: str, version: str | None, repository: str | None, **more: Any) -> Component | None:
    qualifiers = {"classifier": "org.eclipse.update.feature" if name.endswith(_FEATURE) else "osgi.bundle"}
    if repository:
        qualifiers["location"] = repository
    return found.package("p2", name.removesuffix(_FEATURE), version, qualifiers=qualifiers, **more)


def _missing(found: Listing, need: Need, project: EclipseProject, development: bool, unread: str | None = None) -> None:
    exact = re.fullmatch(r"\[([^,\]]+),\1\]", need.range)
    component = _add(found, need.name, exact[1] if exact else None, unread, wanted=need.range if need.range != "0.0.0" else "*",
                     optional=need.optional, direct=True)  # fmt: skip
    if component is not None and development:
        component.scope = "excluded"


def _add_maven(found: Listing, project: EclipseProject, *, include_dev: bool) -> None:
    """The Maven artifacts of the target definition, by who needs them."""
    shipped, tested = project.users()
    for entry in project.maven:
        if entry in tested and not include_dev:
            continue
        component = found.package("maven", f"{entry[0]}/{entry[1]}", entry[2], optional=entry not in shipped, direct=True)
        if component is not None and entry in tested:
            component.scope = "excluded"


def resolve_eclipse(
    project: EclipseProject,
    http: RegistryClient,
    is_public: Callable[[str], bool],
    *,
    as_of: datetime | None = None,
    include_dev: bool = False,
) -> Listing:
    """Everything the project needs, from the repositories it names."""
    repositories = Repositories(http, is_public)
    unread: list[str] = []
    everything: list[Unit] = []
    asked: list[Unit] = []
    preferred: dict[tuple[str, str], Unit] = {}
    for place in project.locations:
        units: list[Unit] = []
        for address in place.repositories:
            got = repositories.units(address)
            if got is None:
                unread.append(address)
            units += got or []
        everything += units
        if place.units:
            pool = _Pool(units)
            there = _Resolution(project, None, pool)
            for name, version in place.units:
                need = Need(_UNIT, name, _exact(version))
                if unit := there._find(need):
                    asked.append(unit)
            there.add(Need(_UNIT, u.id, f"[{u.version},{u.version}]") for u in asked)
            preferred.update(there.chosen)
    guessed = not everything
    if guessed:
        everything = repositories.units(_latest(as_of)) or []
    if not everything:
        return declared(project, include_dev=include_dev)
    pool = _Pool(everything)
    resolution = _Resolution(project, _Pool(preferred.values()) if preferred else None, pool)
    named = {n for n in (*project.needs, *project.test_needs) if n.space == _BUNDLE and _maven_for(n.name, project)}
    named |= {n for n in project.needs if n.name in project.brought}
    resolution.add(n for n in project.needs if n not in named)
    shipped, missing = set(resolution.chosen), dict(resolution.missing)
    resolution.add(n for n in project.test_needs if n not in named)

    found = Listing("Eclipse", project.path)
    licenses = _licenses(everything)
    refs: dict[tuple[str, str], str] = {}
    ranges = {n.name: n.range for n in (*project.test_needs, *project.needs)}
    files: dict[str, dict[tuple[str, str, str], Component]] = {}

    def add(key: tuple[str, str], unit: Unit, *, optional: bool, development: bool) -> None:
        if unit.id.endswith((".feature.jar", ".source")) or unit.artifact is None and not unit.id.endswith(_FEATURE):
            return  # a feature's own file, sources, or settings alone
        direct = key in resolution.direct or key not in resolution.chosen
        if unit.maven:
            component = found.package("maven", "/".join(unit.maven[:2]), unit.maven[2], optional=optional, direct=direct, key=str(key))
            found.published.add(component.purl if component is not None else None)
        else:
            component = _add(found, unit.id, unit.version, unit.repository, optional=optional, direct=direct, key=str(key),
                             licenses=[text] if (text := unit.license or licenses.get(unit.id)) else None)  # fmt: skip
            if component is not None and unit.artifact:
                files.setdefault(unit.repository, {})[unit.artifact] = component
        if component is None:
            return
        if not unit.maven:
            fill_supplier(component, unit.provider, SOURCE_REGISTRY)
        if development:
            component.scope = "excluded"
        if guessed:
            component.properties[RANGE] = ranges.get(unit.id, "*")
        refs[key] = str(key)

    for key, unit in resolution.chosen.items():
        if key in shipped or include_dev:
            add(key, unit, optional=key in resolution.optional, development=key not in shipped)
    for unit in asked:  # what the target definition has for the build alone
        if (unit.id, unit.version) not in resolution.chosen and unit.id not in project.own:
            add((unit.id, unit.version), unit, optional=True, development=False)
    for source, targets in resolution.edges.items():
        for target in targets:
            if source in refs and target in refs:
                found.link(refs[source], refs[target])
    elsewhere = unread[0] if len(set(unread)) == 1 else None
    for key, need in resolution.missing.items():
        if key in missing or include_dev:
            _missing(found, need, project, key not in missing, elsewhere)
    _add_maven(found, project, include_dev=include_dev)
    for address, wanted in files.items():
        for file, digest in repositories.digests(address, set(wanted)).items():
            wanted[file].hashes = [Hash(alg="SHA-256", content=digest)]
    return found.finish()


def _licenses(units: Iterable[Unit]) -> dict[str, str]:
    """The licence of the feature a bundle is in, for bundles that do not show one."""
    found: dict[str, str] = {}
    for unit in units:
        if unit.license and unit.id.endswith(_FEATURE):
            for need in unit.needs:
                found.setdefault(need.name, unit.license)
    return found
