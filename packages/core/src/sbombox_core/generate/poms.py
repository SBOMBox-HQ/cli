"""Maven POMs as Maven reads them: parents, properties, managed versions and imported BOMs.

:class:`PomReader` finds a POM in the project, in the local Maven repository,
or, for packages that may be looked up, in Maven Central (``dl.google.com`` for
Google's Android groups). Nothing of the project is run.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import is_range, maven_order
from sbombox_core.generate.ranges import newest as newest_of

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import Answer, RegistryClient

__all__ = ["Dependency", "Pom", "PomReader", "pom_text"]

_MAX_PARENTS = 30
_MAX_IMPORTS = 200
_MAX_REPOSITORIES = 5
_PROPERTY = re.compile(r"\$\{([^${}]+)\}")
_SAFE = re.compile(r"[\w.+-]+")
#: Maven's own names for artifact types that are jars with a classifier.
_JAR_TYPES = {"test-jar": "tests", "ejb-client": "client", "java-source": "sources", "javadoc": "javadoc"}

_NOT_READ = {"build", "reporting", "developers", "contributors", "mailingLists", "description"}

Key = tuple[str, str]
#: Group, artifact, type and classifier: what Maven keeps one version of.
ManagedKey = tuple[str, str, str, str]


@dataclass(frozen=True)
class Dependency:
    group: str
    name: str
    version: str | None = None
    scope: str | None = None
    optional: bool = False
    type: str = "jar"
    classifier: str = ""
    #: ``(group, artifact)`` left out below this dependency; ``*`` for any.
    exclusions: frozenset[Key] = frozenset()

    @property
    def key(self) -> Key:
        return self.group, self.name

    @property
    def managed_key(self) -> ManagedKey:
        return self.group, self.name, self.type, self.classifier


@dataclass
class Pom:
    """A POM with its parents merged, properties filled in and BOMs imported."""

    group: str
    name: str
    version: str
    packaging: str = "jar"
    dependencies: list[Dependency] = field(default_factory=list)
    managed: dict[ManagedKey, Dependency] = field(default_factory=dict)
    properties: dict[str, str] = field(default_factory=dict)
    #: Lowest versions a Gradle platform asks for, of packages that are used anyway.
    constraints: dict[Key, str] = field(default_factory=dict)
    #: The BOM it inherits from, as every Jackson module does.
    bom: tuple[str, str, str] | None = None
    #: What the build puts in the place of a package, wherever it is asked for; ``None`` leaves it out.
    replaced: dict[Key, Dependency | None] = field(default_factory=dict)
    #: Another artifact that has taken this one's place.
    relocated: tuple[str, str, str] | None = None
    #: What only a Gradle module's tests and annotation processors need.
    development: list[Dependency] = field(default_factory=list)


class PomReader:
    """Reads POMs, each once; safe to use from several threads.

    ``installed`` reads the copy on this machine. ``may_ask`` says whether a package may be looked up; without a
    ``client`` nothing is. ``repositories`` are the project's other public
    repositories, asked for what Maven Central does not have, unless
    ``central_only`` says that such a package may be private.

    A version range means the newest release in it: of those the project's
    build has ``downloaded`` to this machine, else of all that were published
    by ``as_of``, or until now.
    """

    def __init__(
        self,
        *,
        client: RegistryClient | None = None,
        cache: LookupCache | None = None,
        may_ask: Callable[[str, str, str], bool] = lambda *_: True,
        central_only: Callable[[str, str], bool] = lambda *_: False,
        installed: Callable[[str, str, str], str | None] | None = None,
        repositories: Sequence[str] = (),
        as_of: datetime | None = None,
        downloaded: Callable[[str, str], list[str]] = lambda *_: [],
    ) -> None:
        self.local: dict[Key, Path] = {}
        self._own_files: set[Path] = set()
        self._files: dict[Path, Any] = {}
        #: What was fetched, by URL, so that looking up licences need not ask again.
        self.answers: dict[str, Answer] = {}
        self._client = client
        self._cache = cache
        self._may_ask = may_ask
        self._central_only = central_only
        self._installed = installed
        self._repositories = [r.rstrip("/") for r in repositories[:_MAX_REPOSITORIES]]
        self._locks: dict[Any, threading.Lock] = {}
        self._guard = threading.Lock()
        self._raw: dict[tuple[str, str, str], Any] = {}
        self._poms: dict[tuple[str, str, str], Pom | None] = {}
        self._published: dict[Key, list[str]] = {}
        self._folders: dict[Key, str] = {}
        self._as_of = as_of
        self._downloaded = downloaded
        #: The range a version was picked from.
        self.picked: dict[tuple[str, str, str], str] = {}

    def pom(self, group: str, name: str, version: str) -> Pom | None:
        """The effective POM of a package, or ``None`` when it cannot be read."""
        if is_range(version):  # of a BOM
            version = self.newest([version], (group, name), maven_order) or version
        key = (group, name, version)
        with self._lock(("pom", key)):
            if key not in self._poms:
                self._poms[key] = None  # what a POM that imports itself finds
                root = self.raw(*key)
                self._poms[key] = self.effective(root, None) if root is not None else None
            return self._poms[key]

    def add_own(self, group: str, name: str, path: Path) -> None:
        """One of the project's own modules, which is never looked up."""
        self.local[group, name] = path
        self._own_files.add(path.resolve())

    def _parsed(self, path: Path) -> Any:
        if path not in self._files:
            self._files[path] = _parse(_read_text(path, MAX_MANIFEST_BYTES))
        return self._files[path]

    def file(self, path: Path) -> Pom | None:
        """The effective POM of one of the project's own files."""
        root = self._parsed(path.resolve())
        return self.effective(root, path) if root is not None else None

    def _lock(self, key: Any) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(key, threading.Lock())

    # ------------------------------------------------------------ fetching

    def raw(self, group: str, name: str, version: str) -> Any:
        key = (group, name, version)
        with self._lock(("raw", key)):
            if key not in self._raw:
                self._raw[key] = _parse(self._find(*key))
            return self._raw[key]

    def _find(self, group: str, name: str, version: str) -> str | None:
        if (group, name) in self.local:
            return _read_text(self.local[group, name], MAX_MANIFEST_BYTES)
        if not all(_SAFE.fullmatch(p) and ".." not in p for p in (group, name, version)):
            return None
        if self._installed is not None and (found := self._installed(group, name, version)):
            return found
        if self._client is None or not self._may_ask(group, name, version):
            return None
        from sbombox_core.enrich.registries import _maven_base

        key = f"maven-pom//{group}:{name}@{version}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is not None and isinstance(kept.get("pom"), str):
            return str(kept["pom"])
        base = _maven_base(group, name, version) or ""
        path = "/".join((*group.split("."), name, version, f"{name}-{version}.pom"))
        text = None
        others = [] if self._central_only(group, name) else self._repositories
        for url in (f"{base}.pom", *(f"{r}/{path}" for r in others)):
            answer = self._client.fetch(url, accept_json=False)
            if answer.final:
                self.answers[url] = answer
            if isinstance(text := answer.value, str):
                break
        if not isinstance(text, str):
            return None
        if self._cache is not None and (kept_text := pom_text(text)):
            self._cache.put(key, {"pom": kept_text})
        return text

    def newest(self, ranges: Sequence[str], key: Key, order: Any) -> str | None:
        """The version a build takes for a package asked for in ``ranges``."""
        found = newest_of(ranges, self._downloaded(*key), order) if self._as_of is None else None
        found = found or newest_of(ranges, self.published(*key), order, lambda v: self._released(*key, v))
        if found:
            self.picked[(*key, found)] = " ".join(dict.fromkeys(ranges))
        return found

    def _released(self, group: str, name: str, version: str) -> bool:
        """Whether a version was there on the day asked about. Repositories keep the date of every file."""
        if self._as_of is None or self._client is None or (folder := self._folders.get((group, name))) is None:
            return True
        answer = self._client.fetch(f"{folder}/{version}/{name}-{version}.pom", accept_json=False)
        return answer.modified is None or answer.modified <= self._as_of

    def published(self, group: str, name: str) -> list[str]:
        """The versions of a package there are, to pick from when a range is asked for."""
        with self._lock(("published", group, name)):
            if (group, name) not in self._published:
                self._published[group, name] = self._find_published(group, name)
            return self._published[group, name]

    def _find_published(self, group: str, name: str) -> list[str]:
        if self._client is None or (group, name) in self.local or not self._may_ask(group, name, ""):
            return []
        if not all(_SAFE.fullmatch(p) and ".." not in p for p in (group, name)):
            return []
        from sbombox_core.enrich.registries import _maven_base

        base = (_maven_base(group, name, "_") or "").rsplit("/", 2)[0]
        path = "/".join((*group.split("."), name))
        others = [] if self._central_only(group, name) else self._repositories
        for folder in (base, *(f"{r}/{path}" for r in others)):
            text = self._client.fetch(f"{folder}/maven-metadata.xml", accept_json=False).value
            root = _parse(text, "metadata") if isinstance(text, str) else None
            versions = (
                [n.text.strip() for n in root.iterfind("versioning/versions/version") if n.text]
                if root is not None
                else []
            )  # noqa: E501
            if versions := [v for v in versions if _SAFE.fullmatch(v) and ".." not in v]:
                self._folders[group, name] = folder
                return versions
        return []

    # ------------------------------------------------------------- merging

    def effective(self, root: Any, path: Path | None) -> Pom | None:
        """``root`` with everything it inherits, following Maven's order: the nearest wins."""
        lineage = [root]
        while len(lineage) < _MAX_PARENTS:
            parent = lineage[-1].find("parent")
            if parent is None:
                break
            found, path = self._parent(parent, path)
            if found is None or any(found is seen for seen in lineage):
                break
            lineage.append(found)

        properties: dict[str, str] = {}
        for node in reversed(lineage):
            for block in (node.find("properties"), *(p.find("properties") for p in _active_profiles(node))):
                for item in block if block is not None else ():
                    if isinstance(item.tag, str):
                        properties[item.tag] = (item.text or "").strip()
        parent = root.find("parent")

        def own(tag: str) -> str | None:
            return _child(root, tag) or (_child(parent, tag) if parent is not None else None)

        group, version = own("groupId"), own("version")
        name = _child(root, "artifactId")
        for tag, value in (("groupId", group), ("version", version), ("artifactId", name)):
            if value:
                properties.setdefault(f"project.{tag}", value)
                properties.setdefault(f"pom.{tag}", value)
        for tag in ("groupId", "version") if parent is not None else ():
            if value := _child(parent, tag):
                properties.setdefault(f"project.parent.{tag}", value)
        fill = _Filler(properties)
        group, version = fill(group), fill(version)
        if not group or not name or not version:
            return None
        properties["project.version"], properties["project.groupId"] = version, group

        pom = Pom(
            group=group, name=name, version=version, packaging=_child(root, "packaging") or "jar", properties=properties
        )
        for node in lineage[1:]:
            of = tuple(_child(node, t) or _child(node.find("parent"), t) for t in ("groupId", "artifactId", "version"))
            if all(of) and str(of[1]).endswith("-bom") and group.startswith(str(of[0])):
                pom.bom = of  # type: ignore[assignment]
                break
        dependencies: dict[ManagedKey, Dependency] = {}
        imports: list[Dependency] = []
        for node in lineage:
            for block in (node, *_active_profiles(node)):
                for item in block.iterfind("dependencies/dependency"):
                    if found := _dependency(item, fill):
                        dependencies.setdefault(found.managed_key, found)
                for item in block.iterfind("dependencyManagement/dependencies/dependency"):
                    if found := _dependency(item, fill):
                        if found.scope == "import" and found.type == "pom":
                            imports.append(found)
                        else:
                            pom.managed.setdefault(found.managed_key, found)
        for bom in imports[:_MAX_IMPORTS]:
            other = self.pom(bom.group, bom.name, bom.version) if bom.version else None
            for key, entry in other.managed.items() if other is not None else ():
                pom.managed.setdefault(key, entry)
        pom.dependencies = [_manage(d, pom.managed.get(d.managed_key)) for d in dependencies.values()]
        moved = root.find("distributionManagement/relocation")
        if moved is not None:
            target = tuple(
                fill(_child(moved, t)) or v for t, v in (("groupId", group), ("artifactId", name), ("version", version))
            )
            pom.relocated = target if target != (group, name, version) else None  # type: ignore[assignment]
        return pom

    def _parent(self, parent: Any, path: Path | None) -> tuple[Any, Path | None]:
        group, name, version = (_child(parent, t) for t in ("groupId", "artifactId", "version"))
        if not group or not name or not version:
            return None, None
        if path is not None:
            relative = _child(parent, "relativePath") or "../pom.xml"
            near = path.parent / relative
            near = near / "pom.xml" if near.is_dir() else near
            if (near := near.resolve()) in self._own_files:
                root = self._parsed(near)
                if root is not None and _child(root, "artifactId") == name:
                    return root, near
        if is_range(version):
            version = self.newest([version], (group, name), maven_order) or version
        return self.raw(group, name, version), self.local.get((group, name))


def _manage(dependency: Dependency, managed: Dependency | None) -> Dependency:
    """A dependency with what its POM leaves out taken from the managed entry."""
    if managed is None:
        return dependency
    return replace(
        dependency,
        version=dependency.version or managed.version,
        scope=dependency.scope or managed.scope,
        exclusions=dependency.exclusions or managed.exclusions,  # Maven does not add one to the other here
    )


class _Filler:
    """Fills in ``${name}``; a value with one that is not known becomes ``None``."""

    def __init__(self, properties: dict[str, str]) -> None:
        self._properties = properties

    def __call__(self, value: str | None) -> str | None:
        for _ in range(20):
            if not value or "${" not in value:
                return value or None
            filled = _PROPERTY.sub(lambda m: self._properties.get(m[1].strip(), m[0]), value)
            if filled == value or len(filled) > 1000:
                return None
            value = filled
        return None


def _dependency(node: Any, fill: _Filler) -> Dependency | None:
    group, name = fill(_child(node, "groupId")), fill(_child(node, "artifactId"))
    if not group or not name:
        return None
    kind = fill(_child(node, "type")) or "jar"
    return Dependency(
        group=group,
        name=name,
        version=_pinned(fill(_child(node, "version"))),
        scope=fill(_child(node, "scope")),
        optional=fill(_child(node, "optional")) == "true",
        type="jar" if kind in _JAR_TYPES or kind in ("bundle", "maven-plugin", "ejb") else kind,
        classifier=fill(_child(node, "classifier")) or _JAR_TYPES.get(kind, ""),
        exclusions=frozenset(
            (_child(e, "groupId") or "*", _child(e, "artifactId") or "*") for e in node.iterfind("exclusions/exclusion")
        ),
    )


def _pinned(version: str | None) -> str | None:
    """``[1.2]`` is 1.2. Another range stays one: see :mod:`sbombox_core.generate.ranges`."""
    exact = re.fullmatch(r"\[([^,\[\]()]+)\]", version or "")
    return exact[1].strip() if exact else version


def _active_profiles(node: Any) -> list[Any]:
    """The profiles used when nobody asks for one. Those that depend on the machine are left out."""
    return [p for p in node.iterfind("profiles/profile") if _child(p.find("activation"), "activeByDefault") == "true"]


def _child(node: Any, tag: str) -> str | None:
    found = node.find(tag) if node is not None else None
    return found.text.strip() if found is not None and found.text and found.text.strip() else None


def _parse(text: str | None, expected: str = "project") -> Any:
    """The document's root with namespaces dropped, or ``None``."""
    if not text:
        return None
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False, recover=False)
    try:
        root = etree.fromstring(text.encode(), parser)
    except (etree.XMLSyntaxError, ValueError):
        return None
    for node in root.iter():
        if isinstance(node.tag, str) and "}" in node.tag:
            node.tag = node.tag.rpartition("}")[2]
    return root if root.tag == expected else None


def pom_text(text: str) -> str | None:
    """A POM without what resolving never reads, so more of them fit in the cache."""
    from lxml import etree

    root = _parse(text)
    if root is None:
        return None
    for node in list(root.iter()):
        parent = node.getparent()
        if parent is not None and (not isinstance(node.tag, str) or node.tag in _NOT_READ):
            parent.remove(node)
        else:
            node.text, node.tail = (node.text or "").strip() or None, None
    return str(etree.tostring(root, encoding="unicode"))
