"""Maven POMs as Maven reads them: parents, properties, managed versions and imported BOMs.

:class:`PomReader` finds a POM in the project, in the local Maven repository,
or, for packages that may be looked up, in Maven Central (``dl.google.com`` first
for Google's own groups). Nothing of the project is run.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from xml.sax.saxutils import escape as xml_escape

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import admits, gradle_order, is_range, maven_order
from sbombox_core.generate.ranges import newest as newest_of
from sbombox_core.util.substitute import substitute

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import Answer, RegistryClient

__all__ = ["Dependency", "Pom", "PomReader", "pom_text"]

_MAX_PARENTS = 30
_MAX_IMPORTS = 1000
_MAX_REPOSITORIES = 5
_TOKEN = re.compile(r"@([\w.-]+)@")
_PROPERTY = re.compile(r"\$\{([^${}]+)\}")
_SAFE = re.compile(r"[\w.+-]+")
#: Maven's own names for artifact types that are jars with a classifier.
_JAR_TYPES = {"test-jar": "tests", "ejb-client": "client", "java-source": "sources", "javadoc": "javadoc"}

#: What Gradle writes in the POM of a package that also has its own file, ``.module``.
_GRADLE_MARK = "published-with-gradle-metadata"
#: The kinds of Java that a Kotlin package can have a part for, by the ending of its name.
_PARTS = {"jvm": "-jvm", "androidJvm": "-android"}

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
    #: What Gradle's ``force`` says to use of a package, whatever is asked for.
    forced: dict[Key, str] = field(default_factory=dict)
    #: The BOM it inherits from, as every Jackson module does.
    bom: tuple[str, str, str] | None = None
    #: What the build puts in the place of a package, wherever it is asked for; ``None`` leaves it out.
    replaced: dict[Key, Dependency | None] = field(default_factory=dict)
    #: Another artifact that has taken this one's place.
    relocated: tuple[str, str, str] | None = None
    #: What only a Gradle module's tests and annotation processors need.
    development: list[Dependency] = field(default_factory=list)
    #: The versions that count for those.
    managed_in_tests: dict[ManagedKey, Dependency] = field(default_factory=dict)
    #: The kinds of Java that a Gradle module is built for: ``jvm``, ``androidJvm``.
    platforms: tuple[str, ...] = ()
    #: Whether Gradle published it, with a ``.module`` file that may say more.
    of_gradle: bool = False


class PomReader:
    """Reads POMs, each once; safe to use from several threads.

    ``installed`` reads the copy on this machine, and ``module`` and ``told_catalog`` those of a package's other files. ``may_ask`` says whether a package may be looked up; without a
    ``client`` nothing is. ``repositories`` are the project's other public
    repositories, asked for what Maven Central does not have, unless
    ``central_only`` says that such a package may be private.

    A version range means the newest release in it: of those the project's
    build has ``downloaded`` to this machine, else of all that were published
    by ``as_of``, or until now.

    ``in_public`` is told what the POMs on Maven Central name. That can make a
    package one that may be looked up after all: see :meth:`again`. The same goes
    for a repository that the project inherits from a parent, if
    ``may_fetch_from`` says that it is a public one.
    """

    def __init__(
        self,
        *,
        client: RegistryClient | None = None,
        cache: LookupCache | None = None,
        may_ask: Callable[[str, str, str], bool] = lambda *_: True,
        central_only: Callable[[str, str], bool] = lambda *_: False,
        installed: Callable[[str, str, str], str | None] | None = None,
        module: Callable[[str, str, str], Any] = lambda *_: None,
        told_catalog: Callable[[str, str, str], str | None] = lambda *_: None,
        repositories: Sequence[str] = (),
        as_of: datetime | None = None,
        downloaded: Callable[[str, str], list[str]] = lambda *_: [],
        in_public: Callable[[str, str, str | None], None] = lambda *_: None,
        may_fetch_from: Callable[[str], bool] = lambda _: False,
    ) -> None:
        self.local: dict[Key, Path] = {}
        #: What an Ant build fills in for ``@name@`` in its POMs.
        self.tokens: dict[str, str] = {}
        self._own_files: set[Path] = set()
        self._files: dict[Path, Any] = {}
        #: What was fetched, by URL, so that looking up licences need not ask again.
        self.answers: dict[str, Answer] = {}
        self._client = client
        self._cache = cache
        self._may_ask = may_ask
        self._central_only = central_only
        self._installed = installed
        self._module = module
        self._told_catalog = told_catalog
        #: Packages read from a copy on this machine, and those that could not be read at all.
        self.found_here: set[tuple[str, str, str]] = set()
        self.not_found: set[tuple[str, str, str]] = set()
        self._repositories = [r.rstrip("/") for r in repositories[:_MAX_REPOSITORIES]]
        self._locks: dict[Any, threading.Lock] = {}
        self._fetchers = ThreadPoolExecutor(16)
        self._guard = threading.Lock()
        self._raw: dict[tuple[str, str, str], Any] = {}
        self._poms: dict[tuple[str, str, str], Pom | None] = {}
        self._read: dict[int, tuple[Any, list[Any]]] = {}
        #: Which thread reads a POM now, and which POM a thread waits for.
        self._ready = threading.Condition()
        self._readers: dict[tuple[str, str, str], int] = {}
        self._waiting: dict[int, tuple[str, str, str]] = {}
        self._published: dict[Key, list[str]] = {}
        self._folders: dict[Key, str] = {}
        self._as_of = as_of
        self._downloaded = downloaded
        self._in_public = in_public
        self._may_fetch_from = may_fetch_from
        #: The repositories that parents from outside the project name.
        self._inherited: set[str] = set()
        #: The POMs that are on Maven Central, and those that were not to be asked about.
        self._central: set[tuple[str, str, str]] = set()
        self._refused: set[tuple[str, str, str]] = set()
        #: What the ``.module`` file of each package says.
        self._modules_told: dict[tuple[str, str, str], dict[str, Any]] = {}
        #: The range a version was picked from.
        self.picked: dict[tuple[str, str, str], str] = {}

    def pom(self, group: str, name: str, version: str) -> Pom | None:
        """The effective POM of a package, or ``None`` when it cannot be read."""
        if is_range(version):  # of a BOM
            version = self.newest([version], (group, name), maven_order) or version
        key = (group, name, version)
        me = threading.get_ident()
        with self._ready:
            while key not in self._poms and key in self._readers:
                # Another thread reads it. If that waits for this one, or is this one, POMs import each other in a circle.
                other: int | None = self._readers[key]
                while other is not None and other != me:
                    other = self._readers.get(waited) if (waited := self._waiting.get(other)) else None
                if other == me:
                    return None
                self._waiting[me] = key
                self._ready.wait()
                del self._waiting[me]
            if key in self._poms:
                return self._poms[key]
            self._readers[key] = me
        found = None
        try:
            root = self.raw(*key)
            found = self.effective(root, None, public=key in self._central) if root is not None else None
            if found is not None and key in self._central:
                for named in (*found.dependencies, *found.managed.values()):
                    self._in_public(named.group, named.name, named.version)
        finally:
            with self._ready:
                self._poms[key] = found
                del self._readers[key]
                self._ready.notify_all()
        return found

    def again(self) -> bool:
        """Whether something may be asked about now that was not to be before; if so, all has to be read again."""
        allowed = {key for key in self._refused if self._may_ask(*key)}
        if allowed:
            self._refused -= allowed
            self._raw = {key: root for key, root in self._raw.items() if key not in allowed}
        if more := sorted(self._inherited)[: max(0, _MAX_REPOSITORIES - len(self._repositories))]:
            self._repositories += more
            self._raw = {key: root for key, root in self._raw.items() if root is not None}
            self._published = {key: versions for key, versions in self._published.items() if versions}
        self._inherited.clear()
        if allowed or more:
            self._poms.clear()
        return bool(allowed or more)

    def add_own(self, group: str, name: str, path: Path) -> None:
        """One of the project's own modules, which is never looked up."""
        self.local[group, name] = path
        self._own_files.add(path.resolve())

    def _parsed(self, path: Path) -> Any:
        if path not in self._files:
            self._files[path] = _parse(self._own_text(path))
        return self._files[path]

    def _own_text(self, path: Path) -> str | None:
        text = _read_text(path, MAX_MANIFEST_BYTES)
        if text and (self.tokens or path.suffix == ".pom"):  # @asm.version@
            text = substitute(_TOKEN, lambda m: xml_escape(self.tokens.get(m[1], f"${{{m[1]}}}")), text)
        return text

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

    def _name_in_public(self, group: str | None, name: str | None, version: str | None) -> None:
        if group and name and "$" not in f"{group}{name}":
            self._in_public(group, name, version)

    def _fetch(self, group: str, name: str, version: str) -> None:
        """Have a POM and those it inherits from ready before they are needed."""
        for _ in range(_MAX_PARENTS):
            parent = root.find("parent") if (root := self.raw(group, name, version)) is not None else None
            above = [_child(parent, t) for t in ("groupId", "artifactId", "version")] if parent is not None else []
            if not above or not all(above) or is_range(str(above[2])):
                return
            group, name, version = map(str, above)

    def _find(self, group: str, name: str, version: str) -> str | None:
        if (group, name) in self.local:
            return self._own_text(self.local[group, name])
        if not all(_SAFE.fullmatch(p) and ".." not in p for p in (group, name, version)):
            return None
        if self._installed is not None and (found := self._installed(group, name, version)):
            self.found_here.add((group, name, version))
            return found
        if self._client is None:
            self.not_found.add((group, name, version))
            return None
        if not self._may_ask(group, name, version):
            self._refused.add((group, name, version))
            return None
        key = f"maven-pom-2//{group}:{name}@{version}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is not None and isinstance(kept.get("pom"), str) and isinstance(kept.get("central"), bool):  # older ones do not say
            if kept["central"]:
                self._central.add((group, name, version))
            return str(kept["pom"])
        text = None
        first, others = self._addresses(group, name, version)
        moving = version.endswith("-SNAPSHOT")  # never on Maven Central, and another one tomorrow
        repositories = [] if self._central_only(group, name) else self._repositories
        urls = (u for r in repositories if (u := self._latest_build(r, group, name, version))) if moving else (f"{a}.pom" for a in (*first, *others))
        for url in urls:
            answer = self._client.fetch(url, accept_json=False)
            if answer.moved and self._may_fetch_from(answer.moved):  # a repository that has another address now
                answer = self._client.fetch(answer.moved, accept_json=False)
            if answer.final:
                self.answers[url] = answer
            if isinstance(text := answer.value, str):
                break
        if not isinstance(text, str):
            return None
        central = url.removesuffix(".pom") in first
        if central:
            self._central.add((group, name, version))
        if self._cache is not None and not moving and (kept_text := pom_text(text)):
            self._cache.put(key, {"pom": kept_text, "central": central})
        return text

    def _addresses(self, group: str, name: str, version: str) -> tuple[list[str], list[str]]:
        """Where a release's files can be, without the ending: in the public repositories, and in the project's others."""
        from sbombox_core.enrich.registries import maven_addresses

        path = "/".join((*group.split("."), name, version, f"{name}-{version}"))
        others = [] if self._central_only(group, name) else [f"{r}/{path}" for r in self._repositories]
        return maven_addresses(group, name, version), others

    def for_gradle(self, pom: Pom, platforms: Sequence[str]) -> Pom:
        """The POM as Gradle sees the package. Of a Kotlin one for several platforms, the part for Java has the code.

        Gradle finds that part in the ``.module`` file. Many publishers name it in the POM too, for Maven; the others do not.
        """
        if not platforms or not pom.of_gradle:
            return pom
        pom = self._as_told(pom, platforms)
        if pom.group == "org.jetbrains.kotlin":
            return pom
        pom = replace(pom, dependencies=[self._whole(pom, d) for d in pom.dependencies])
        if pom.name.endswith(tuple(_PARTS.values())):
            return pom
        if not any(d.group == "org.jetbrains.kotlin" for d in pom.dependencies):
            return pom
        inside = {of for of, ending in _PARTS.items() if any(d.key == (pom.group, pom.name + ending) for d in pom.dependencies)}
        if inside and inside.issuperset(platforms):  # Maven has no use for the one for Android, so a POM names that for Java
            return pom
        key = (pom.group, pom.name, pom.version)
        known = self._parts_known(*key)
        wanted = list(dict.fromkeys(p for of in platforms if (p := known.get(of) or next(iter(known.values()), None))))
        if key in self._central:
            for part in wanted:
                self._in_public(*part)
        read = [self.pom(*part) is not None for part in wanted]
        named = [Dependency(group, name, version, "compile") for group, name, version in wanted]
        # What the package itself names is for all platforms, and each part repeats what it needs of that.
        return replace(pom, dependencies=named if wanted and all(read) else [*named, *pom.dependencies])

    def _as_told(self, pom: Pom, platforms: Sequence[str]) -> Pom:
        """The POM with the versions that the ``.module`` file of a Kotlin package has for Gradle.

        That of ``kotlin-stdlib`` raises ``kotlin-stdlib-jdk8``, and one can ask for a higher version than the POM does.
        """
        kotlin = [d for d in pom.dependencies if d.group == "org.jetbrains.kotlin"]
        if (pom.group, pom.name) != ("org.jetbrains.kotlin", "kotlin-stdlib") and (not kotlin or pom.group == "org.jetbrains.kotlin"):
            return pom
        told = self._told(pom.group, pom.name, pom.version)
        of = next((told["needs"][p] for p in (*platforms, "") if p in told["needs"]), None)
        if not of:
            return pom
        public = (pom.group, pom.name, pom.version) in self._central
        higher: dict[Key, str] = {}
        for group, name, version in of["dependencies"]:
            higher[group, name] = max(version, higher.get((group, name), version), key=gradle_order)
        changed = []
        for d in pom.dependencies:
            version = higher.get(d.key)
            if version and d.version and not is_range(d.version) and gradle_order(version) > gradle_order(d.version):
                d = replace(d, version=version)
                if public:
                    self._in_public(*d.key, version)
            changed.append(d)
        constraints = {(group, name): version for group, name, version in of["constraints"]}
        if public:
            for key, version in constraints.items():
                self._in_public(*key, version)
        return replace(pom, dependencies=changed, constraints={**pom.constraints, **constraints})

    def catalog(self, group: str, name: str, version: str) -> str | None:
        """A version catalog that is published as a package."""
        if here := self._told_catalog(group, name, version):
            return here
        if self._client is None or not self._may_ask(group, name, version) or not all(_SAFE.fullmatch(p) and ".." not in p for p in (group, name, version)):
            return None
        key = f"gradle-catalog//{group}:{name}@{version}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is not None and isinstance(kept.get("toml"), str):
            return str(kept["toml"])
        first, others = self._addresses(group, name, version)
        for address in (*first, *others):
            answer = self._client.fetch(f"{address}.toml", accept_json=False)
            if isinstance(answer.value, str):
                if self._cache is not None:
                    self._cache.put(key, {"toml": answer.value})
                return answer.value
        return None

    def _whole(self, pom: Pom, dependency: Dependency) -> Dependency:
        """What ``pom`` needs, by the name of the whole package: ``okhttp`` for ``okhttp-jvm``.

        Gradle writes the part in the POM, for Maven. It takes the whole one itself, which brings the part, and advisories name that.
        """
        group, name, version = dependency.group, dependency.name, dependency.version
        whole = next((name.removesuffix(e) for e in _PARTS.values() if name.endswith(e)), "")
        if not whole or not version or is_range(version) or group == "org.jetbrains.kotlin" or whole == pom.name and group == pom.group:
            return dependency
        if (pom.group, pom.name, pom.version) in self._central:
            self._in_public(group, whole, version)
        found = self.pom(group, whole, version)
        if found is None or not found.of_gradle:
            return dependency
        if any((d.group, d.name) == (group, name) for d in found.dependencies) or (group, name, version) in self._parts_known(group, whole, version).values():
            return replace(dependency, name=whole)
        return dependency

    def _parts_known(self, group: str, name: str, version: str) -> dict[str, tuple[str, str, str]]:
        return self._told(group, name, version)["parts"]  # type: ignore[no-any-return]

    def _told(self, group: str, name: str, version: str) -> dict[str, Any]:
        """What the ``.module`` file of a package says: its ``parts``, and what it ``needs`` for each kind of Java."""
        key = (group, name, version)
        with self._lock(("module", key)):
            if key not in self._modules_told:
                self._modules_told[key] = self._find_module(*key)
        return self._modules_told[key]

    def _find_module(self, group: str, name: str, version: str) -> dict[str, Any]:
        if isinstance(here := self._module(group, name, version), dict):
            return _module_kept({"parts": _parts_of(here), "needs": _needs_of(here, name)})
        if self._client is None or not self._may_ask(group, name, version) or not all(_SAFE.fullmatch(p) and ".." not in p for p in (group, name, version)):
            return _module_kept(None)
        key = f"gradle-module-3//{group}:{name}@{version}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is not None:
            return _module_kept(kept)
        first, others = self._addresses(group, name, version)
        answers = []
        for address in (*first, *others):
            answers.append(answer := self._client.fetch(f"{address}.module"))
            if isinstance(answer.value, dict):
                found = {"parts": _parts_of(answer.value), "needs": _needs_of(answer.value, name)}
                if self._cache is not None:
                    self._cache.put(key, found)
                return _module_kept(found)
        if self._cache is not None and all(a.final for a in answers):
            self._cache.put(key, {"parts": {}, "needs": {}})
        return _module_kept(None)

    def _latest_build(self, repository: str, group: str, name: str, version: str) -> str | None:
        """The address of the newest build of a ``-SNAPSHOT`` version: ``1.2-20261229.024906-9``."""
        folder = "/".join((repository, *group.split("."), name, version))
        text = self._client.fetch(f"{folder}/maven-metadata.xml", accept_json=False).value
        root = _parse(text, "metadata") if isinstance(text, str) else None
        for found in root.iterfind("versioning/snapshotVersions/snapshotVersion") if root is not None else ():
            if _child(found, "extension") == "pom" and (built := _child(found, "value")) and _SAFE.fullmatch(built) and ".." not in built:
                return f"{folder}/{name}-{built}.pom"
        return None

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
        first, others = self._addresses(group, name, "_")
        for folder in (address.rsplit("/", 2)[0] for address in (*first, *others)):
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

    def effective(self, root: Any, path: Path | None, *, public: bool = False) -> Pom | None:
        """``root`` with everything it inherits, following Maven's order: the nearest wins.

        ``public`` says that it is on Maven Central, and so everything it names is known.
        """
        lineage = [root]
        of_the_project = path is not None
        while len(lineage) < _MAX_PARENTS:
            parent = lineage[-1].find("parent")
            if parent is None:
                break
            if public:
                self._name_in_public(*(_child(parent, t) for t in ("groupId", "artifactId", "version")))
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
        for tag in ("groupId", "artifactId", "version") if parent is not None else ():
            if value := _child(parent, tag):
                properties.setdefault(f"project.parent.{tag}", value)
                properties.setdefault(f"parent.{tag}", value)  # as old projects write it
        fill = _Filler(properties)
        group, version = fill(group), fill(version)
        if of_the_project and group and name and not version:  # it is given on the command line
            version = "unspecified"
        if not group or not name or not version:
            return None
        properties["project.version"], properties["project.groupId"] = version, group
        if of_the_project:  # it may inherit repositories to fetch from
            blocks = [b for node in lineage for b in (node, *_active_profiles(node))]
            for url in {fill(_child(r, "url")) for b in blocks for r in b.iterfind("repositories/repository")}:
                if url and self._may_fetch_from(url) and url.rstrip("/") not in self._repositories:
                    self._inherited.add(url.rstrip("/"))

        pom = Pom(
            group=group, name=name, version=version, packaging=_child(root, "packaging") or "jar", properties=properties,
            of_gradle=root.get("gradle") == "true",
        )  # fmt: skip
        for node in lineage[1:]:
            of = tuple(_child(node, t) or _child(node.find("parent"), t) for t in ("groupId", "artifactId", "version"))
            if all(of) and str(of[1]).endswith("-bom") and group.startswith(str(of[0])):
                pom.bom = of  # type: ignore[assignment]
                break
        dependencies: dict[ManagedKey, Dependency] = {}
        imports: list[Dependency] = []
        for node in lineage:
            for own_ones, managed_ones in self._entries(node):
                named: dict[ManagedKey, Dependency] = {}
                for entry in own_ones:
                    if found := entry if isinstance(entry, Dependency) else _dependency(entry, fill):
                        named[found.managed_key] = found  # of two in one file, Maven takes the last
                for key, found in named.items():
                    dependencies.setdefault(key, found)
                for entry in managed_ones:
                    if found := entry if isinstance(entry, Dependency) else _dependency(entry, fill):
                        if found.scope == "import" and found.type == "pom":
                            imports.append(found)
                        else:
                            pom.managed.setdefault(found.managed_key, found)
        for bom in imports if public else ():
            self._name_in_public(bom.group, bom.name, bom.version)
        if len(imports) > 2:  # some lists of versions import hundreds of others
            for bom in imports[:_MAX_IMPORTS]:
                if bom.version and not is_range(bom.version):
                    self._fetchers.submit(self._fetch, bom.group, bom.name, bom.version)
        for bom in imports[:_MAX_IMPORTS]:
            other = self.pom(bom.group, bom.name, bom.version) if bom.version else None
            for key, entry in other.managed.items() if other is not None else ():
                pom.managed.setdefault(key, entry)
        pom.dependencies = [_manage(d, pom.managed.get(d.managed_key)) for d in dependencies.values()]
        if any(d.version is None for d in pom.dependencies):  # managed for some classifier only, and which one it is depends on the machine
            others = {(k[0], k[1]): m for k, m in reversed(pom.managed.items())}
            pom.dependencies = [_manage(d, others.get(d.key)) if d.version is None else d for d in pom.dependencies]
        moved = root.find("distributionManagement/relocation")
        if moved is not None:
            target = tuple(
                fill(_child(moved, t)) or v for t, v in (("groupId", group), ("artifactId", name), ("version", version))
            )
            pom.relocated = target if target != (group, name, version) else None  # type: ignore[assignment]
        return pom

    def _entries(self, node: Any) -> list[tuple[list[Any], list[Any]]]:
        """The dependencies and the managed ones of a POM and its profiles. Every POM below it needs them."""
        kept = self._read.get(id(node))
        if kept is None or kept[0] is not node:  # the POM is kept too, so that nothing else gets its number
            blocks = [
                tuple([_entry(item) for item in block.iterfind(f"{within}dependencies/dependency")] for within in ("", "dependencyManagement/"))
                for block in (node, *_active_profiles(node))
            ]
            kept = self._read[id(node)] = (node, blocks)
        return kept[1]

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
    if managed is None or managed is dependency:
        return dependency
    if dependency.version and dependency.scope and dependency.exclusions:
        return dependency
    return replace(
        dependency,
        version=dependency.version or managed.version,
        scope=dependency.scope or managed.scope,
        exclusions=dependency.exclusions or managed.exclusions,  # Maven adds the one to the other only when it resolves
    )


class _Filler:
    """Fills in ``${name}``; a value with one that is not known becomes ``None``."""

    def __init__(self, properties: dict[str, str]) -> None:
        self._properties = properties

    def __call__(self, value: str | None) -> str | None:
        for _ in range(20):
            if not value or "${" not in value:
                return value or None
            filled = substitute(_PROPERTY, lambda m: self._properties.get(m[1].strip(), m[0]), value)
            if filled == value or len(filled) > 1000:
                return None
            value = filled
        return None


def _entry(node: Any) -> Any:
    """What a ``dependency`` element says: the dependency, or its fields when some have properties to fill in."""
    fields: dict[str, Any] = {}
    for child in node:
        if isinstance(child.tag, str) and child.tag not in fields:
            fields[child.tag] = (child.text or "").strip() or None
    fields["exclusions"] = frozenset(
        (_child(e, "groupId") or "*", _child(e, "artifactId") or "*") for e in node.iterfind("exclusions/exclusion")
    )
    if any(isinstance(value, str) and "${" in value for value in fields.values()):
        return fields
    return _dependency(fields, lambda value: value or None) or fields


def _dependency(entry: dict[str, Any], fill: Callable[[str | None], str | None]) -> Dependency | None:
    group, name = fill(entry.get("groupId")), fill(entry.get("artifactId"))
    if not group or not name:
        return None
    kind = fill(entry.get("type")) or "jar"
    return Dependency(
        group=group,
        name=name,
        version=_pinned(fill(entry.get("version"))),
        scope=fill(entry.get("scope")),
        optional=fill(entry.get("optional")) == "true",
        type="jar" if kind in _JAR_TYPES or kind in ("bundle", "maven-plugin", "ejb") else kind,
        classifier=fill(entry.get("classifier")) or _JAR_TYPES.get(kind, ""),
        exclusions=entry["exclusions"],
    )


def _pinned(version: str | None) -> str | None:
    """``[1.2]`` is 1.2. Another range stays one: see :mod:`sbombox_core.generate.ranges`."""
    exact = re.fullmatch(r"\[([^,\[\]()]+)\]", version or "")
    return exact[1].strip() if exact else version


def _active_profiles(node: Any) -> list[Any]:
    """The profiles used when nobody asks for one. Those that depend on the machine are left out."""
    profiles = node.findall("profiles/profile")
    switched_on = [p for p in profiles if _switched_on(p.find("activation"))]
    # Maven uses the ones that are active by default only if no other profile of the POM is active.
    return switched_on or [p for p in profiles if _child(p.find("activation"), "activeByDefault") == "true"]


#: The version of Java that profiles for some versions are judged by.
_JAVA = "21"


def _switched_on(activation: Any) -> bool:
    """Whether a profile is active because of what is not set, or for a recent Java."""
    if activation is None or any(activation.find(tag) is not None for tag in ("os", "file")):
        return False
    java, asked = _child(activation, "jdk"), activation.find("property")
    if java is None and asked is None:
        return False
    if java is not None:
        if java.startswith("!"):
            right = not _JAVA.startswith(java[1:])
        else:
            right = admits(java, _JAVA, maven_order) if is_range(java) else _JAVA.startswith(java)
        if not right:
            return False
    if asked is None:
        return True
    return (_child(asked, "name") or "").startswith("!") or (_child(asked, "value") or "").startswith("!")


def _child(node: Any, tag: str) -> str | None:
    found = node.find(tag) if node is not None else None
    return found.text.strip() if found is not None and found.text and found.text.strip() else None


def _parse(text: str | None, expected: str = "project") -> Any:
    """The document's root with namespaces dropped, or ``None``."""
    if not text:
        return None
    from lxml import etree

    # Without the comments, as the text after one would not count as the value of the element that it is in.
    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False, recover=False, remove_comments=True, remove_pis=True
    )  # fmt: skip
    try:
        root = etree.fromstring(text.encode(), parser)
    except (etree.XMLSyntaxError, ValueError):
        return None
    for node in root.iter():
        if isinstance(node.tag, str) and "}" in node.tag:
            node.tag = node.tag.rpartition("}")[2]
    if _GRADLE_MARK in text:
        root.set("gradle", "true")
    return root if root.tag == expected else None


def _platform(attributes: dict[str, Any]) -> str:
    """The kind of Java a part is for. Newer AndroidX packages call the one for Android ``jvm`` as well, and say it elsewhere."""
    of = str(attributes.get("org.jetbrains.kotlin.platform.type") or "")
    return "androidJvm" if of == "jvm" and attributes.get("org.gradle.jvm.environment") == "android" else of


def _parts_of(module: dict[str, Any]) -> dict[str, tuple[str, str, str]]:
    """The packages that a ``.module`` file refers to for each kind of Java."""
    found: dict[str, tuple[str, str, str]] = {}
    variants = module.get("variants")
    for variant in variants if isinstance(variants, list) else ():
        attributes, at = (variant.get("attributes"), variant.get("available-at")) if isinstance(variant, dict) else (None, None)
        if not isinstance(attributes, dict) or not isinstance(at, dict) or "debug" in str(variant.get("name")).lower():
            continue
        of = _platform(attributes)
        if of in _PARTS and attributes.get("org.gradle.usage") == "java-runtime" and attributes.get("org.gradle.category", "library") == "library":
            found.setdefault(of, (at.get("group"), at.get("module"), at.get("version")))  # type: ignore[arg-type]
    return _parts_kept(found)


def _needs_of(module: dict[str, Any], name: str) -> dict[str, dict[str, list[list[str]]]]:
    """What a ``.module`` file says each kind of Java needs to run, and the lowest versions it asks for of other packages."""
    found: dict[str, dict[str, list[list[str]]]] = {}
    variants = module.get("variants")
    for variant in variants if isinstance(variants, list) else ():
        attributes = variant.get("attributes") if isinstance(variant, dict) else None
        if not isinstance(attributes, dict) or attributes.get("org.gradle.usage") != "java-runtime":
            continue
        of = _platform(attributes)
        # Not the sources, not one with everything inside, and not the parts for tests, which have a name of their own.
        own = variant.get("capabilities") or [{"name": name}]
        if (
            of not in (*_PARTS, "") or of in found
            or attributes.get("org.gradle.category", "library") != "library"
            or attributes.get("org.gradle.dependency.bundling", "external") != "external"
            or not isinstance(own, list) or not any(isinstance(c, dict) and c.get("name") == name for c in own)
        ):  # fmt: skip
            continue
        found[of] = {}
        for ours, theirs in (("dependencies", "dependencies"), ("constraints", "dependencyConstraints")):
            listed = variant.get(theirs)
            found[of][ours] = [
                [d["group"], d["module"], stated]
                for d in (listed if isinstance(listed, list) else ())
                if isinstance(d, dict) and isinstance(v := d.get("version"), dict) and isinstance(d.get("group"), str) and isinstance(d.get("module"), str)
                and isinstance(stated := v.get("strictly") or v.get("requires") or v.get("prefers"), str)
            ]  # fmt: skip
    return found


def _module_kept(value: Any) -> dict[str, Any]:
    """What was read of a ``.module`` file, without what cannot be a package."""
    value = value if isinstance(value, dict) else {}
    needs = value.get("needs")
    return {
        "parts": _parts_kept(value.get("parts")),
        "needs": {
            of: {
                kind: [tuple(d) for d in listed if isinstance(d, (list, tuple)) and len(d) == 3 and all(isinstance(p, str) and _SAFE.fullmatch(p) and ".." not in p for p in d)]
                for kind in ("dependencies", "constraints")
                for listed in [by.get(kind) if isinstance(by.get(kind), list) else []]
            }
            for of, by in (needs.items() if isinstance(needs, dict) else ()) if isinstance(by, dict)
        },
    }  # fmt: skip


def _parts_kept(value: Any) -> dict[str, tuple[str, str, str]]:
    """Those of the parts that can be packages."""
    return {
        of: tuple(part) for of, part in (value.items() if isinstance(value, dict) else ())
        if of in _PARTS and isinstance(part, (list, tuple)) and len(part) == 3
        and all(isinstance(p, str) and _SAFE.fullmatch(p) and ".." not in p for p in part)
    }  # type: ignore[misc]  # fmt: skip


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
