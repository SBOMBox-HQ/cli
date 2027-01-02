"""Resolve a Java project that has no lockfile, without Java, Maven or Gradle.

A ``pom.xml`` or ``build.gradle`` names a few packages; most of what is
delivered comes with those. This follows them as the build tool would, from
the POMs in Maven Central, and never runs the project's build:

* **Maven**: for each package, the version nearest to the project wins, and
  versions the project manages win over all others. A range such as
  ``[3.0,4.0)`` is a condition the version used has to meet.
* **Gradle**: the highest version wins. Build scripts are programs, so only
  the usual ways of declaring a dependency are read, version catalogs
  included. What could not be read is counted, never guessed.

Test dependencies are left out. ``provided`` and ``compileOnly`` ones are
marked optional, as whoever runs the software brings them.
"""

from __future__ import annotations

import re
import tomllib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.gradle import without_comments
from sbombox_core.generate.lockfiles import (
    JAVA_BUILDS,
    MAX_MANIFEST_BYTES,
    NESTED_DEPTH,
    NOT_THE_PRODUCT,
    TEST_FOLDERS,
    LockedPackage,
    Lockfile,
    _dict,
    _str,
    _toml,
)
from sbombox_core.generate.poms import Dependency, Key, Pom, PomReader, _child, _Filler, _parse
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE, admits, gradle_order, is_range, maven_order
from sbombox_core.generate.scala import JVM_BUILDS, read_jvm_project
from sbombox_core.util.substitute import substitute

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["JavaProject", "read_java_project"]

_MAX_PACKAGES = 20_000
_MAX_ROUNDS = 100
#: Most builds read in one repository.
_MAX_BUILDS = 200
#: Scripts taken in one from within another.
_MAX_APPLIED = 6
#: How many characters writing out the loops of a script may add.
_MAX_UNROLLED = 1_000_000
_SHIPPED = {"compile": 3, "runtime": 2, "provided": 1, "system": 1}


@dataclass
class JavaProject:
    """What a project declares, module by module."""

    #: ``"maven"``, ``"gradle"``, ``"sbt"``, ``"mill"``, ``"leiningen"`` or ``"clojure"``.
    tool: str
    path: Path
    modules: list[Pom] = field(default_factory=list)
    #: Declarations that could not be read.
    unread: int = 0
    #: Packages that are used, in a version that could not be told.
    unresolved: set[Key] = field(default_factory=set)
    #: The modules of a Gradle build, in the form of :func:`_folded`, and those among them that are not part of the software.
    known: set[str] = field(default_factory=set)
    left_out: set[str] = field(default_factory=set)

    def leaves_out(self, path: str, folder: str) -> bool:
        """Whether a project of its Gradle build, such as ``:app``, only tests, measures or shows the others."""
        names = {_folded(path), _folded(folder)}
        if names & self.known:
            return bool(names & self.left_out)
        return _only_tries(path, "", publishes=False, others_publish=False)

    def development(self) -> set[tuple[str, str, str]]:
        """What the modules declare for their tests and for annotation processing, where the version is stated."""
        own = {(m.group, m.name) for m in self.modules}
        found = {
            (d.group, d.name, d.version)
            for m in self.modules
            for d in [*m.development, *(d for d in m.dependencies if d.scope == "test")]
            if d.version and not is_range(d.version) and d.key not in own and "$" not in f"{d.group}{d.name}{d.version}"
        }
        return found

    def development_packages(
        self, reader: PomReader, pool: ThreadPoolExecutor
    ) -> dict[tuple[str, str, str], set[tuple[str, str, str]]]:
        """Everything that is there for tests and annotation processing only, and what each package of it needs."""
        own = {(m.group, m.name) for m in self.modules}
        nearest = self.tool in ("maven", "leiningen")
        found: dict[tuple[str, str, str], set[tuple[str, str, str]]] = {}
        for module in self.modules:
            module = replace(module, managed=module.managed_in_tests or module.managed)
            tests = [replace(d, scope="test") for d in module.development if d.scope != _PROCESSOR]
            processors = [replace(d, scope="test") for d in module.development if d.scope == _PROCESSOR]
            # Annotation processors have a class path of their own.
            for dependencies in ([*module.dependencies, *tests], processors):
                if not any(d.scope == "test" for d in dependencies):
                    continue
                resolution = _Resolution(replace(module, dependencies=dependencies), reader, pool, own, nearest=nearest)
                shipped = resolution.shipped()
                waiting = deque(k for k, scope in resolution.direct.items() if scope == "test")
                seen: set[Key] = set()
                while waiting:
                    key = waiting.popleft()
                    if key in seen or key in shipped or key not in resolution.versions:
                        continue
                    seen.add(key)
                    needed = found.setdefault((*_plain(key), resolution.versions[key]), set())
                    for target in resolution.edges.get(key, ()):
                        if target in resolution.versions:
                            needed.add((*_plain(target), resolution.versions[target]))
                            waiting.append(target)
            if len(found) > _MAX_PACKAGES:
                break
        return found

    def resolve(self, reader: PomReader, pool: ThreadPoolExecutor) -> Lockfile:
        """Every package a release contains, as a lockfile would list them."""
        lock = Lockfile(path=self.path, type="maven", graph=True, direct=[])
        own = {(m.group, m.name) for m in self.modules}
        found: dict[tuple[str, str, str], LockedPackage] = {}
        nearest = self.tool in ("maven", "leiningen")
        with ThreadPoolExecutor(_MODULES) as together:  # each waits for the network, one level of packages at a time
            resolutions = together.map(lambda module: _Resolution(module, reader, pool, own, nearest=nearest), self.modules)
            # Taken in the order of the modules, so the result is the same in every run.
            read = list(resolutions)
        for resolution in read:
            for key, scope in resolution.shipped().items():
                version, slot = resolution.versions[key], key
                key = _plain(slot)
                package = found.get((*key, version))
                if package is None:
                    package = LockedPackage(type="maven", namespace=key[0], name=key[1], version=version)
                    package.properties[SCOPE] = scope
                    if picked := reader.picked.get((*key, version)):
                        package.properties[RANGE] = picked
                    found[(*key, version)] = package
                elif _SHIPPED[scope] > _SHIPPED[package.properties[SCOPE]]:
                    package.properties[SCOPE] = scope
                known = set(package.requires)
                for target in resolution.edges.get(slot, ()):
                    edge = (":".join(_plain(target)), resolution.versions.get(target))
                    if target in resolution.kept and edge not in known and (_plain(target) != key or edge[1] != version):
                        known.add(edge)
                        package.requires.append(edge)
            assert lock.direct is not None
            for key in resolution.direct:
                if (
                    key in resolution.kept
                    and (d := (":".join(_plain(key)), resolution.versions[key])) not in lock.direct
                ):
                    lock.direct.append(d)
            self.unresolved |= set(map(_plain, resolution.unknown))
            if len(found) > _MAX_PACKAGES:
                break
        lock.packages = list(found.values())
        self.unresolved -= {*((group, name) for group, name, _ in found), _KOTLIN_DSL}
        return lock


def _slot(dependency: Dependency) -> Key:
    """What Maven keeps one version of: the file with a classifier, ``epoll:linux-x86_64``, can be of another version than the plain one."""
    return dependency.key if not dependency.classifier else (dependency.group, f"{dependency.name}\0{dependency.classifier}")


def _plain(slot: Key) -> Key:
    return slot[0], slot[1].partition("\0")[0]


#: Modules looked into at once.
_MODULES = 12
#: What the build's own plugins are written with. Gradle itself says which version, so no file does.
_KOTLIN_DSL = ("org.gradle.kotlin.kotlin-dsl", "org.gradle.kotlin.kotlin-dsl.gradle.plugin")
#: Scope of what runs while the code is compiled.
_PROCESSOR = "processor"
#: Package property that says how much of the software needs it: ``compile``, ``runtime`` or ``provided``.
SCOPE = "sbombox:maven:scope"


class _Resolution:
    """The packages of one module: which version of each, and what needs what."""

    def __init__(self, module: Pom, reader: PomReader, pool: ThreadPoolExecutor, own: set[Key], nearest: bool) -> None:
        self.versions: dict[Key, str] = {}
        self.edges: dict[Key, list[Key]] = {}
        self.direct: dict[Key, str] = {}
        self.kept: set[Key] = set()
        self.unknown: set[Key] = set()
        self._own = own
        self._module = module
        self._reader = reader
        self._pool = pool
        self._scopes: dict[tuple[Key, Key], str] = {}
        #: Maven: what the module itself names. The scope it says there counts, whatever else needs the package.
        self._stated = {d.key for d in module.dependencies if d.managed_key[2:] == ("jar", "")} if nearest else set()
        #: What each package was asked for as, in the order met.
        self._asked: dict[Key, list[str]] = {}
        #: Versions that meet every range, where the one met first did not.
        self._settled: dict[Key, str | None] = {}
        if nearest:
            self._nearest()
            for _ in range(_MAX_ROUNDS):
                if not self._settle():
                    break
                for found in (self.versions, self.edges, self.direct, self.unknown, self._scopes, self._asked):
                    found.clear()
                self._nearest()
        else:
            self._highest()

    def _settle(self) -> bool:
        """Maven: find another version of a package that is not in a range someone asks for; whether there is one."""
        changed = False
        for key, asked in self._asked.items():
            ranges = [a for a in asked if is_range(a)]
            used = self.versions.get(key)
            if used is None or key in self._settled or all(admits(r, used, maven_order) for r in ranges):
                continue
            for wanted in asked:  # the nearest that will do
                if not is_range(wanted):
                    better = wanted if all(admits(r, wanted, maven_order) for r in ranges) else None
                else:
                    better = self._reader.newest(ranges, _plain(key), maven_order)
                if better:
                    break
            self._settled[key] = better
            changed = changed or better is not None
        return changed

    def _poms(self, wanted: Iterable[tuple[Key, str]]) -> list[Pom | None]:
        """Read together, as one waits for the network."""

        def read(item: tuple[Key, str]) -> Pom | None:
            (group, name), version = item
            pom = self._reader.pom(group, name, version)
            return self._reader.for_gradle(pom, self._module.platforms) if pom is not None else None

        return list(self._pool.map(read, wanted))

    def _nearest(self) -> None:
        """Maven: level by level, the first version met is the one used.

        A module of the project takes a level as any package does, though it is
        not listed: what it needs is as far away as what a package there needs.
        """
        managed = self._module.managed
        # Key, version and exclusions, and of a module of the project the scope that it is needed in.
        level: list[tuple[Key, str, frozenset[Key], str | None]] = []
        modules: dict[Key, int] = {}
        for dependency in self._module.dependencies:
            if (rule := managed.get(dependency.managed_key)) is not None:
                # Maven adds those of the managed one when it resolves, not when it reads the POM.
                dependency = replace(dependency, exclusions=dependency.exclusions | rule.exclusions)
            if dependency.key in self._own and dependency.key != (self._module.group, self._module.name):
                level += self._through_module(dependency, dependency.exclusions, modules)
            else:
                level += self._meet(None, dependency, dependency.exclusions, dependency.version, stated=True)
        while level and len(self.versions) < _MAX_PACKAGES:
            following: list[tuple[Key, str, frozenset[Key], str | None]] = []
            for (key, _, excluded, through), pom in zip(level, self._poms((_plain(k), v) for k, v, *_ in level), strict=True):
                if through is None:
                    pom = self._relocation(key, pom)
                for dependency in pom.dependencies if pom is not None else ():
                    if not _follows(dependency) or dependency.scope in ("test", "provided") or _excluded(dependency.key, excluded):
                        continue
                    rule = managed.get(dependency.managed_key)
                    if rule is not None:
                        version, scope = rule.version or dependency.version, rule.scope or dependency.scope
                        if (version, scope) != (dependency.version, dependency.scope):
                            dependency = replace(dependency, version=version, scope=scope)
                        excluded_below = excluded | dependency.exclusions | rule.exclusions
                    else:
                        excluded_below = excluded | dependency.exclusions
                    if dependency.scope in ("test", "provided", "system"):
                        continue
                    if through is None:
                        following += self._meet(key, dependency, excluded_below, dependency.version)
                        continue
                    if through in ("test", "provided", "runtime"):
                        dependency = replace(dependency, scope=through)
                    if dependency.key in self._own:
                        following += self._through_module(dependency, excluded_below, modules)
                    else:
                        following += self._meet(None, dependency, excluded_below, dependency.version)
            level = following

    def _through_module(self, dependency: Dependency, excluded: frozenset[Key], modules: dict[Key, int]) -> list[Any]:
        """Another module of the project, to look into unless that was done for as wide a scope."""
        key, scope = dependency.key, dependency.scope or "compile"
        width = _SHIPPED.get(scope, 0)
        if key in modules and (modules[key] >= width or key in self._stated):
            return []
        modules[key] = width
        return [(key, dependency.version or self._module.version, excluded, scope)]

    def _meet(
        self, source: Key | None, dependency: Dependency, excluded: frozenset[Key], version: str | None, *, stated: bool = False
    ) -> list[tuple[Key, str, frozenset[Key], str | None]]:
        """Record that ``source`` needs ``dependency``; returns it when it is new, to look into.

        Without a ``source`` it is the module that does, or, unless it is ``stated`` there, another module that this one needs.
        """
        key = _slot(dependency)
        if dependency.key in self._own:
            return []
        if source is not None or stated or key not in self._stated:
            self._link(source, key, dependency.scope or "compile")
        if version is not None:
            self._asked.setdefault(key, []).append(version)
        if key in self.versions:
            return []
        if is_range(version):
            version = self._reader.newest([version or ""], dependency.key, maven_order)
        version = self._settled.get(key) or version
        if version is None:
            if dependency.scope != "test":
                self.unknown.add(key)
            return []
        self.versions[key] = version
        return [(key, version, excluded, None)]

    def _link(self, source: Key | None, key: Key, scope: str) -> None:
        if source is None:
            if _SHIPPED.get(scope, 0) >= _SHIPPED.get(self.direct.get(key, ""), 0):
                self.direct[key] = scope
        else:
            targets = self.edges.setdefault(source, [])
            if (source, key) not in self._scopes:
                targets.append(key)
            self._scopes[source, key] = "runtime" if scope == "runtime" else "compile"

    def _relocation(self, key: Key, pom: Pom | None) -> Pom | None:
        """A package that has moved is an empty one that needs the new one."""
        if pom is not None and pom.relocated is not None:
            group, name, version = pom.relocated
            return replace(pom, dependencies=[Dependency(group, name, version)])
        return pom

    def _highest(self) -> None:
        """Gradle: every version asked for counts, and the highest is used, wherever it is asked for."""
        managed = {(k[0], k[1]): d for k, d in reversed(self._module.managed.items())}
        excluded: frozenset[Key] = frozenset().union(
            *(d.exclusions for d in self._module.dependencies if d.name == "*")
        )
        wanted: dict[Key, dict[Key | None, tuple[Dependency, str | None]]] = {}
        todo: dict[Key, None] = {}

        def ask(source: Key | None, dependency: Dependency) -> None:
            if dependency.key in self._module.replaced:
                other = self._module.replaced[dependency.key]
                if other is None:
                    return
                dependency = replace(dependency, group=other.group, name=other.name, version=other.version)
            if dependency.key in self._own or _excluded(dependency.key, excluded):
                return
            rule = managed.get(dependency.key)
            version = (rule.version if rule else None) or dependency.version
            if rule is not None and rule.exclusions:
                dependency = replace(dependency, exclusions=dependency.exclusions | rule.exclusions)
            wanted.setdefault(dependency.key, {})[source] = (dependency, version)
            todo[dependency.key] = None

        for dependency in self._module.dependencies:
            if dependency.name != "*":
                ask(None, dependency)
        below: dict[Key, frozenset[Key]] = {}
        aligned: dict[Key, str] = {}
        for _ in range(_MAX_ROUNDS):
            chosen = []
            for key in todo:
                asked = wanted.get(key, {})
                versions = [v for _, v in asked.values() if v]
                if asked and key in self._module.constraints and key not in managed:
                    versions.append(self._module.constraints[key])
                if asked and key in aligned and key not in managed:
                    versions.append(aligned[key])
                best = self._best(key, versions)
                if versions and key not in managed:
                    best = self._module.forced.get(key, best)
                # Left out below every package that needs it, only then is it left out here.
                left_out = [
                    d.exclusions | below.get(s, frozenset()) if s else d.exclusions for s, (d, _) in asked.items()
                ]
                now = frozenset.intersection(*left_out) if left_out else frozenset()
                if best is not None and (self.versions.get(key) != best or below.get(key) != now):
                    self.versions[key], below[key] = best, now
                    chosen.append((key, best))
            if not chosen or len(self.versions) > _MAX_PACKAGES:
                break
            todo = {}
            for (key, _), pom in zip(chosen, self._poms(chosen), strict=True):
                for asked in wanted.values():
                    asked.pop(key, None)
                pom = self._relocation(key, pom)
                for other, version in self._alignment(pom):
                    if other not in aligned or gradle_order(version) > gradle_order(aligned[other]):
                        aligned[other] = version
                        todo[other] = None
                for dependency in pom.dependencies if pom is not None else ():
                    scope = dependency.scope or "compile"
                    if (
                        _follows(dependency)
                        and scope in ("compile", "runtime")
                        and not _excluded(dependency.key, below[key])
                    ):
                        ask(key, dependency)
        self.unknown = {k for k, asked in wanted.items() if asked and k not in self.versions}
        for key, asked in wanted.items():
            for source, (dependency, _) in asked.items():
                self._link(source, key, dependency.scope or "compile")

    def _alignment(self, pom: Pom | None) -> Iterator[tuple[Key, str]]:
        """What a package tells Gradle, not Maven, about others. Jackson's modules want those in the version of their BOM or higher."""
        yield from pom.constraints.items() if pom is not None else ()
        if pom is None or pom.bom is None or pom.bom[1] != "jackson-bom" or "_" in pom.name:  # not for Scala
            return
        if gradle_order(pom.version) < _ALIGNED_FROM:
            return
        bom = self._reader.pom(*pom.bom)
        for entry in bom.managed.values() if bom is not None else ():
            if entry.version:
                yield entry.key, entry.version

    def _best(self, key: Key, versions: list[str]) -> str | None:
        """Gradle: the highest version named, unless a range asks for higher; then the newest one in the ranges."""
        ranges = [v for v in versions if is_range(v)]
        named = max((v for v in versions if not is_range(v)), key=gradle_order, default=None)
        if not ranges or (named and all(admits(r, named, gradle_order) for r in ranges)):
            return named
        found = self._reader.newest(ranges, key, gradle_order) or max(
            (v for r in ranges if (v := self._reader.newest([r], key, gradle_order))), key=gradle_order, default=None
        )
        return max((v for v in (named, found) if v), key=gradle_order, default=None)

    def shipped(self) -> dict[Key, str]:
        """Each package a release needs, with its widest scope."""
        found: dict[Key, str] = {}
        waiting = deque((k, s) for k, s in self.direct.items() if s in _SHIPPED)
        while waiting:
            key, scope = waiting.popleft()
            if key not in self.versions or _SHIPPED[scope] <= _SHIPPED.get(found.get(key, ""), 0):
                continue
            found[key] = scope
            for target in self.edges.get(key, ()):
                if target in self._stated:
                    continue
                narrow = self._scopes[key, target]
                waiting.append((target, narrow if _SHIPPED[narrow] < _SHIPPED[scope] else scope))
        self.kept = set(found)
        return found


#: The first Jackson whose Gradle metadata names its BOM.
_ALIGNED_FROM = gradle_order("2.12.0")


def _follows(dependency: Dependency) -> bool:
    return not dependency.optional and dependency.classifier not in ("sources", "javadoc")


def _excluded(key: Key, exclusions: frozenset[Key]) -> bool:
    group, name = key
    return bool(exclusions) and not exclusions.isdisjoint({key, (group, "*"), ("*", name), ("*", "*")})


# ------------------------------------------------------------------ reading projects


def java_projects(files: ProjectFiles) -> list[Path]:
    """The directories of the project's builds: its own, or those below it that are not in another or in tests, examples and such."""
    root = files.root
    builds = {p.parent for p in files.named(*JAVA_BUILDS, *JVM_BUILDS) if p.is_relative_to(root)}
    if root in builds:
        return [root]
    ant = [root] if ant_poms(root) else []  # it may have modules with a build of another kind
    found: list[Path] = []
    for folder in sorted(builds, key=lambda b: (len(b.parts), b)):
        parts = folder.relative_to(root).parts
        if len(parts) > NESTED_DEPTH or any(
            NOT_THE_PRODUCT.fullmatch(p) and not (files.include_tests and TEST_FOLDERS.fullmatch(p)) for p in parts
        ):  # fmt: skip
            continue
        if ("src", "main") in pairwise(parts) or any(folder.is_relative_to(f) for f in found):
            continue
        found.append(folder)
    return (ant + found)[:_MAX_BUILDS]


def ant_poms(root: Path) -> list[Path]:
    """The POMs from which an Ant build at ``root`` fetches its packages, or that it fills in to publish its own."""
    if not (root / "build.xml").is_file():
        return []
    if fetched := sorted(root.glob(".build/*pom.xml")):
        return fetched
    published = [p for pattern in ("*.pom", "*/*.pom", "*/maven/*.pom") for p in root.glob(pattern) if not NOT_THE_PRODUCT.fullmatch(p.relative_to(root).parts[0])]
    return [p for p in sorted(published) if re.search(r"<version>\s*@[\w.-]+@\s*</version>", _read_text(p, MAX_MANIFEST_BYTES) or "")]


def _ant_properties(paths: list[Path]) -> dict[str, str]:
    """The properties an Ant build sets itself. Ant keeps the first value."""
    found: dict[str, str] = {}
    documents = [d for p in paths if (d := _parse(_read_text(p, MAX_MANIFEST_BYTES))) is not None]
    for node in (n for d in documents for n in d.iterfind(".//property")):
        if (name := node.get("name")) and (value := node.get("value")) is not None:
            found.setdefault(name, value)
    fill = _Filler(found)
    return {name: filled for name, value in found.items() if (filled := fill(value))}


def read_java_project(
    files: ProjectFiles, reader: PomReader, npm: Mapping[str, str] | None = None
) -> JavaProject | None:
    """The Maven, Gradle, sbt, Mill or Clojure project at the root of ``files``; ``None`` if it has neither, or has a lockfile.

    ``npm`` has the versions of React Native's npm packages, for an app that is built with it.
    """
    root = files.root
    if (root / "pom.xml").is_file():
        return _read_maven(root, reader, include_tests=files.include_tests)
    if poms := ant_poms(root):
        reader.tokens = _ant_properties([root / "build.xml", *sorted(root.glob(".build/*.xml"))])
        return _read_maven(root, reader, poms)
    names = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    if any((root / n).is_file() for n in names) and not files.named("gradle.lockfile"):
        return _read_gradle(files, reader, npm or {})
    return read_jvm_project(root)


#: Modules that only try out the others. ``test-framework`` is not one: such a module is often published itself.
_NOT_PUBLISHED = re.compile(
    r"(?i)(?:.*[_.-]|i|unit|integration|functional|regression)?tests?|(?:.*[_-])?(?:examples?|samples?|demos?|benchmarks?|benches|jmh)|e2e|fuzz"
)


#: The same for Gradle, where a build says more. ``groovy-test`` can be a library for others to test with, so one ``-test`` is not enough.
_ONLY_TRIES = re.compile(
    r"(?i)i?tests?|.*[_.-]tests|tests[_.-].*|(?:unit|integration|functional|regression|smoke|system|acceptance|performance|e2e|ui|android|instrumentation)[_-]?tests?"
    r"|(?:.*[_.-])?test-?suites?(?:[_.-].*)?|(?:.*[_.-])?test-?fixtures|(?:.*[_.-])?(?:(?:micro|macro)?bench(?:es|marks?)?|jmh)(?:[_.-](?:jmh|cli))?"
    r"|(?:.*[_-])?(?:examples?|samples?|demos?)|e2e|fuzz"
)
_NAMED_FOR_TESTS = re.compile(r"(?i)(?:.*[_.-])?test(?:kit|ing|s|utils?)?(?:[_.-].*)?")
_PUBLISHES = re.compile(
    r"(?i)\bmaven-publish\b|\bpublishing\s*\{|\bmavenPublishing\s*\{|\b(?:id\s*\(?|apply\s*\(?\s*plugin\s*[:=])\s*[\"'][\w.-]*publish[\w.-]*[\"']|`[\w.-]*publish[\w.-]*`"
)
#: What writes a manual. The code in such a module is there to be quoted.
_MANUAL = re.compile(r"\bid\s*\(?\s*[\"']org\.(?:antora|asciidoctor[\w.]*)[\"']")


def _only_tries(folder: str, script: str, *, publishes: bool, others_publish: bool) -> bool:
    """Whether a Gradle module only tests, measures, shows or documents the others. Where that is not clear, it does not.

    One for tests that is published is a library for others to test with, such as Elasticsearch's ``test/framework``.
    """
    parts = [p for p in re.split(r"[/:]", folder) if p]
    if not parts:
        return False
    if any(_ONLY_TRIES.fullmatch(p) and not (publishes and re.search(r"(?i)test", p)) for p in parts):
        return True
    if re.fullmatch(r"(?i)(?:.*[_-])?docs?", parts[-1]) and _MANUAL.search(script):
        return True
    return others_publish and not publishes and _NAMED_FOR_TESTS.fullmatch(parts[-1]) is not None


def _read_maven(
    root: Path, reader: PomReader, templates: list[Path] | None = None, *, include_tests: bool = False
) -> JavaProject | None:
    """``templates``: the POMs an Ant build fills in for the release, which say what it needs."""
    paths: list[Path] = []
    waiting = deque(templates or [root / "pom.xml"])
    seen: set[Path] = set()
    while waiting and len(paths) < 5000:
        path = waiting.popleft()
        document = _parse(_read_text(path, MAX_MANIFEST_BYTES))
        if document is None or path.resolve() in seen or not path.resolve().is_relative_to(root.resolve()):
            continue
        seen.add(path.resolve())
        paths.append(path)
        parent = document.find("parent")
        group, name = _child(document, "groupId") or _child(parent, "groupId"), _child(document, "artifactId")
        if group and name:
            reader.add_own(group, name, path)
        blocks = [document, *document.iterfind("profiles/profile")]
        for module in (m.text.strip() for b in blocks for m in b.iterfind("modules/module") if m.text):
            target = path.parent / module
            waiting.append(target if target.suffix == ".xml" else target / "pom.xml")
    if not include_tests:  # what these bring counts when a module that ships needs them
        shipped = [p for p in paths if not any(map(_NOT_PUBLISHED.fullmatch, p.parent.relative_to(root).parts))]
        paths = shipped if shipped != [root / "pom.xml"] else paths
    with ThreadPoolExecutor(_MODULES) as pool:  # parents and lists of versions are fetched
        modules = [pom for pom in pool.map(reader.file, paths) if pom is not None]
    return JavaProject("maven", paths[0] if templates else root / "pom.xml", modules) if modules else None


# Gradle

_Q = r"[\"']"
_WORD = r"[\w.\[\]\"'-]+"
#: ``implementation 'g:a:v'``, ``api(libs.x.y)``, ``runtimeOnly(platform("g:a:v"))``, ``implementation project(':x')``.
_DECLARED = re.compile(
    rf"(?:^|;)\s*(?:add\s*\(\s*)?{_Q}?(?P<conf>[a-zA-Z]\w*){_Q}?\s*[(,\s]\s*"
    rf"(?P<platform>(?:enforcedPlatform|platform|testFixtures|variantOf|dependencies\.\w+)\s*\(?\s*)?"
    rf"(?:{_Q}(?P<text>[^\"'\s]+(?:\s[^\"'\n]*[\])\[](?:!![\w.+-]+)?)?){_Q}"
    rf"|(?P<kotlin>kotlin)\s*\(\s*{_Q}(?P<module>[\w-]+){_Q}(?:\s*,\s*{_Q}(?P<kv>[^\"']+){_Q})?"
    rf"|(?:(?:dependencies\.)?project\s*\(\s*(?:path\s*[:=]\s*)?{_Q}|projects\.)(?P<project>[\w:.-]+)"
    rf"|(?P<alias>\w+(?:\.\w+)+)"
    rf"|(?P<map>\(?\s*group\s*[:=][^\n]+)"
    rf"|(?P<list>[a-zA-Z]\w*)\s*\)?\s*$)",
    re.M,
)
#: One configuration given several packages: ``implementation "g:a:1", "g:b:1"``.
_SEVERAL = re.compile(
    rf"^[ \t]*([a-zA-Z]\w*)[ \t]*\(?\s*((?:{_Q}[^\"'\s:]+:[^\"'\s]+{_Q}|\w+(?:\.\w+)+)"
    rf"(?:\s*,\s*(?:{_Q}[^\"'\s:]+:[^\"'\s]+{_Q}|\w+(?:\.\w+)+))+)(?=\s*(?:\)|$))",
    re.M,
)
#: ``add("gplayImplementation", ...)``, ``add("${flavor}Implementation", ...)`` and ``add(configuration, ...)``.
_ADDED = re.compile(rf"\badd\s*\(\s*(?:{_Q}([^\"'\n]*){_Q}|(\w+))\s*,\s*")
_ITEM = re.compile(rf"{_Q}[^\"']+{_Q}|\w+(?:\.\w+)+")
_SPRING_BOM = "SpringBootPlugin.BOM_COORDINATES"
_SHIPPED_CONFIGURATION = re.compile(
    r"(?i)(?:.*(?:implementation|api|runtimeonly|compileonly|compileonlyapi|corelibrarydesugaring)|compile|runtime"
    r"|(?:dist|bundled?|embed|shaded?|shadow|include|fatjar)(?:lib|libs|libraries|jars?|dependencies|dependency|ded)?)"  # what a package is put together from
)
_OTHER_CONFIGURATION = re.compile(
    r"(?i)(?:.*test|androidtest|debug|developmentonly|kapt|ksp|annotationprocessor|benchmark|jmh|fuzz).*"
)
#: The start of what only tests get: ``commonTest.dependencies {``, ``val jvmTest by getting {``, ``named("jvmTest") {``, ``testing { suites {``.
_TEST_SET = re.compile(
    rf"\b(?:testing|(?:val\s+)?(?:\w*Test|test)\b(?:\s+by\s+\w+(?:\s*\([^()]*\))?)?(?:\s*\.\s*(?:get\(\)|configure|dependencies))*"
    rf"|(?:named|getByName|create|register|maybeCreate)\s*(?:<\w+>)?\(\s*{_Q}(?:\w*Test|test){_Q}\s*\)(?:\s*\.\s*(?:configure|dependencies))*)\s*\{{"
)
_PLAIN_CONFIGURATION = re.compile(r"\b(implementation|api|compileOnly|runtimeOnly)\b(?=\s*[(\"'\w])")
_VARIABLE = re.compile(
    rf"(?:\b(?:def|val|var|String)\s+|\bext\.|\bextra\.|\bproject\.ext\.|^\s*)(\w[\w.]*)(?:\s*:\s*String)?\s*=\s*{_Q}([^\"'$\n]+){_Q}"
    rf"|\b(?:ext|extra)\s*\[\s*{_Q}([\w.-]+){_Q}\s*\]\s*=\s*{_Q}([^\"'\n]+){_Q}|\bset\s*\(\s*{_Q}([\w.-]+){_Q}\s*,\s*{_Q}([^\"'\n]+){_Q}\s*\)"
    rf"|\bval\s+(\w+)\s+by\s+extra\s*\(?\s*{_Q}([^\"'\n]+){_Q}",
    re.M,
)
_PLUGIN = re.compile(
    rf"\b(?:id\s*\(?\s*{_Q}([\w.-]+){_Q}\s*\)?|kotlin\s*\(\s*{_Q}([\w-]+){_Q}\s*\)|alias\s*\(\s*(\w+(?:\.\w+)+)\s*\))(?:\s*version\s*\(?\s*(?:{_Q}([^\"']+){_Q}|(\w+)))?"
)
_BOM = re.compile(rf"\bmavenBom\s*\(?\s*(?:{_Q}([^\"'\s]+){_Q}|(\w+(?:\.\w+)+))")
_REFERENCE = re.compile(r"\$\{([^{}]+)\}|\$(\w+(?:\.[a-zA-Z_]\w*)*)")
_SPRING_BOOT, _SPRING_MANAGEMENT = "org.springframework.boot", "io.spring.dependency-management"
#: What a script says about an Android app or library, and about a Kotlin one that is also built for plain Java.
_ANDROID = re.compile(r"^[ \t]*(?:android|androidTarget|androidLibrary)[ \t]*(?:\([^()\n]*\)[ \t]*)?\{|^[ \t]*androidTarget\s*\(", re.M)
#: The Android plugins that build one. Others, such as ``com.android.lint``, serve plain Java too.
_ANDROID_PLUGINS = {f"com.android.{p}" for p in ("application", "library", "dynamic-feature", "test", "kotlin.multiplatform.library")}
_JVM_TARGET = re.compile(r"^[ \t]*jvm[ \t]*[({]", re.M)
#: Plugins that add the Kotlin standard library.
_KOTLIN = (
    "org.jetbrains.kotlin.jvm",
    "org.jetbrains.kotlin.android",
    "org.jetbrains.kotlin.multiplatform",
    "kotlin-android",
)


def _kotlins_own(plugin: str) -> bool:
    return plugin.startswith("org.jetbrains.kotlin.")


_REACT = "com.facebook.react"
#: The JavaScript engines an Android app can have, by the group and name each has had.
_HERMES = ((_REACT, "hermes-android"), (_REACT, "hermes-engine"), ("com.facebook.hermes", "hermes-android"))
_JSC = tuple((g, f"jsc-android{e}") for g in ("io.github.react-native-community", "org.webkit") for e in ("", "-intl"))


def _react_native(npm: Mapping[str, str], properties: Mapping[str, str]) -> dict[Key, Dependency | None]:
    """What React Native's Gradle plugin does: its Android packages follow the version of the npm package."""
    version = npm.get("react-native")
    if version is None:  # a script says "react-native:+", which is not the version it gets
        unused = dict.fromkeys(_JSC) if properties.get("hermesEnabled", "").lower() == "true" else {}
        return {
            (_REACT, n): Dependency(_REACT, n) for n in ("react-native", "react-android", "hermes-android")
        } | unused
    found: dict[Key, Dependency | None] = dict.fromkeys(
        ((_REACT, "react-native"), (_REACT, "react-android")), Dependency(_REACT, "react-android", version)
    )
    if properties.get("hermesEnabled", "true").lower() != "true":
        return {**found, **dict.fromkeys(_HERMES)}
    engine = npm.get("hermes-compiler", "0.0.0")
    if "hermesV1Enabled" in properties:  # another engine than the one npm has the compiler of
        hermes = Dependency(_REACT, "hermes-android")
    elif engine.startswith("0.0.0"):
        hermes = Dependency(_REACT, "hermes-android", version)
    else:
        hermes = Dependency("com.facebook.hermes", "hermes-android", engine)
    return {**found, **dict.fromkeys(_HERMES, hermes), **dict.fromkeys(_JSC)}


#: ``configure(allprojects - project(":platform")) {``
_ALL_BUT_SOME = r"configure\s*\(\s*(?:allprojects|subprojects)(?:\s*-\s*project\s*\([^()\n]*\))+\s*\)"


def _read_gradle(files: ProjectFiles, reader: PomReader, npm: Mapping[str, str]) -> JavaProject | None:
    root = files.root
    project = JavaProject("gradle", root / "build.gradle")
    settings = "\n".join(
        _read_text(p, MAX_MANIFEST_BYTES) or "" for p in files.named("settings.gradle", "settings.gradle.kts")
    )
    paths = files.named("build.gradle", "build.gradle.kts")
    if "buildFileName" in settings:  # spring-core/spring-core.gradle
        paths = [*paths, *sorted(p for e in ("gradle", "gradle.kts") for p in root.glob(f"*/*.{e}") if p.name == f"{p.parent.name}.{e}")]
    own_plugins = _OwnPlugins(files, settings)
    scripts = [
        (p, own_plugins.expand(_with_applied(p, root, _read_script(p))))
        for p in paths
        if p.is_relative_to(root) and not _of_the_build(p.relative_to(root).parts)
    ]
    if not scripts:
        return None
    names = {"rootProject.name": m[1]} if (m := re.search(rf"rootProject\.name\s*=\s*{_Q}([^\"']+)", settings)) else {}
    versions = _version_files(root)
    shared = {**{f"versions.{k}": v for k, v in versions.items()}, **_gradle_properties(root), **names}
    for path, text in sorted(scripts, key=lambda s: len(s[0].parts)):
        if path.parent == root:
            shared.update(_variables(text))
    for path in root.glob("gradle/*.gradle"):
        shared.update(_variables(without_comments(_read_text(path, MAX_MANIFEST_BYTES) or "")))
    catalogs_of = _Catalogs(root, reader, shared)
    plugins: dict[str, str] = {}
    for path, text in scripts:
        for name, version in _plugins(text, catalogs_of(path.parent), shared):
            if version:
                plugins.setdefault(name, version)

    top = next((t for p, t in scripts if p.parent == root), "")
    for_all = "\n".join(_blocks(top, "allprojects") + _blocks(top, "subprojects") + _blocks(top, _ALL_BUT_SOME)) if len(scripts) > 1 else ""
    kotlin = next((v for wanted in (_KOTLIN.__contains__, _kotlins_own) for n, v in plugins.items() if wanted(n)), None)
    modules = _Modules({_folded(m[1]): _folded(m[2]) for m in _PROJECT_FOLDER.finditer(without_comments(settings))})
    #: The scripts of each module, together.
    written: dict[str, list[str]] = {}
    alone: dict[str, str] = {}
    folders: dict[str, str] = {}
    lists = _lists(top)
    everywhere = [
        (path.parent.relative_to(root).as_posix().removeprefix("."), path.parent, text)
        for path, script in scripts
        for text in [_of_tests_named(_without_projects(script))]
    ]
    everywhere += [(name, root / name.strip(":").replace(":", "/"), t) for _, s in scripts for name, t in _projects(s)]
    for folder, directory, text in everywhere:
        catalogs = catalogs_of(directory)
        values = {**shared, **_gradle_properties(directory), **_variables(text)}
        for name, key in _FROM_A_MAP.findall(text) if versions else ():
            if key in versions:
                values.setdefault(name, versions[key])
        # What the top one says of the modules below it is not for itself.
        own = f"{text}\n{for_all}" if folder else _without_blocks(text, "subprojects") if for_all else text
        folders.setdefault(_folded(folder), folder)
        written.setdefault(_folded(folder), []).append(own)
        alone[_folded(folder)] = alone.get(_folded(folder), "") + "\n" + text
        applied = {name for name, _ in _plugins(own, catalogs, values)}
        applied |= set(re.findall(rf"apply\s*\(?\s*plugin\s*[:=]\s*{_Q}([\w.-]+)", own))
        module = modules.setdefault(
            _folded(folder), _GradleModule(values, catalogs, reader, plugins.get(_SPRING_BOOT), modules)
        )
        module.blocks += _blocks(own, "dependencies")
        module.boms += [(m[1], m[2]) for m in _BOM.finditer(own)]
        module.force(own)
        module.lists.update({**lists, **_lists(own)})
        for block in _blocks(own, "configurations"):
            if excluded := frozenset(_exclusions("{" + block, all_lines=True)):
                module.dependencies.append(Dependency("*", "*", exclusions=excluded))
        if _SPRING_MANAGEMENT in applied and _SPRING_BOOT in applied:
            module.boms.insert(0, (None, _SPRING_BOM))
        with_library = values.get("kotlin.stdlib.default.dependency", "").lower() != "false"
        if kotlin and with_library and applied & {*_KOTLIN, "kotlin"} and module.blocks:
            module.dependencies.append(Dependency("org.jetbrains.kotlin", "kotlin-stdlib", kotlin))
            module.stated.setdefault(("org.jetbrains.kotlin", "kotlin-stdlib"), kotlin)
        if "org.jetbrains.kotlin.jvm" not in applied and (applied & _ANDROID_PLUGINS or _ANDROID.search(own)):
            module.platforms_of_java = ("androidJvm", "jvm") if _JVM_TARGET.search(own) else ("androidJvm",)
        module.kotlin = kotlin if applied & {*_KOTLIN, "kotlin"} else module.kotlin
        module.governs = module.governs or "java-platform" in applied or bool(re.search(r"`java-platform`", own))
    conventions = _GradleModule(shared, catalogs_of(root), reader, None, modules)
    others = own_plugins.others()
    extending = _extending("\n".join([*(text for _, text in scripts), *others]))
    for module in (*modules.values(), conventions):
        module.shipping = extending
    for text in others:
        conventions.blocks += _blocks(text, "dependencies")
    if conventions.blocks:
        conventions.load()
        conventions.unread, conventions.projects = 0, {}
        # Without a version it is another part of the build.
        conventions.dependencies = [d for d in conventions.dependencies if d.version]
        modules["the build's own plugins"] = conventions
    for module in modules.values():
        module.load()
    for module in modules.values():
        module.follow([m for m in modules.values() if m.governs and m is not module])
    replaced = _react_native(npm, shared)
    texts = {name: "\n".join(of) for name, of in written.items()}
    publish = {name for name, script in alone.items() if _PUBLISHES.search(script)}
    # Where the modules say themselves that they are published, one that does not is not. Others leave it to a plugin or to another script.
    plain = {n for n in texts if n and not _NAMED_FOR_TESTS.fullmatch(re.split(r"[/:]", folders[n])[-1]) and not any(map(_ONLY_TRIES.fullmatch, re.split(r"[/:]", folders[n])))}
    others_publish = len(plain) > 1 and 2 * len(plain & publish) >= len(plain)
    # What these bring counts when a module that ships needs them.
    tries = {n for n, text in texts.items() if not files.include_tests and _only_tries(folders[n], text, publishes=n in publish, others_publish=others_publish)}
    if not any(modules[n].dependencies or modules[n].projects for n in modules.keys() - tries):
        tries = set()
    project.known, project.left_out = set(modules), tries
    for name, module in modules.items():
        if name in tries:
            continue
        project.unread += module.unread
        project.modules.append(
            Pom(
                group="",
                name="",
                version="",
                dependencies=module.everything(),
                managed=module.managed_with(module.stated),
                managed_in_tests=module.managed_with(module.stated, module.stated_in_tests),
                platforms=module.platforms_of_java,
                constraints=module.platforms,
                forced=module.forced,
                development=module.development,
                replaced=replaced,
            )  # fmt: skip
        )
    return project if project.unread or any(m.dependencies for m in project.modules) else None


_PROJECT = re.compile(rf"^[ \t]*project\s*\(\s*{_Q}(:[\w:.-]+){_Q}\s*\)\s*\{{", re.M)


#: ``resolutionStrategy.force "g:a:1", "g:b:1"``, ``force(libs.a)``, ``force = ["g:a:1"]``.
_FORCED = re.compile(rf"\bforce\s*(?:\(|=\s*\[|\[)?\s*((?:{_Q}[^\"'\s:]+:[^\"'\s]+{_Q}|\w+(?:\.\w+)+)(?:\s*,\s*(?:{_Q}[^\"'\s:]+:[^\"'\s]+{_Q}|\w+(?:\.\w+)+))*)")
#: ``project(":app").projectDir = file("apps/main")``, ``new File(rootDir, "apps/main")``, ``file("$rootDir/apps/main")``.
_PROJECT_FOLDER = re.compile(
    rf"\bproject\s*\(\s*{_Q}(:[\w:.-]+){_Q}\s*\)\s*\.\s*(?:projectDir\s*=|setProjectDir\s*\()\s*(?:new\s+)?(?:\w+\.)*[fF]ile\s*\(\s*(?:[\w.]+\s*,\s*)?"
    rf"{_Q}(?:\$\{{?(?:rootDir|settingsDir|rootProject\.projectDir)\}}?/|\./)?([^\"'$]+){_Q}"
)
_FORCED_ITEM = re.compile(rf"{_Q}([^\"']+){_Q}|(\w+(?:\.\w+)+)")


def _projects(text: str) -> Iterator[tuple[str, str]]:
    """Modules set up from another script: ``project(':core') { ... }``."""
    for m in _PROJECT.finditer(text):
        yield m[1], text[m.end() : _closing(text, m.end())]


def _without_projects(text: str) -> str:
    kept, start = [], 0
    for m in _PROJECT.finditer(text):
        if m.start() >= start:
            kept.append(text[start : m.start()])
            start = _closing(text, m.end()) + 1
    return "".join([*kept, text[start:]])


def _of_tests_named(text: str) -> str:
    """The configurations in a source set or suite of tests under the names that they have elsewhere: ``testImplementation``."""
    kept, start = [], 0
    for m in _TEST_SET.finditer(text):
        if m.start() < start:
            continue
        end = _closing(text, m.end())
        inside = _PLAIN_CONFIGURATION.sub(lambda c: f"test{c[1][0].upper()}{c[1][1:]}", text[m.end() : end])
        kept += [text[start : m.end()], inside]
        start = end
    return "".join([*kept, text[start:]])


def _lists(text: str) -> dict[str, list[str]]:
    """``def logging = [libs.slf4j, "g:a:1"]``, which a configuration can be given as a whole."""
    return {
        name: re.findall(rf"{_Q}[^\"'\s]+{_Q}|\w+(?:\.\w+)+", body)
        for name, body in re.findall(r"\b(\w+)\s*=\s*(?:listOf\(|\[)([^\[\]()]{1,20000})[\])]", text)
        if not re.search(r"\w\s*:\s", body)
    }


def _folded(path: str) -> str:
    """``:platform:my-app``, ``platform/my-app`` and ``projects.platform.myApp`` as one name."""
    return re.sub(r"[^a-z0-9]", "", path.lower())


class _Modules(dict[str, "_GradleModule"]):
    """The modules by their folder. Others may refer to one by a name that it has in ``settings.gradle`` only."""

    def __init__(self, folders: dict[str, str]) -> None:
        super().__init__()
        self._folders = folders

    def called(self, name: str) -> _GradleModule | None:
        return self.get(self._folders.get(name, name))


class _GradleModule:
    """The dependencies one build script declares."""

    def __init__(
        self,
        values: dict[str, str],
        catalogs: dict[str, _Catalog],
        reader: PomReader,
        spring_boot: str | None,
        modules: _Modules,
    ) -> None:
        self.blocks: list[str] = []
        self.lists: dict[str, list[str]] = {}
        #: The version of the Kotlin plugin, which its own libraries follow.
        self.kotlin: str | None = None
        #: Configurations of the build's own that ship, with the scope.
        self.shipping: dict[str, str] = {}
        #: The BOMs it imports, as text or as a name in a version catalog.
        self.boms: list[tuple[str | None, str | None]] = []
        #: Other modules it needs, with the scope.
        self.projects: dict[str, str] = {}
        self._spring_boot = spring_boot
        self._modules = modules
        self._loaded = False
        #: Whether it only lists versions, for the other modules to follow.
        self.governs = False
        self.dependencies: list[Dependency] = []
        #: What only tests and annotation processors need.
        self.development: list[Dependency] = []
        self.managed: dict[Any, Dependency] = {}
        #: Those of an enforced platform, which win over what the module itself says.
        self.enforced: set[Key] = set()
        #: The versions written next to a package, for what ships and for tests.
        self.stated: dict[Key, str] = {}
        self.stated_in_tests: dict[Key, str] = {}
        #: The kinds of Java it is built for.
        self.platforms_of_java: tuple[str, ...] = ("jvm",)
        self.unread = 0
        #: Versions that platforms and constraints ask for.
        self.platforms: dict[Key, str] = {}
        #: ``resolutionStrategy.force``: the version to use, whatever is asked for.
        self.forced: dict[Key, str] = {}
        self._values = values
        self._catalogs = catalogs
        self._reader = reader

    def load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        for text, alias in self.boms:
            for bom in self.read(text, alias):
                self.include(bom)
        for block in self.blocks:
            for constraints in _blocks(block, "constraints"):
                block = block.replace(constraints, "")
                self.declare(constraints, constraint=True)
            self.declare(block)
        # A platform may be named after what it governs.
        self.dependencies = [self._managed(d) for d in self.dependencies]
        self.development = [self._managed(d) for d in self.development]

    def follow(self, platforms: list[_GradleModule]) -> None:
        """Take versions that it leaves out from the project's own platforms: the build's plugins apply them."""
        missing = {d.key for d in (*self.dependencies, *self.development) if d.version is None and d.name != "*"}
        for platform in platforms:
            for key in missing & platform.platforms.keys() - self.managed_keys():
                self._constrain(key, platform.platforms[key])
        self.dependencies = [self._managed(d) for d in self.dependencies]
        self.development = [self._managed(d) for d in self.development]

    def managed_keys(self) -> set[Key]:
        return {(k[0], k[1]) for k in self.managed} | self.platforms.keys()

    def everything(self) -> list[Dependency]:
        """What it declares and what the modules it needs declare, as one project."""
        found = list(self.dependencies)
        waiting, seen = list(self.projects.items()), {id(self)}
        while waiting:
            name, scope = waiting.pop()
            module = self._modules.called(name)
            if module is None or id(module) in seen:
                continue
            seen.add(id(module))
            for key, version in module.platforms.items():
                self._constrain(key, version)
            for dependency in module.dependencies:
                if dependency.scope != "provided" and dependency.name != "*":
                    found.append(replace(self._managed(dependency), scope=scope))
            waiting += [(n, s if scope == "compile" else scope) for n, s in module.projects.items() if s != "provided"]
        return found

    def managed_with(self, *stated: dict[Key, str]) -> dict[Any, Dependency]:
        """The versions that count wherever a package is asked for.

        For Spring's plugin, one written next to a package in this module comes before that of the BOM.
        """
        own = {key: version for one in stated for key, version in one.items() if key not in self.enforced}
        found = {k: replace(d, version=own[d.key]) if d.key in own else d for k, d in self.managed.items()}
        if self.boms:  # one that the BOM does not have, too
            known = {d.key for d in self.managed.values()}
            found |= {(*key, "jar", ""): Dependency(*key, version) for key, version in own.items() if key not in known and not is_range(version)}
        return found

    def _state(self, dependency: Dependency, stated: dict[Key, str]) -> None:
        if dependency.version:
            stated[dependency.key] = max(dependency.version, stated.get(dependency.key, dependency.version), key=gradle_order)

    def include(self, bom: Dependency, *, enforced: bool = False) -> None:
        """Take the versions a BOM lists, as the dependency management plugin does: over any other."""
        pom = self._reader.pom(bom.group, bom.name, bom.version) if bom.version else None
        if pom is None:
            self.unread += 1
            return
        for key, entry in pom.managed.items():
            override = self._overridden(pom, entry)
            self.managed[key] = replace(entry, version=override or entry.version)
            if enforced:
                self.enforced.add(entry.key)

    def _overridden(self, pom: Pom, entry: Dependency) -> str | None:
        """Spring lets a project set a property such as ``jackson.version`` to change what its BOM says."""
        for name, value in pom.properties.items():
            if name.endswith(".version") and value == entry.version and name in self._values:
                return self._values[name]
        return None

    def _constrain(self, key: Key, version: str) -> None:
        """Of several platforms and constraints, the highest version counts."""
        self.platforms[key] = max(version, self.platforms.get(key, version), key=gradle_order)

    def _platform(self, text: str | None, alias: str | None) -> None:
        for bom in self.read(text, alias):
            pom = self._reader.pom(bom.group, bom.name, bom.version) if bom.version else None
            self.unread += pom is None
            for entry in pom.managed.values() if pom is not None else ():
                if entry.version:
                    self._constrain(entry.key, entry.version)

    def declare(self, block: str, *, constraint: bool = False) -> None:
        block = _SEVERAL.sub(lambda m: "\n".join(f"{m[1]} {item}" for item in _ITEM.findall(m[2])), block)
        block = _ADDED.sub(lambda m: self._configuration(m, block), block)
        for m in _DECLARED.finditer(block):
            configuration = m["conf"]
            if scope := self.shipping.get(configuration):
                configuration = {"provided": "compileOnly", "runtime": "runtimeOnly"}.get(scope, "implementation")
            if _OTHER_CONFIGURATION.fullmatch(configuration) and not constraint:
                self._for_development(m)
            governs = m["platform"] is not None and "latform" in m["platform"]  # from whichever configuration all others take in
            if _OTHER_CONFIGURATION.fullmatch(configuration) or not _SHIPPED_CONFIGURATION.fullmatch(configuration) and not governs:
                continue
            if m["platform"] and m["platform"].startswith("testFixtures"):
                continue
            if m["kotlin"]:
                found = Dependency("org.jetbrains.kotlin", f"kotlin-{m['module']}", m["kv"])
                self._state(found, self.stated)
                self.dependencies.append(self._managed(found))
                continue
            text = m["text"]
            if m["map"]:
                parts = dict(re.findall(rf"(group|name|version)\s*[:=]\s*{_Q}([^\"']+)", m["map"]))
                text = ":".join(p for p in (parts.get("group"), parts.get("name"), parts.get("version")) if p)
            if m["project"]:
                name = _folded(m["project"])
                other = self._modules.called(name)
                if m["platform"] and other is not None:  # a java-platform module of the project
                    other.load()
                    for key, version in other.platforms.items():
                        self._constrain(key, version)
                    continue
                runtime = configuration.lower().endswith("runtimeonly")
                kind = "provided" if "compileonly" in configuration.lower() else "runtime" if runtime else "compile"
                self.projects.setdefault(name, kind)
                continue
            if m["alias"] and m["alias"].split(".")[0] in ("project", "files", "gradle", "rootProject"):
                continue
            if m["platform"] and "latform" in m["platform"]:
                if m["platform"].startswith("enforced"):
                    for bom in self.read(text, m["alias"]):
                        self.include(bom, enforced=True)
                else:
                    self._platform(text, m["alias"])
                continue
            if constraint:
                for found in self.read(text, m["alias"]):
                    if found.version:
                        self._constrain(found.key, found.version)
                continue
            scope = "provided" if "compileonly" in configuration.lower() else "compile"
            scope = "runtime" if configuration.lower().endswith("runtimeonly") or configuration == "runtime" else scope
            tail = block[m.end() : m.end() + 1500]
            excluded = frozenset(_exclusions(tail)) if re.match(r"[\s)]*\{", tail) else frozenset()
            entries = [(text, m["alias"])]
            if m["list"]:
                items = self.lists.get(m["list"], [])
                entries = [(i[1:-1], None) if i[0] in "\"'" else (None, i) for i in items]
                if not items and (value := self._values.get(m["list"])):  # def driver = "g:a:1"
                    entries = [(value, None)]
                self.unread += not entries
            for found in (d for entry in entries for d in self.read(*entry)):
                self._state(found, self.stated)
                self.dependencies.append(replace(self._managed(found), scope=scope, exclusions=excluded))

    def _configuration(self, m: re.Match[str], block: str) -> str:
        """``add(name, ...)`` as if the configuration it names were called."""
        name, variable = m[1], m[2]
        if variable:
            name = self._values.get(variable, "")
            # listOf(a, b).forEach { name -> add(name, ...) }
            if not name and (loops := re.findall(rf"listOf\(([^()]*)\)\.forEach\s*\{{\s*{variable}\s*->", block[: m.start()])):
                items = [self._values.get(i.strip(), i.strip(" \"'\n")) for i in loops[-1].split(",")]
                name = next((i for i in items if _SHIPPED_CONFIGURATION.fullmatch(i) and not _OTHER_CONFIGURATION.fullmatch(i)), items[0])
        name = re.sub(r"\$\{[^}]*\}|\$\w+", "x", name or "")
        return f"\n{name}(" if re.fullmatch(r"[a-zA-Z]\w*", name) else m[0]

    def force(self, text: str) -> None:
        """Note the versions that ``resolutionStrategy.force`` names."""
        unread = self.unread
        for named in _FORCED.finditer(text):
            for stated, alias in _FORCED_ITEM.findall(named[1]):
                if alias and alias.split(".")[0] not in self._catalogs:
                    continue
                for found in self.read(stated or None, alias or None):
                    if found.version and not is_range(found.version) and "$" not in found.version:
                        self.forced[found.key] = found.version
        self.unread = unread

    def _for_development(self, m: re.Match[str]) -> None:
        if m["platform"] or m["project"] or m["map"] or m["list"]:
            return
        scope = _PROCESSOR if re.search(r"(?i)kapt|ksp|annotationprocessor", m["conf"]) else "test"
        if m["kotlin"]:
            self.development.append(Dependency("org.jetbrains.kotlin", f"kotlin-{m['module']}", m["kv"], scope=scope))
        elif not m["alias"] or m["alias"].split(".")[0] in self._catalogs:
            unread = self.unread
            for found in self.read(m["text"], m["alias"]):
                self._state(found, self.stated_in_tests)
                self.development.append(replace(found, scope=scope))
            self.unread = unread

    def _managed(self, dependency: Dependency) -> Dependency:
        if dependency.version is None and (version := self.platforms.get(dependency.key)):
            return replace(dependency, version=version)
        if dependency.version is None and self.kotlin and dependency.group == "org.jetbrains.kotlin" and dependency.name.startswith("kotlin-"):
            return replace(dependency, version=self.kotlin)
        return dependency

    def read(self, text: str | None, alias: str | None) -> Iterator[Dependency]:
        """The dependencies written as ``group:name:version`` or as a name in a version catalog."""
        if alias and alias.endswith(_SPRING_BOM):
            if self._spring_boot:
                yield Dependency("org.springframework.boot", "spring-boot-dependencies", self._spring_boot)
            return
        if alias:
            catalog, _, name = alias.partition(".")
            found = self._catalogs[catalog].libraries(name) if catalog in self._catalogs else []
            value = self._values.get(alias)
            if not found and value is None:
                self.unread += 1
                return
            yield from found or self.read(value, None)
            return
        filled = _fill(text or "", self._values, self._catalogs)
        parts = filled.split("@")[0].split(":") if filled else []
        if len(parts) < 2 or not all(re.fullmatch(r"[\w.-]+", p) for p in parts[:2]):
            self.unread += 1
            return
        yield Dependency(parts[0], parts[1], _version(parts[2]) if len(parts) > 2 else None)


class _Catalogs:
    """The version catalogs that a build script may use: those of the nearest build around it, then those of the builds above."""

    def __init__(self, root: Path, reader: PomReader, values: dict[str, str]) -> None:
        self._root = root
        self._reader = reader
        self._values = values
        self._known: dict[Path, dict[str, _Catalog]] = {}

    def __call__(self, folder: Path) -> dict[str, _Catalog]:
        if folder not in self._known:
            above = self(folder.parent) if folder != self._root and folder.is_relative_to(self._root) else {}
            self._known[folder] = {**above, **self._in(folder)}
        return self._known[folder]

    def _in(self, folder: Path) -> dict[str, _Catalog]:
        found = {p.name.removesuffix(".versions.toml"): _Catalog(_toml(p)) for p in sorted(folder.glob("gradle/*.versions.toml"))}
        for name in ("settings.gradle", "settings.gradle.kts"):
            settings = without_comments(_read_text(folder / name, MAX_MANIFEST_BYTES) or "")
            for alias in _MICRONAUT_CATALOG.findall(settings):
                for bom in found["libs"].libraries(_dotted(alias)) if "libs" in found else []:
                    short = re.sub(r"^micronaut-|-bom$", "", bom.name)
                    self._published(found, "mn" + "".join(w.capitalize() for w in short.split("-")), bom)
            for block in _blocks(settings, "versionCatalogs"):
                for start in re.finditer(rf"(?:\b(?:create|register|maybeCreate|named)\s*\(\s*{_Q}(\w+){_Q}\s*\)|^[ \t]*(\w+))\s*\{{", block, re.M):
                    body = block[start.end() : _closing(block, start.end())]
                    if file := re.search(rf"\bfrom\s*\(?\s*(?:\w+\.)*files?\s*\(\s*{_Q}([^\"'$]+)", body):
                        path = (folder / file[1]).resolve()
                        if path.is_relative_to(self._root.resolve()):
                            found[start[1] or start[2]] = _Catalog(_toml(path))
                    elif package := re.search(rf"\bfrom\s*\(?\s*{_Q}([\w.-]+):([\w.-]+):([^\"'\s]+){_Q}", body):
                        version = _fill(package[3], self._values, found)
                        self._published(found, start[1] or start[2], Dependency(package[1], package[2], version))
                    elif data := _stated_catalog(body):
                        found[start[1] or start[2]] = _Catalog(data)
        return found


    def _published(self, found: dict[str, _Catalog], name: str, package: Dependency) -> None:
        """Take the catalog that is a package of its own, as Micronaut's are."""
        if package.version and (text := self._reader.catalog(package.group, package.name, package.version)):
            try:
                found.setdefault(name, _Catalog(tomllib.loads(text)))
            except tomllib.TOMLDecodeError:
                return


#: ``importMicronautCatalog("boms-micronaut-sourcegen")``, of Micronaut's own build plugin: by the name that ``libs`` has for it.
_MICRONAUT_CATALOG = re.compile(rf"\bimportMicronautCatalog\s*\(\s*{_Q}([\w.-]+){_Q}\s*\)")


def _stated_catalog(body: str) -> dict[str, Any]:
    """A catalog written out in ``settings.gradle``, as the file would have it."""
    q = rf"\s*{_Q}([^\"']+){_Q}\s*"
    versions = {m[1]: m[2] for m in re.finditer(rf"\bversion\s*\(?{q},{q}\)?", body)}
    libraries: dict[str, Any] = {m[1]: m[2] for m in re.finditer(rf"\blibrary\s*\(?{q},{q}(?!\s*,)\)?", body)}
    plugins: dict[str, Any] = {}
    for kind, given in (("library", rf"{q},{q},{q}"), ("plugin", rf"{q},{q}")):
        for m in re.finditer(rf"\b{kind}\s*\(?{given}\)?\s*\.\s*(versionRef|version)\s*\(?{q}", body):
            *names, how, version = m.groups()
            stated = {"ref": version} if how == "versionRef" else version
            if kind == "library":
                libraries[names[0]] = {"group": names[1], "name": names[2], "version": stated}
            else:
                plugins[names[0]] = {"id": names[1], "version": stated}
    bundles = {m[1]: re.findall(rf"{_Q}([^\"']+){_Q}", m[2]) for m in re.finditer(rf"\bbundle\s*\(?{q},\s*(?:listOf\s*\(|\[)([^)\]]*)", body)}
    return {"versions": versions, "libraries": libraries, "bundles": bundles, "plugins": plugins} if libraries or plugins else {}


class _Catalog:
    """A version catalog, ``gradle/libs.versions.toml``."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.versions = {k: v for k, value in _dict(data.get("versions")).items() if (v := self._version(value))}
        self._libraries: dict[str, Dependency] = {}
        self._bundles: dict[str, list[str]] = {}
        self.plugins: dict[str, tuple[str, str | None]] = {}
        for alias, value in _dict(data.get("libraries")).items():
            entry = {"module": value} if isinstance(value, str) else _dict(value)
            module = _str(entry.get("module")) or f"{entry.get('group')}:{entry.get('name')}"
            group, _, rest = module.partition(":")
            name, _, version = rest.partition(":")
            if group and name:
                self._libraries[_dotted(alias)] = Dependency(
                    group, name, version or self._version(entry.get("version"))
                )
        for alias, value in _dict(data.get("bundles")).items():
            if isinstance(value, list):
                self._bundles[_dotted(alias)] = [_dotted(v) for v in value if isinstance(v, str)]
        for alias, value in _dict(data.get("plugins")).items():
            entry = (
                {"id": value.partition(":")[0], "version": value.partition(":")[2]}
                if isinstance(value, str)
                else _dict(value)
            )
            if isinstance(entry.get("id"), str):
                self.plugins[_dotted(alias)] = (entry["id"], self._version(entry.get("version")))

    def _version(self, value: Any) -> str | None:
        if isinstance(value, dict):
            reference = value.get("ref")
            if isinstance(reference, str):
                return self.versions.get(reference)
            required, preferred = value.get("strictly") or value.get("require"), value.get("prefer")
            value = f"{required}!!{preferred}" if required and preferred else required or preferred
        return _version(value) if isinstance(value, str) else None

    def libraries(self, name: str) -> list[Dependency]:
        name = name.removesuffix(".get")
        if name.startswith("bundles."):
            return [d for n in self._bundles.get(name[8:], []) if (d := self._libraries.get(n))]
        found = self._libraries.get(name)
        return [found] if found else []


def _version(text: str) -> str | None:
    """A version or a range; ``None`` for one that is not known, such as ``$unknown``."""
    strict, _, preferred = text.partition("!!")
    version = preferred if preferred and is_range(strict) else strict
    return version if is_range(version) or re.fullmatch(r"[\w.+-]*\w", version) else None


def _dotted(alias: str) -> str:
    return re.sub(r"[-_]", ".", alias)


def _fill(text: str, values: dict[str, str], catalogs: dict[str, _Catalog]) -> str:
    def value(m: re.Match[str]) -> str:
        name = (m[1] or m[2]).strip()
        name = re.sub(
            rf"^(?:rootProject\.|project\.)?(?:ext\.|extra\.)?|^(?:property|findProperty)\(\s*{_Q}|{_Q}\s*\)$", "", name
        )
        name = re.sub(rf"^(?:rootProject\.)?(?:ext|extra)?\[\s*{_Q}([^\"']+){_Q}\s*\]$", r"\1", name)
        if version := re.fullmatch(r"(\w+)\.versions\.([\w.]+?)(?:\.get\(\))?", name):
            catalog = catalogs.get(version[1])
            found = {_dotted(k): v for k, v in catalog.versions.items()}.get(version[2]) if catalog else None
            return found or m[0]
        return values.get(name, m[0])

    return substitute(_REFERENCE, value, substitute(_REFERENCE, value, text))


def _variables(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    # versions["scala"] = "2.13.16"
    for name, key, value in re.findall(
        rf"\b(\w+)\s*\[\s*{_Q}([\w.-]+){_Q}\s*\]\s*=\s*(\w+|{_Q}[^\"'$\n]+{_Q})[ \t]*$", text, re.M
    ):
        if name not in ("ext", "extra"):
            found.setdefault(f"{name}.{key}", value.strip("\"'") if value[0] in "\"'" else f"${value}")
    for m in _VARIABLE.finditer(text):
        groups = [g for g in m.groups() if g is not None]
        found.setdefault(groups[0], groups[1])
    # ext { versions = [spring: '6.1'] } and libs += [core: "acme:core:$versions.core"]
    for name, body in re.findall(r"\b(\w+)\s*\+?=\s*\[([^\[\]]{1,20000})\]", text):
        for key, value in re.findall(rf"{_Q}?([\w-]+){_Q}?\s*:\s*{_Q}([^\"']+){_Q}", body):
            found.setdefault(f"{name}.{key}", value)
    return found


#: ``String jackson = versionMap['jackson']``
_FROM_A_MAP = re.compile(rf"\b(\w+)\s*=\s*\w+\[\s*{_Q}([\w.-]+){_Q}\s*\]\s*$", re.M)
#: ``fun DependencyConstraintHandlerScope.apiv(notation: String, versionProp: String = ...) = "api"(notation + ":" + versionProp.v)``
_HELPER = re.compile(
    rf"\bfun\s+[\w.]+\.(\w+)\s*\(\s*(\w+)\s*:\s*String\s*,\s*(\w+)\s*:\s*String\s*=[^=]*?\)\s*=\s*{_Q}(\w+){_Q}\(\s*\2\s*\+\s*{_Q}:{_Q}\s*\+\s*\3\.v\s*\)"
)


def _of_the_build(parts: tuple[str, ...]) -> bool:
    """Whether a script builds the build, or is among the sources of a module."""
    return bool({"buildSrc", "build-logic"} & set(parts)) or any(
        a == "src" and (b in ("main", "test", "resources") or b.endswith("Test")) for a, b in pairwise(parts)
    )


def _read_script(path: Path) -> str:
    text = _without_helpers(without_comments(_read_text(path, MAX_MANIFEST_BYTES) or ""))
    return _CATALOG_CALL.sub(lambda m: "libs." + re.sub(r"[-_]", ".", m[1]), text)


#: ``apply from: "$rootDir/gradle/common.gradle"``, ``apply(from = file("../common.gradle.kts"))``.
_APPLIED = re.compile(rf"\bapply\s*\(?\s*from\s*[:=]\s*(?:(rootProject\s*\.\s*)?(?:\w+\.)*file\s*\(\s*)?{_Q}([^\"'\n]+){_Q}")
_ROOT = re.compile(r"^\$\{?(?:rootDir|(?:project\.)?rootDir|rootProject\.(?:projectDir|rootDir)|rootProject\.layout\.projectDirectory)\}?/")
_HERE = re.compile(r"^\$\{?(?:projectDir|project\.projectDir)\}?/")


def _with_applied(path: Path, root: Path, text: str, seen: frozenset[Path] = frozenset()) -> str:
    """A script with those of the project that it takes in, which declare dependencies for it."""
    parts = [text]
    for from_root, name in _APPLIED.findall(text) if len(seen) < _MAX_APPLIED else ():
        values = _variables(text)
        name = substitute(_REFERENCE, lambda m: values.get(m[1] or m[2], m[0]), name)
        folder = root if from_root or _ROOT.match(name) else path.parent
        file = (folder / _HERE.sub("", _ROOT.sub("", name))).resolve()
        if "$" in str(file) or ":" in name or "node_modules" in file.parts or not file.is_relative_to(root.resolve()):
            continue
        if file != path.resolve() and file not in seen and file.is_file():
            parts.append(_with_applied(file, root, _read_script(file), seen | {path.resolve(), file}))
    return "\n".join(parts)


#: What Gradle's ANTLR plugin adds to ``api``, and what Maven calls provided by the names that Gradle builds give it.
_NAMED = {"antlr": "compile"} | dict.fromkeys(("optional", "provided", "providedCompile", "providedRuntime", "compileOptional"), "provided")
_EXTENDS = re.compile(rf"(?:\b(\w+)|{_Q}(\w+){_Q}\s*\))(?:\s*\.\s*get\(\))?\s*\.\s*extendsFrom\b[ \t]*\(?([^)\n;]*(?:\(\s*{_Q}\w+{_Q}[^\n;]*)?)")


def _extending(text: str) -> dict[str, str]:
    """The configurations of a build's own that one of those that ship takes in: ``implementation.extendsFrom(micronaut)``."""
    links = [(m[1] or m[2], re.findall(r"[a-zA-Z]\w*", re.sub(r"\bconfigurations\b|\bgetByName\b|\bnamed\b|\bget\b", " ", m[3]))) for m in _EXTENDS.finditer(text)]
    found = dict(_NAMED)
    for _ in range(4):
        for target, sources in links:
            kind = found.get(target) or _scope_of(target)
            for name in sources if kind else ():
                if not (_SHIPPED_CONFIGURATION.fullmatch(name) or _OTHER_CONFIGURATION.fullmatch(name)):
                    found[name] = max(kind, found.get(name, "provided"), key=lambda s: _SHIPPED[s])  # type: ignore[arg-type]
    return found


def _scope_of(configuration: str) -> str | None:
    name = configuration.lower()
    if _OTHER_CONFIGURATION.fullmatch(configuration):
        return None
    if name.endswith(("compileonly", "compileonlyapi", "compileclasspath")):
        return "provided"
    if name.endswith(("runtimeonly", "runtimeclasspath")) or name == "runtime":
        return "runtime"
    return "compile" if _SHIPPED_CONFIGURATION.fullmatch(configuration) else None


#: ``libs.findLibrary("androidx-core").get()`` and what projects call their own function for it.
_CATALOG_CALL = re.compile(rf"\b(?:\w+\.)?(?:findLibrary|libsLibrary|library|getLibrary)\s*\(\s*{_Q}([\w.-]+){_Q}\s*\)(?:\s*\.\s*get\(\))?")


class _OwnPlugins:
    """The plugins a build has of its own, in ``buildSrc`` or a build it includes.

    One written as a script, ``build-logic.java.gradle.kts``, is as if it stood
    in the modules that apply it. Of one written as a class it is not known
    which do, so what it adds is taken to be for the whole build.
    """

    def __init__(self, files: ProjectFiles, settings: str) -> None:
        root = files.root.resolve()
        folders = {p.resolve() for pattern in ("buildSrc", "build-logic*", "gradle/buildSrc", "gradle/build-logic*") for p in files.root.glob(pattern)}
        folders |= {(root / name).resolve() for name in re.findall(rf"\bincludeBuild\s*\(?\s*{_Q}([^\"'$\n]+){_Q}", settings)}
        folders = {f for f in folders if f != root and f.is_relative_to(root) and f.is_dir()}
        folders = {f for f in folders if not any(NOT_THE_PRODUCT.fullmatch(p) for p in f.relative_to(root).parts)}
        self._scripts: dict[str, str] = {}
        self._classes: list[str] = []
        found = {p for f in folders for kind in ("*.kt", "*.kts", "*.gradle", "*.groovy", "*.java") for p in f.rglob(f"src/main/**/{kind}")}
        for path in sorted(found)[:_MAX_BUILDS]:
            if name := re.fullmatch(r"(.+)\.gradle(?:\.kts)?", path.name):
                text = _read_script(path)
                package = re.search(r"^package\s+([\w.]+)", text, re.M)
                self._scripts[f"{package[1]}.{name[1]}" if package else name[1]] = text
            elif not re.search(r"(?i)test|benchmark", path.name):
                self._classes.append(_read_script(path))
        self._used: set[str] = set()

    def expand(self, text: str, seen: frozenset[str] = frozenset()) -> str:
        """A build script with those of the plugins that it applies."""
        parts = [text]
        for names in _APPLIES.findall(text) if self._scripts and len(seen) < _MAX_APPLIED else ():
            name = next(filter(None, names))
            script = self._scripts.get(name) or self._scripts.get(name.replace("-", "."))
            if script is not None and name not in seen:
                self._used.add(name)
                seen |= {name}
                parts.append(self.expand(script, seen))
        return "\n".join(parts)

    def others(self) -> list[str]:
        """The sources of the plugins that are not known to be for some modules only."""
        applied = "\n".join(self._classes)
        return self._classes + [text for name, text in self._scripts.items() if name not in self._used and f'"{name}"' in applied]


#: ``id("build-logic.java")``, ``id 'acme.java'``, `` `acme-java` ``, ``apply plugin: "acme.java"``, ``plugins.apply("acme.java")``.
_APPLIES = re.compile(
    rf"\bid\s*\(?\s*{_Q}([\w.-]+){_Q}|^\s*`([\w.-]+)`\s*$|\bapply\s*\(?\s*plugin\s*[:=]\s*{_Q}([\w.-]+){_Q}|\.apply\s*\(\s*{_Q}([\w.-]+){_Q}\s*\)", re.M
)


#: ``compileOnly providers.provider { "g:a:$v" }``
_PROVIDED = re.compile(rf"\b(?:\w+\.)?provider\s*\{{\s*({_Q}[^\"'\n]+{_Q})\s*\}}")
_WORDS = rf"(?:(?:listOf|setOf|arrayOf)\s*\(|\[)(\s*{_Q}[^\"'\n]*{_Q}(?:\s*,\s*{_Q}[^\"'\n]*{_Q})*\s*,?\s*)[)\]]"
#: ``["bcprov", "bcpkix"].each { name ->``, ``listOf("a", "b").forEach {``, ``for (name in names) {``.
_LOOP = re.compile(
    rf"(?:{_WORDS}|\b(\w+))\s*\.\s*(?:each|forEach|all)\s*\{{(?:\s*(\w+)\s*->)?|\bfor\s*\(\s*(?:\w+\s+)?(\w+)\s+in\s+(?:{_WORDS}|(\w+))\s*\)\s*\{{"
)
_NAMED_WORDS = re.compile(rf"\b(?:def|val|var)\s+(\w+)[^=\n]*=\s*{_WORDS}")


def _unrolled(text: str) -> str:
    """The script with each loop over a few names that declares packages written out."""
    lists = {m[1]: m[2] for m in _NAMED_WORDS.finditer(text)}
    added = 0
    for m in reversed(list(_LOOP.finditer(text))):
        words = re.findall(rf"{_Q}([^\"'\n]*){_Q}", m[1] or m[5] or lists.get(m[2] or m[6] or "") or "")
        variable, end = m[3] or m[4] or "it", _closing(text, m.end())
        body = text[m.end() : end]
        used = re.compile(rf"\$\{{{variable}\}}|\${variable}\b(?!\.)")
        if not 0 < len(words) <= 200 or len(body) > 5000 or not re.search(rf"{_Q}[^\"'\n]*:[^\"'\n]*{_Q}", body) or not used.search(body):
            continue
        added += len(words) * len(body) + sum(map(len, words)) * len(used.findall(body))
        if added > _MAX_UNROLLED:
            break
        written = "\n".join(used.sub(lambda _, word=word: word, body) for word in words)  # type: ignore[misc]
        text = f"{text[: m.start()]}\n{written}\n{text[end + 1 :]}"
    return text


def _without_helpers(text: str) -> str:
    """The script with what its own short functions for a package and the property with its version stand for."""
    text = re.sub(r"\$\{\"([\w.-]+)\"\.v\}", r"${\1.version}", text).replace("(constraints)", "constraints")
    for m in reversed(list(re.finditer(rf"\bfindProject\s*\(\s*{_Q}([\w:.-]+){_Q}\s*\)\s*\?\.let\s*\{{", text))):
        end = _closing(text, m.end())
        text = text[: m.start()] + "\n" + re.sub(r"\(\s*it\s*\)", f'(project("{m[1]}"))', text[m.end() : end]) + text[end + 1 :]
    text = _PROVIDED.sub(r"\1", _unrolled(text))
    for block in _blocks(text, "javafx"):  # its plugin adds the modules named there
        modules, version = re.search(r"\bmodules\b[^\n]*", block), re.search(rf"\bversion\s*(?:=|\(|\s)\s*{_Q}([^\"'\n]+){_Q}", block)
        for name in re.findall(rf"{_Q}javafx\.([\w.]+){_Q}", modules[0]) if modules and version else ():
            text += f'\ndependencies {{\n implementation "org.openjfx:javafx-{name.replace(".", "-")}:{version[1]}"\n}}\n'
    for m in list(_HELPER.finditer(text)):
        text = re.sub(
            rf"\b{m[1]}\(\s*{_Q}([\w.-]+:([\w.-]+)){_Q}(?:\s*,\s*{_Q}([\w.-]+){_Q})?\s*\)",
            lambda c, name=m[4]: f'{name}("{c[1]}:${{{c[3] or c[2]}.version}}")',  # type: ignore[misc]
            text,
        )
    return text


def _version_files(root: Path) -> dict[str, str]:
    """The versions that a build keeps in a file of their own and reads itself."""
    found: dict[str, str] = {}
    for name in ("versions.properties", "gradle/versions.properties", "versions.yml", "versions.yaml"):
        text = _read_text(root / name, MAX_MANIFEST_BYTES) if (root / name).is_file() else None
        for key, value in re.findall(r"^([\w.-]+)[ \t]*[:=][ \t]*[\"']?(\d[^\s\"'#]*)", text or "", re.M):
            found.setdefault(key, value)
    return found


def _gradle_properties(directory: Path) -> dict[str, str]:
    text = _read_text(directory / "gradle.properties", MAX_MANIFEST_BYTES) or ""
    return {m[1]: m[2].strip() for m in re.finditer(r"^[ \t]*([\w.-]+)[ \t]*[=:][ \t]*(\S[^\n]*)$", text, re.M)}


def _plugins(text: str, catalogs: dict[str, _Catalog], values: dict[str, str]) -> Iterator[tuple[str, str | None]]:
    for m in _PLUGIN.finditer(text):
        name = m[1] or (f"org.jetbrains.kotlin.{m[2]}" if m[2] else None)
        version = m[4] or values.get(m[5] or "")
        if m[3]:
            catalog, _, alias = m[3].partition(".")
            entry = catalogs[catalog].plugins.get(alias.removeprefix("plugins.")) if catalog in catalogs else None
            name, version = entry or (None, None)
        if name:
            yield name, (_fill(version, values, catalogs) if version else None)


def _exclusions(tail: str, *, all_lines: bool = False) -> Iterator[Key]:
    body = tail[tail.index("{") + 1 :]
    for line in re.findall(r"\bexclude\b[^\n]*", body if all_lines else body.partition("}")[0]):
        parts = dict(re.findall(rf"(group|module)\s*[:=]\s*{_Q}([^\"']+)", line))
        if parts:
            yield parts.get("group", "*"), parts.get("module", "*")


def _blocks(text: str, name: str) -> list[str]:
    """What is between the braces of each ``name { ... }``, except in ``buildscript``."""
    found: list[str] = []
    skip = [(m.start(), _closing(text, m.end())) for m in re.finditer(r"\bbuildscript\s*\{", text)]
    end = 0
    for m in re.finditer(rf"\b{name}\s*\{{", text):
        if m.start() < end or any(a <= m.start() < b for a, b in skip):
            continue
        end = _closing(text, m.end())
        found.append(text[m.end() : end])
    return found


def _without_blocks(text: str, name: str) -> str:
    kept, start = [], 0
    for m in re.finditer(rf"\b{name}\s*\{{", text):
        if m.start() >= start:
            kept.append(text[start : m.start()])
            start = _closing(text, m.end()) + 1
    return "".join([*kept, text[start:]])


def _closing(text: str, start: int) -> int:
    depth = 1
    for m in re.compile(r"[{}]").finditer(text, start):
        depth += 1 if m[0] == "{" else -1
        if depth == 0:
            return m.start()
    return len(text)
