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
from sbombox_core.generate.poms import Dependency, Key, Pom, PomReader, _child, _parse
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE, admits, gradle_order, is_range, maven_order
from sbombox_core.generate.scala import JVM_BUILDS, read_jvm_project

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["JavaProject", "read_java_project"]

_MAX_PACKAGES = 20_000
_MAX_ROUNDS = 100
#: Most builds read in one repository.
_MAX_BUILDS = 200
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
                    needed = found.setdefault((*key, resolution.versions[key]), set())
                    for target in resolution.edges.get(key, ()):
                        if target in resolution.versions:
                            needed.add((*target, resolution.versions[target]))
                            waiting.append(target)
            if len(found) > _MAX_PACKAGES:
                break
        return found

    def resolve(self, reader: PomReader, pool: ThreadPoolExecutor) -> Lockfile:
        """Every package a release contains, as a lockfile would list them."""
        lock = Lockfile(path=self.path, type="maven", graph=True, direct=[])
        own = {(m.group, m.name) for m in self.modules}
        found: dict[tuple[str, str, str], LockedPackage] = {}
        for module in self.modules:
            resolution = _Resolution(module, reader, pool, own, nearest=self.tool in ("maven", "leiningen"))
            for key, scope in resolution.shipped().items():
                version = resolution.versions[key]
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
                for target in resolution.edges.get(key, ()):
                    edge = (f"{target[0]}:{target[1]}", resolution.versions.get(target))
                    if target in resolution.kept and edge not in known:
                        package.requires.append(edge)
            assert lock.direct is not None
            for key in resolution.direct:
                if (
                    key in resolution.kept
                    and (d := (f"{key[0]}:{key[1]}", resolution.versions[key])) not in lock.direct
                ):
                    lock.direct.append(d)
            self.unresolved |= resolution.unknown
            if len(found) > _MAX_PACKAGES:
                break
        lock.packages = list(found.values())
        self.unresolved -= {(group, name) for group, name, _ in found}
        return lock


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
                    better = self._reader.newest(ranges, key, maven_order)
                if better:
                    break
            self._settled[key] = better
            changed = changed or better is not None
        return changed

    def _poms(self, wanted: Iterable[tuple[Key, str]]) -> list[Pom | None]:
        """Read together, as one waits for the network."""

        def read(item: tuple[Key, str]) -> Pom | None:
            (group, name), version = item
            return self._reader.pom(group, name, version)

        return list(self._pool.map(read, wanted))

    def _nearest(self) -> None:
        """Maven: level by level, the first version met is the one used."""
        managed = {(k[0], k[1]): d for k, d in reversed(self._module.managed.items()) if k[2:] == ("jar", "")}
        level: list[tuple[Key, str, frozenset[Key]]] = []
        for dependency in self._module.dependencies:
            if dependency.key in self._own and dependency.key != (self._module.group, self._module.name):
                level += self._through_module(dependency, managed)
            else:
                level += self._meet(None, dependency, dependency.exclusions, dependency.version)
        while level and len(self.versions) < _MAX_PACKAGES:
            following: list[tuple[Key, str, frozenset[Key]]] = []
            for (key, _, excluded), pom in zip(level, self._poms((k, v) for k, v, _ in level), strict=True):
                pom = self._relocation(key, pom)
                for dependency in pom.dependencies if pom is not None else ():
                    if not _follows(dependency) or _excluded(dependency.key, excluded):
                        continue
                    rule = managed.get(dependency.key)
                    if rule is not None:
                        dependency = replace(
                            dependency, version=rule.version or dependency.version, scope=rule.scope or dependency.scope
                        )
                        excluded_below = excluded | dependency.exclusions | rule.exclusions
                    else:
                        excluded_below = excluded | dependency.exclusions
                    if dependency.scope in ("test", "provided", "system"):
                        continue
                    following += self._meet(key, dependency, excluded_below, dependency.version)
            level = following

    def _through_module(self, dependency: Dependency, managed: dict[Key, Dependency]) -> list[Any]:
        """Another module of the project brings its own packages; it is not one itself."""
        found: list[Any] = []
        waiting, seen = deque([dependency]), {dependency.key}
        while waiting:
            module = waiting.popleft()
            pom = self._reader.pom(*module.key, module.version or self._module.version)
            for inner in pom.dependencies if pom is not None else ():
                if (
                    not _follows(inner)
                    or inner.scope in ("test", "provided")
                    or _excluded(inner.key, module.exclusions)
                ):
                    continue
                if inner.key in self._own:
                    if inner.key not in seen:
                        seen.add(inner.key)
                        waiting.append(inner)
                    continue
                rule = managed.get(inner.key)
                version = rule.version if rule is not None and rule.version else inner.version
                scope = "runtime" if module.scope == "runtime" else inner.scope
                if module.scope in ("test", "provided"):
                    scope = module.scope
                found += self._meet(None, replace(inner, scope=scope), inner.exclusions | module.exclusions, version)
        return found

    def _meet(
        self, source: Key | None, dependency: Dependency, excluded: frozenset[Key], version: str | None
    ) -> list[tuple[Key, str, frozenset[Key]]]:
        """Record that ``source`` needs ``dependency``; returns it when it is new, to look into."""
        key = dependency.key
        if key in self._own:
            return []
        self._link(source, key, dependency.scope or "compile")
        if version is not None:
            self._asked.setdefault(key, []).append(version)
        if key in self.versions:
            return []
        if is_range(version):
            version = self._reader.newest([version or ""], key, maven_order)
        version = self._settled.get(key) or version
        if version is None:
            if dependency.scope != "test":
                self.unknown.add(key)
            return []
        self.versions[key] = version
        return [(key, version, excluded)]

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
        """Jackson's modules tell Gradle, not Maven, to use the others in the version of their BOM or higher."""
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
                narrow = self._scopes[key, target]
                waiting.append((target, narrow if _SHIPPED[narrow] < _SHIPPED[scope] else scope))
        self.kept = set(found)
        return found


#: The first Jackson whose Gradle metadata names its BOM.
_ALIGNED_FROM = gradle_order("2.12.0")


def _follows(dependency: Dependency) -> bool:
    return not dependency.optional and dependency.type != "pom" and dependency.classifier not in ("sources", "javadoc")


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
    return found[:_MAX_BUILDS]


def read_java_project(
    files: ProjectFiles, reader: PomReader, npm: Mapping[str, str] | None = None
) -> JavaProject | None:
    """The Maven, Gradle, sbt, Mill or Clojure project at the root of ``files``; ``None`` if it has neither, or has a lockfile.

    ``npm`` has the versions of React Native's npm packages, for an app that is built with it.
    """
    root = files.root
    if (root / "pom.xml").is_file():
        return _read_maven(root, reader)
    names = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    if any((root / n).is_file() for n in names) and not files.named("gradle.lockfile"):
        return _read_gradle(files, reader, npm or {})
    return read_jvm_project(root)


def _read_maven(root: Path, reader: PomReader) -> JavaProject | None:
    paths: list[Path] = []
    waiting = deque([root / "pom.xml"])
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
    modules = [pom for path in paths if (pom := reader.file(path)) is not None]
    return JavaProject("maven", root / "pom.xml", modules) if modules else None


# Gradle

_Q = r"[\"']"
_WORD = r"[\w.\[\]\"'-]+"
#: ``implementation 'g:a:v'``, ``api(libs.x.y)``, ``runtimeOnly(platform("g:a:v"))``, ``implementation project(':x')``.
_DECLARED = re.compile(
    rf"(?:^|;)\s*(?:add\s*\(\s*)?{_Q}?(?P<conf>[a-zA-Z]\w*){_Q}?\s*[(,\s]\s*"
    rf"(?P<platform>(?:enforcedPlatform|platform|testFixtures|dependencies\.\w+)\s*\(?\s*)?"
    rf"(?:{_Q}(?P<text>[^\"'\s]+(?:\s[^\"'\n]*[\])\[](?:!![\w.+-]+)?)?){_Q}"
    rf"|(?P<kotlin>kotlin)\s*\(\s*{_Q}(?P<module>[\w-]+){_Q}(?:\s*,\s*{_Q}(?P<kv>[^\"']+){_Q})?"
    rf"|(?:project\s*\(\s*(?:path\s*[:=]\s*)?{_Q}|projects\.)(?P<project>[\w:.-]+)"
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
    r"(?i)(?:.*(?:implementation|api|runtimeonly|compileonly|compileonlyapi)|compile|runtime)"
)
_OTHER_CONFIGURATION = re.compile(
    r"(?i)(?:.*test|androidtest|debug|developmentonly|kapt|ksp|annotationprocessor|benchmark|jmh).*"
)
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
#: Plugins that add the Kotlin standard library.
_KOTLIN = (
    "org.jetbrains.kotlin.jvm",
    "org.jetbrains.kotlin.android",
    "org.jetbrains.kotlin.multiplatform",
    "kotlin-android",
)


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


def _read_gradle(files: ProjectFiles, reader: PomReader, npm: Mapping[str, str]) -> JavaProject | None:
    root = files.root
    project = JavaProject("gradle", root / "build.gradle")
    scripts = [
        (p, without_comments(_read_text(p, MAX_MANIFEST_BYTES) or ""))
        for p in files.named("build.gradle", "build.gradle.kts")
        if p.is_relative_to(root) and not {"buildSrc", "build-logic", "src"} & set(p.relative_to(root).parts)
    ]
    if not scripts:
        return None
    settings = "\n".join(
        _read_text(p, MAX_MANIFEST_BYTES) or "" for p in files.named("settings.gradle", "settings.gradle.kts")
    )
    names = {"rootProject.name": m[1]} if (m := re.search(rf"rootProject\.name\s*=\s*{_Q}([^\"']+)", settings)) else {}
    shared = {**_gradle_properties(root), **names}
    for path, text in sorted(scripts, key=lambda s: len(s[0].parts)):
        if path.parent == root:
            shared.update(_variables(text))
    for path in root.glob("gradle/*.gradle"):
        shared.update(_variables(without_comments(_read_text(path, MAX_MANIFEST_BYTES) or "")))
    catalogs = {p.name.removesuffix(".versions.toml"): _Catalog(_toml(p)) for p in root.glob("gradle/*.versions.toml")}
    plugins: dict[str, str] = {}
    for _, text in scripts:
        for name, version in _plugins(text, catalogs, shared):
            if version:
                plugins.setdefault(name, version)

    top = next((t for p, t in scripts if p.parent == root), "")
    for_all = "\n".join(_blocks(top, "allprojects") + _blocks(top, "subprojects")) if len(scripts) > 1 else ""
    kotlin = next((v for n, v in plugins.items() if n in _KOTLIN), None)
    modules: dict[str, _GradleModule] = {}
    lists = _lists(top)
    everywhere = [
        (path.parent.relative_to(root).as_posix().removeprefix("."), path.parent, text)
        for path, script in scripts
        for text in [_without_projects(script)]
    ]
    everywhere += [(name, root / name.strip(":").replace(":", "/"), t) for _, s in scripts for name, t in _projects(s)]
    for folder, directory, text in everywhere:
        values = {**shared, **_gradle_properties(directory), **_variables(text)}
        own = text if not folder else f"{text}\n{for_all}"
        applied = {name for name, _ in _plugins(own, catalogs, values)}
        applied |= set(re.findall(rf"apply\s*\(?\s*plugin\s*[:=]\s*{_Q}([\w.-]+)", own))
        module = modules.setdefault(
            _folded(folder), _GradleModule(values, catalogs, reader, plugins.get(_SPRING_BOOT), modules)
        )
        module.blocks += _blocks(own, "dependencies")
        module.boms += [(m[1], m[2]) for m in _BOM.finditer(own)]
        module.lists.update({**lists, **_lists(own)})
        for block in _blocks(own, "configurations"):
            if excluded := frozenset(_exclusions("{" + block, all_lines=True)):
                module.dependencies.append(Dependency("*", "*", exclusions=excluded))
        if _SPRING_MANAGEMENT in applied and _SPRING_BOOT in applied:
            module.boms.insert(0, (None, _SPRING_BOM))
        if kotlin and applied & {*_KOTLIN, "kotlin"} and module.blocks:
            module.dependencies.append(Dependency("org.jetbrains.kotlin", "kotlin-stdlib", kotlin))
    for module in modules.values():
        module.load()
    replaced = _react_native(npm, shared)
    for module in modules.values():
        project.unread += module.unread
        project.modules.append(
            Pom(
                group="",
                name="",
                version="",
                dependencies=module.everything(),
                managed=module.managed,
                constraints=module.platforms,
                development=module.development,
                replaced=replaced,
            )  # fmt: skip
        )
    return project if any(m.dependencies for m in project.modules) else None


_PROJECT = re.compile(rf"^[ \t]*project\s*\(\s*{_Q}(:[\w:.-]+){_Q}\s*\)\s*\{{", re.M)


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


class _GradleModule:
    """The dependencies one build script declares."""

    def __init__(
        self,
        values: dict[str, str],
        catalogs: dict[str, _Catalog],
        reader: PomReader,
        spring_boot: str | None,
        modules: dict[str, _GradleModule],
    ) -> None:
        self.blocks: list[str] = []
        self.lists: dict[str, list[str]] = {}
        #: The BOMs it imports, as text or as a name in a version catalog.
        self.boms: list[tuple[str | None, str | None]] = []
        #: Other modules it needs, with the scope.
        self.projects: dict[str, str] = {}
        self._spring_boot = spring_boot
        self._modules = modules
        self._loaded = False
        self.dependencies: list[Dependency] = []
        #: What only tests and annotation processors need.
        self.development: list[Dependency] = []
        self.managed: dict[Any, Dependency] = {}
        self.unread = 0
        #: Versions that platforms and constraints ask for.
        self.platforms: dict[Key, str] = {}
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

    def everything(self) -> list[Dependency]:
        """What it declares and what the modules it needs declare, as one project."""
        found = list(self.dependencies)
        waiting, seen = list(self.projects.items()), {id(self)}
        while waiting:
            name, scope = waiting.pop()
            module = self._modules.get(name)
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

    def include(self, bom: Dependency) -> None:
        """Take the versions a BOM lists, as the dependency management plugin does: over any other."""
        pom = self._reader.pom(bom.group, bom.name, bom.version) if bom.version else None
        if pom is None:
            self.unread += 1
            return
        for key, entry in pom.managed.items():
            override = self._overridden(pom, entry)
            self.managed[key] = replace(entry, version=override or entry.version)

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
            if _OTHER_CONFIGURATION.fullmatch(configuration) and not constraint:
                self._for_development(m)
            if _OTHER_CONFIGURATION.fullmatch(configuration) or not _SHIPPED_CONFIGURATION.fullmatch(configuration):
                continue
            if m["platform"] and m["platform"].startswith("testFixtures"):
                continue
            if m["kotlin"]:
                self.dependencies.append(
                    self._managed(Dependency("org.jetbrains.kotlin", f"kotlin-{m['module']}", m["kv"]))
                )
                continue
            text = m["text"]
            if m["map"]:
                parts = dict(re.findall(rf"(group|name|version)\s*[:=]\s*{_Q}([^\"']+)", m["map"]))
                text = ":".join(p for p in (parts.get("group"), parts.get("name"), parts.get("version")) if p)
            if m["project"]:
                name = _folded(m["project"])
                other = self._modules.get(name)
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
                        self.include(bom)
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

    def _for_development(self, m: re.Match[str]) -> None:
        if m["platform"] or m["project"] or m["map"] or m["list"]:
            return
        scope = _PROCESSOR if re.search(r"(?i)kapt|ksp|annotationprocessor", m["conf"]) else "test"
        if m["kotlin"]:
            self.development.append(Dependency("org.jetbrains.kotlin", f"kotlin-{m['module']}", m["kv"], scope=scope))
        elif not m["alias"] or m["alias"].split(".")[0] in self._catalogs:
            unread = self.unread
            self.development += [replace(d, scope=scope) for d in self.read(m["text"], m["alias"])]
            self.unread = unread

    def _managed(self, dependency: Dependency) -> Dependency:
        if dependency.version is None and (version := self.platforms.get(dependency.key)):
            return replace(dependency, version=version)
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

    return _REFERENCE.sub(value, _REFERENCE.sub(value, text))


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


def _closing(text: str, start: int) -> int:
    depth = 1
    for m in re.compile(r"[{}]").finditer(text, start):
        depth += 1 if m[0] == "{" else -1
        if depth == 0:
            return m.start()
    return len(text)
