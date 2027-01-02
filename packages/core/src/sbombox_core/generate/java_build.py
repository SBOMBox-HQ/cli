"""Ask a project's own Maven or Gradle build which packages it ships.

Everything else in SBOMBox reads files. This runs the project's code: its build scripts, its plugins and its wrapper.
So it happens only if the user asks for it, with ``sbombox generate --use-build``. What a script works out while it
runs is then known, and packages from a private repository are followed with the sign-in the build already has.

* **Gradle** is given a script that adds one task to each project, which writes down what its class paths resolve to.
  Only what the build needs to start is compiled, such as the plugins in ``buildSrc``. Nothing is written to the
  project except what Gradle itself keeps in ``.gradle`` and ``build``.
* **Maven** is asked with ``dependency:tree``.

The answer is used whole or not at all: a build that fails, or cannot get a package, raises :class:`BuildFailed`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from itertools import takewhile
from pathlib import Path
from typing import Any

from sbombox_core.generate.java import SCOPE
from sbombox_core.generate.lockfiles import LockedPackage, Lockfile

__all__ = ["Answer", "BuildFailed", "ask_gradle", "ask_maven", "build_tool"]

Package = tuple[str, str, str]

_TIMEOUT = 30 * 60
_MAVEN_TREE = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"
#: Which scope counts when a package has several.
_ORDER = {"compile": 3, "runtime": 2, "provided": 1, "system": 1}

_GRADLE_SCRIPT = r"""
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import org.gradle.api.artifacts.result.UnresolvedDependencyResult

def places = new File(System.getProperty('sbombox.answers'))
def withTests = System.getProperty('sbombox.tests') == 'true'
def notShipped = ~/(?i).*(test|debug|benchmark|jmh|fuzz|sample|example|kapt|ksp|annotationprocessor|metadata).*/
def putInside = ~/(?i)(?:dist|bundled?|embed|shaded?|shadow|include|fatjar)(?:lib|libs|libraries|jars?|dependencies|dependency|ded)?|coreLibraryDesugaring/

def reason = { Throwable t ->
  def first = t, seen = 0
  while (t.cause != null && t.cause != t && seen++ < 30) t = t.cause
  (t.message ?: first.message ?: t.class.name).readLines()[0]
}

allprojects { p ->
  p.tasks.create('sbomboxPackages') {
    try { notCompatibleWithConfigurationCache('asks for the packages') } catch (ignored) { }
    doLast {
      def lines = [['P', p.path, p.projectDir.absolutePath]]
      def names = p.configurations.findAll { it.canBeResolved }*.name
      names.each { name ->
        def kind = null
        if (name ==~ /(.*R|r)untimeClasspath/) kind = name ==~ notShipped ? 'test' : 'runtime'
        else if (name ==~ /(.*C|c)ompileClasspath/) kind = name ==~ notShipped ? 'test' : 'compile'
        else if (name ==~ putInside) kind = 'runtime'
        // Spring Boot says what stays out of the archive it makes, such as its developer tools.
        if (name == 'runtimeClasspath' && names.contains('productionRuntimeClasspath')) kind = 'test'
        if (kind == null || (kind == 'test' && !withTests)) return
        try {
          def result = p.configurations.getByName(name).incoming.resolutionResult
          def called = { c -> c.id instanceof ModuleComponentIdentifier ? "${c.id.group}:${c.id.module}:${c.id.version}".toString() : ':' }
          lines << ['C', name, kind]
          result.allComponents.each { c ->
            if (!(c.id instanceof ModuleComponentIdentifier)) return
            def platform = false
            try {
              def kinds = c.variants.collectMany { v -> v.attributes.keySet().findAll { it.name == 'org.gradle.category' }.collect { v.attributes.getAttribute(it).toString() } }
              platform = !kinds.isEmpty() && kinds.every { it.endsWith('platform') }
            } catch (ignored) { }
            lines << [platform ? 'B' : 'N', called(c)]
          }
          result.allDependencies.each { d ->
            if (d instanceof UnresolvedDependencyResult) lines << ['U', d.attempted.toString(), reason(d.failure)]
            else if (d instanceof ResolvedDependencyResult) {
              def only = false
              try { only = d.constraint } catch (ignored) { }
              if (!only) lines << ['D', called(d.from), called(d.selected)]
            }
          }
        } catch (Throwable problem) {
          lines << ['F', name, reason(problem)]
        }
      }
      def file = File.createTempFile('project', '.txt', places)
      file.setText(lines.collect { l -> l.collect { it.toString().replaceAll(/[\t\r\n]/, ' ') }.join('\t') }.join('\n'), 'UTF-8')
    }
  }
}
"""


#: Code for a later Java or for OSGi, which goes into the archive of the main code. Its class path can have older versions.
_BESIDE = re.compile(r"(?:java\d+|osgi)RuntimeClasspath")


class BuildFailed(RuntimeError):
    """The build gave no complete answer; says why, for the user."""


@dataclass
class Answer:
    """What ships according to the build, and what is there for tests only."""

    lock: Lockfile
    development: dict[Package, set[Package]] = field(default_factory=dict)


@dataclass
class _Graph:
    """The packages of one class path, or of one Maven module."""

    scope: dict[Package, str] = field(default_factory=dict)
    links: dict[Package, set[Package]] = field(default_factory=dict)
    #: What the project asks for itself.
    direct: set[Package] = field(default_factory=set)


def build_tool(folder: Path, tool: str, stop: Path, find: Callable[[str], str | None]) -> list[str]:
    """The command that runs ``tool`` for the build in ``folder``: its wrapper, which has the right version, or the installed one.

    The wrapper can be in a folder above, up to ``stop``.
    """
    wrapper = {"gradle": "gradlew", "maven": "mvnw"}[tool]
    for place in (folder, *folder.parents):
        if os.name == "nt":
            for ending in (".bat", ".cmd"):
                if (place / (wrapper + ending)).is_file():
                    return [str(place / (wrapper + ending))]
        elif (place / wrapper).is_file():
            return ["/bin/sh", str(place / wrapper)]  # it may have lost the right to be run
        if place == stop:
            break
    command = {"gradle": "gradle", "maven": "mvn"}[tool]
    if found := find(command):
        return [found]
    raise BuildFailed(f"{command} is not installed, and the project has no {wrapper}")


def _run(command: list[str], folder: Path, tool: str) -> None:
    try:
        done = subprocess.run(command, cwd=folder, capture_output=True, text=True, errors="replace", timeout=_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise BuildFailed(f"{tool} did not finish in {_TIMEOUT // 60} minutes") from exc
    except OSError as exc:
        raise BuildFailed(f"{tool} could not be started: {exc.strerror or exc}") from exc
    if done.returncode:
        raise BuildFailed(f"{tool} stopped: {_reason(done.stdout, done.stderr)}")


_COLOUR = re.compile(r"\x1b\[[0-9;]*m")


def _reason(out: str, err: str) -> str:
    """The line in which the build says what went wrong."""
    lines = [_COLOUR.sub("", line).strip() for line in f"{err}\n{out}".splitlines()]
    lines = [line for line in lines if line]
    for n, line in enumerate(lines):
        if line.startswith("* What went wrong:"):  # Gradle: what failed, then why
            said = list(takewhile(lambda x: not x.startswith("*"), lines[n + 1 :]))
            causes = [x.lstrip("> ") for x in said[1:] if x.startswith(">")]
            return " ".join([*said[:1], *causes[-1:]])[:300].rstrip(".") or line
    errors = [line.removeprefix("[ERROR]").strip() for line in lines if line.startswith(("[ERROR]", "ERROR:"))]
    told = list(takewhile(lambda e: e and not e.startswith(("-> [Help", "To see the full", "Re-run Maven")), errors))
    said_by_maven = re.sub(r"\s*-> \[Help \d+\].*", "", " ".join(told))  # Maven 3.9 gives each cause a line of its own
    return (said_by_maven or (lines[-1] if lines else "it did not say why"))[:500].rstrip(".")


def ask_gradle(folder: Path, command: list[str], left_out: Callable[[str, str], bool], *, tests: bool = False) -> Answer:
    """What the projects of the Gradle build in ``folder`` ship.

    ``left_out`` is told the path of a project, such as ``:app``, and its folder, and says whether it is not part of the software.
    """
    with tempfile.TemporaryDirectory(prefix="sbombox-") as made:
        script, answers = Path(made, "sbombox.gradle"), Path(made, "answers")
        script.write_text(_GRADLE_SCRIPT, encoding="utf-8")
        answers.mkdir()
        _run(
            [*command, "--init-script", str(script), "--quiet", "--console=plain", "--no-daemon",
             f"-Dsbombox.answers={answers}", f"-Dsbombox.tests={str(tests).lower()}",
             "-Dorg.gradle.configuration-cache=false", "-Dorg.gradle.unsafe.isolated-projects=false",
             "-Dorg.gradle.configureondemand=false", "sbomboxPackages"],
            folder, "Gradle",
        )  # fmt: skip
        texts = [p.read_text(encoding="utf-8") for p in sorted(answers.iterdir())]
    if not texts:
        raise BuildFailed("Gradle gave no answer")
    return read_gradle_answers(folder, texts, left_out)


def read_gradle_answers(folder: Path, texts: Iterable[str], left_out: Callable[[str, str], bool]) -> Answer:
    shipped: list[_Graph] = []
    development: list[_Graph] = []
    for text in sorted(texts):  # each starts with the path of its project
        rows = [line.split("\t") for line in text.splitlines()]
        _, path, place = rows[0]
        try:
            where = Path(place).resolve().relative_to(folder.resolve()).as_posix()
        except ValueError:
            where = path
        apart = left_out(path, "" if where == "." else where)
        graphs: dict[str, list[_Graph]] = {"runtime": [], "compile": [], "test": []}
        graph, kind, platforms = _Graph(), "", set[Package]()
        beside: list[_Graph] = []
        for row in rows[1:]:
            if row[0] == "C":
                graph, kind, platforms = _Graph(), row[2], set()
                graphs[kind].append(graph)
                if kind == "runtime" and _BESIDE.fullmatch(row[1]):
                    beside.append(graph)
            elif row[0] == "F" and not apart:
                raise BuildFailed(f"Gradle could not work out {row[1]} of {path}: {row[2].rstrip('.')}")
            elif row[0] == "U" and not apart and kind != "test":
                raise BuildFailed(f"Gradle could not get {row[1]}, which {path} needs: {row[2].rstrip('.')}")
            elif row[0] == "B" and (platform := _package(row[1])):
                platforms.add(platform)
            elif row[0] == "N" and (package := _package(row[1])):
                graph.scope[package] = "runtime"
            elif row[0] == "D" and (target := _package(row[2])) and target not in platforms and target in graph.scope:
                if row[1] == ":":
                    graph.direct.add(target)
                elif (source := _package(row[1])) in graph.scope and source and source != target:
                    graph.links.setdefault(source, set()).add(target)
        if apart:
            development += [g for of in graphs.values() for g in of]
            continue
        main = {p[:2]: p for g in graphs["runtime"] if not any(g is b for b in beside) for p in g.scope}
        for graph in beside:  # in the archive there is one version of each, that of the main class path
            graph.scope = {p: scope for p, scope in graph.scope.items() if main.get(p[:2], p) == p}
        at_run_time = {p for g in graphs["runtime"] for p in g.scope}
        names = {p[:2] for p in at_run_time}
        to_compile = {p for g in graphs["compile"] for p in g.scope}
        for graph in graphs["runtime"]:
            graph.scope = {p: "compile" if p in to_compile else "runtime" for p in graph.scope}
        for graph in graphs["compile"]:
            # Whoever runs the software brings these. Of the others, the version at run time is the one that ships.
            graph.scope = {p: "provided" for p in graph.scope if p[:2] not in names}
        shipped += graphs["runtime"] + graphs["compile"]
        development += graphs["test"]
    return _answer(folder / "build.gradle", shipped, development)


def _package(text: str) -> Package | None:
    parts = text.split(":")
    return (parts[0], parts[1], parts[2]) if len(parts) == 3 and all(parts) else None


def ask_maven(folder: Path, command: list[str], left_out: Callable[[str, str], bool], own: Callable[[str, str], bool]) -> Answer:
    """What the modules of the Maven build in ``folder`` ship. ``left_out`` and ``own`` are told the group and name of one."""
    with tempfile.TemporaryDirectory(prefix="sbombox-") as made:
        answers = Path(made, "tree.json")
        _run(
            [*command, "--batch-mode", "--quiet", "--threads", "1", _MAVEN_TREE, "-DoutputType=json", f"-DoutputFile={answers}", "-DappendOutput=true"],
            folder, "Maven",
        )  # fmt: skip
        text = answers.read_text(encoding="utf-8") if answers.is_file() else ""
    return read_maven_answers(folder, text, left_out, own)


def read_maven_answers(folder: Path, text: str, left_out: Callable[[str, str], bool], own: Callable[[str, str], bool]) -> Answer:
    trees: list[dict[str, Any]] = []
    decoder, at = json.JSONDecoder(), 0
    while (start := text.find("{", at)) >= 0:  # one document for each module, one after the other
        try:
            tree, at = decoder.raw_decode(text, start)
        except ValueError as exc:
            raise BuildFailed("Maven's answer could not be read") from exc
        trees.append(tree)
    if not trees:
        raise BuildFailed("Maven gave no answer")
    modules = {(str(t.get("groupId")), str(t.get("artifactId"))) for t in trees}
    shipped: list[_Graph] = []
    development: list[_Graph] = []
    for tree in trees:
        ships, tests = _Graph(), _Graph()
        waiting: list[tuple[dict[str, Any], Package | None]] = [(c, None) for c in tree.get("children") or []]
        while waiting:
            node, parent = waiting.pop()
            package = (str(node.get("groupId") or ""), str(node.get("artifactId") or ""), str(node.get("version") or ""))
            scope = str(node.get("scope") or "compile")
            if package[:2] in modules or own(*package[:2]):
                package_here = None  # what it brings counts as asked for by the project
            elif not all(package):
                continue
            else:
                package_here = package
                graph = tests if scope == "test" else ships
                if _ORDER.get(scope, 0) >= _ORDER.get(graph.scope.get(package, ""), 0):
                    graph.scope[package] = scope
                if parent is None:
                    graph.direct.add(package)
                else:
                    graph.links.setdefault(parent, set()).add(package)
            waiting += [(c, package_here) for c in node.get("children") or []]
        if left_out(str(tree.get("groupId")), str(tree.get("artifactId"))):
            development += [ships, tests]
        else:
            shipped.append(ships)
            development.append(tests)
    return _answer(folder / "pom.xml", shipped, development)


def _answer(path: Path, shipped: list[_Graph], development: list[_Graph]) -> Answer:
    scopes: dict[Package, str] = {}
    links: dict[Package, set[Package]] = {}
    direct: set[Package] = set()
    for graph in shipped:
        for package, scope in graph.scope.items():
            if _ORDER.get(scope, 0) >= _ORDER.get(scopes.get(package, ""), 0):
                scopes[package] = scope
            links.setdefault(package, set()).update(t for t in graph.links.get(package, ()) if t in graph.scope)
        direct |= graph.direct & graph.scope.keys()

    def named(package: Package) -> tuple[str, str | None]:
        return f"{package[0]}:{package[1]}", package[2]

    lock = Lockfile(path=path, type="maven", graph=True, direct=[named(p) for p in sorted(direct)])
    for package in sorted(scopes):
        lock.packages.append(
            LockedPackage(
                type="maven", namespace=package[0], name=package[1], version=package[2],
                requires=[named(t) for t in sorted(links[package])], properties={SCOPE: scopes[package]},
            )
        )  # fmt: skip
    tests: dict[Package, set[Package]] = {}
    for graph in development:
        for package in graph.scope.keys() - scopes.keys():
            tests.setdefault(package, set()).update(graph.links.get(package, ()))
    return Answer(lock, tests)
