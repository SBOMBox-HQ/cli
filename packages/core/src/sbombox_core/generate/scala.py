"""What sbt, Mill, Leiningen and the Clojure tools are told to use, for :mod:`sbombox_core.generate.java` to resolve.

Their build files are programs, or data in a program's notation: only the
usual ways of naming a package are read, and nothing is run. Tests are left out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES
from sbombox_core.generate.poms import Dependency, Key, Pom
from sbombox_core.generate.python import _read_text

if TYPE_CHECKING:
    from sbombox_core.generate.java import JavaProject

__all__ = ["JVM_BUILDS", "read_jvm_project", "repositories"]

JVM_BUILDS = ("build.sbt", "build.mill", "build.sc", "project.clj", "deps.edn")

#: Groups that are only for tests, for a build that lists them among the rest.
_TEST_GROUPS = re.compile(
    r"org\.scalatest(?:plus.*)?|org\.scalameta/munit.*|org\.typelevel/(?:munit|scalacheck|weaver|cats-effect-testing|discipline).*|"
    r"org\.scalacheck|org\.specs2|org\.mockito|junit|org\.junit.*|com\.lihaoyi/utest|com\.disneystreaming|org\.testcontainers|"
    r"com\.dimafeng|com\.github\.sbt/junit-interface|com\.novocode|eu\.monniauxd|qa\.hedgehog|dev\.zio/zio-test.*|"
    r".*/.*(?:-testkit|-test-kit|-test)(?:_.*)?|com\.softwaremill\.diffx|org\.wiremock|com\.github\.tomakehurst"
)


def read_jvm_project(root: Path) -> JavaProject | None:
    """The sbt, Mill or Clojure project in ``root``; ``None`` if it has none of these."""
    if (root / "build.sbt").is_file():
        return _sbt(root)
    if (root / "build.mill").is_file() or (root / "build.sc").is_file():
        return _mill(root)
    if (root / "deps.edn").is_file() or (root / "project.clj").is_file():
        return _clojure(root)
    return None


def _project(
    tool: str, path: Path, dependencies: list[Dependency], unread: int, tests: Sequence[Dependency] = ()
) -> JavaProject | None:
    from sbombox_core.generate.java import JavaProject

    kept = [d for d in dependencies if not (_TEST_GROUPS.fullmatch(d.group) or _TEST_GROUPS.fullmatch(f"{d.group}/{d.name}"))]
    if not kept:
        return None
    others = [*(d for d in dependencies if d not in kept), *tests]
    module = Pom(group="", name="", version="", dependencies=kept, development=others)
    return JavaProject(tool, path, modules=[module], unread=unread)


def _read(path: Path) -> str:
    return _read_text(path, MAX_MANIFEST_BYTES) or ""


# ------------------------------------------------------------------ Scala


class _Values:
    """The constants of a build: ``val jetty = "10.0"``, alone and inside the object they are in."""

    def __init__(self, text: str) -> None:
        self._found: dict[str, str] = {}
        self._several: dict[str, set[str]] = {}
        stack: list[tuple[int, str]] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            depth = len(line) - len(line.lstrip())
            while stack and stack[-1][0] >= depth:
                stack.pop()
            if m := re.match(r"\s*(?:private\s+|implicit\s+|case\s+|lazy\s+)*object\s+(\w+)", line):
                stack.append((depth, m[1]))
            for name, value in re.findall(
                r"\b(?:val|def|var)\s+(\w+)(?:\s*:\s*\w+)?\s*=\s*(s?\"[^\"\n]*\"|[A-Za-z_][\w.]*)\s*(?:$|[;}]|//)", line
            ):
                self._several.setdefault(name, set()).add(value)
                for start in range(len(stack) + 1):
                    self._found[".".join([*(n for _, n in stack[start:]), name])] = value

    def get(self, text: str, place: str = "", depth: int = 0) -> str | None:
        """The string ``text`` stands for: a literal, perhaps with ``$name`` in it, or a name."""
        text = text.strip()
        if m := re.fullmatch(r's?"([^"]*)"', text):
            if not text.startswith("s"):
                return m[1]
            whole = True

            def fill(f: re.Match[str]) -> str:
                nonlocal whole
                value = self.get(f[1] or f[2], place, depth + 1) if depth < 10 else None
                whole = whole and value is not None
                return value or ""

            filled = re.sub(r"\$\{\s*([\w.]+)\s*\}|\$(\w+)", fill, m[1])
            return filled if whole and "$" not in filled else None
        text = text.removesuffix(".value")
        for name in (f"{place}.{text}" if place else text, text):
            if name in self._found and depth < 10:
                return self.get(self._found[name], place, depth + 1)
        last = text.rpartition(".")[2]
        if len(self._several.get(last, ())) == 1 and last != "version" and depth < 10:
            return self.get(next(iter(self._several[last])), place, depth + 1)
        return None


_TERM = r"(s?\"[^\"\n]*\"|[A-Za-z_][\w.]*)"
_SBT = re.compile(
    rf"{_TERM}\s*(%%%?|%)\s*{_TERM}\s*%\s*{_TERM}"
    rf"(?:\s*%\s*(\"[^\"\n]*\"|[A-Z]\w+(?:\s*,\s*[A-Z]\w+)*|s\"[^\"\n]*\"))?"
)
_SCALA_LIBRARY = ("org.scala-lang", "scala-library")


def _without_comments(text: str) -> str:
    from sbombox_core.generate.gradle import without_comments

    return without_comments(text)


def _suffix(scala: str | None) -> str:
    if scala is None:
        return "_2.13"
    return "_3" if scala.startswith("3") else "_" + ".".join(scala.split(".")[:2])


def _sbt(root: Path) -> JavaProject | None:
    from sbombox_core.generate.lockfiles import NOT_THE_PRODUCT

    build = _without_comments(_read(root / "build.sbt"))
    nested = [p for p in sorted(root.glob("*/build.sbt")) if not NOT_THE_PRODUCT.fullmatch(p.parent.name)]
    texts = [build, *(_without_comments(_read(p)) for p in nested)]
    texts += [_without_comments(_read(p)) for p in [*root.glob("project/*.scala"), *root.glob("project/*/*.scala")][:200]]
    text = "\n".join(texts)
    values = _Values(text)
    plugins = "\n".join(_without_comments(_read(p)) for p in root.glob("project/*.sbt"))
    scala = _scala_version(text, values)
    dependencies: list[Dependency] = []
    tests: list[Dependency] = []
    unread = 0
    lines = text.splitlines(keepends=True)
    offset = 0
    stack: list[tuple[int, str]] = []
    places: list[tuple[int, str]] = []
    for line in lines:  # where each object starts, for the names inside it
        depth = len(line) - len(line.lstrip())
        if line.strip():
            while stack and stack[-1][0] >= depth:
                stack.pop()
            if m := re.match(r"\s*(?:private\s+|lazy\s+)*object\s+(\w+)", line):
                stack.append((depth, m[1]))
        places.append((offset, ".".join(n for _, n in stack)))
        offset += len(line)
    index = 0
    for m in _SBT.finditer(text):
        while index + 1 < len(places) and places[index + 1][0] <= m.start():
            index += 1
        place = places[index][1]
        before = text[max(0, m.start() - 40) : m.start()]
        if re.search(r"(?:addSbtPlugin|addCompilerPlugin|compilerPlugin)\s*\(\s*\(?\s*$", before) or m[1] == "sbtPlugin":
            continue
        after = text[m.end() : m.end() + 60]
        kinds = [k.strip().strip('"').partition("->")[0].lower() for k in re.split(r"[;,]", (m[5] or "").strip('s"'))]
        only_tests = bool(m[5]) and all(re.fullmatch(r"(?:integration)?test|it|plugin|scalafix.*|docs?|.*tool|bench(?:mark)?|jmh", k) for k in kinds)
        group, name, version = (values.get(t, place) for t in (m[1], m[3], m[4]))
        if not group or not name or not version:
            unread += not only_tests
            continue
        suffix = _suffix(scala) if m[2] != "%" else ""
        if suffix and "for3Use2_13" in after:
            suffix = "_2.13"
        elif "CrossVersion.full" in after and scala:
            suffix = f"_{scala}"
        scope = "provided" if kinds[0] in ("provided", "optional") else "runtime" if kinds[0] == "runtime" else "compile"
        (tests if only_tests else dependencies).append(Dependency(group, name + suffix, version, scope, exclusions=_excluded(after)))
    dependencies += _play(text, plugins, values, _suffix(scala))
    if not dependencies and scala is None:
        return None
    if scala:
        dependencies.insert(0, _library(scala))
    return _project("sbt", root / "build.sbt", dependencies, unread, tests)


def _library(scala: str) -> Dependency:
    name = "scala3-library_3" if scala.startswith("3") else _SCALA_LIBRARY[1]
    return Dependency(_SCALA_LIBRARY[0], name, scala, "compile")


def _scala_version(text: str, values: _Values) -> str | None:
    for m in re.finditer(rf"\bscalaVersion(?:\s+in\s+\w+)?\s*:?=\s*{_TERM}", text):
        if (value := values.get(m[1])) and re.fullmatch(r"\d+\.\d+\.\d+[\w.-]*", value):
            return value
    m2 = re.search(rf"\bcrossScalaVersions\s*:?=\s*(?:Seq|List)\s*\(\s*{_TERM}", text)
    value = values.get(m2[1]) if m2 else None
    return value if value and re.fullmatch(r"\d+\.\d+\.\d+[\w.-]*", value) else None


def _excluded(text: str) -> frozenset[Key]:
    text = re.split(r",\s*\n|\n\s*\n|\)\s*\n", text)[0]
    return frozenset(re.findall(r'exclude\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"', text))


#: What a Play application gets from its plugin, and what the short names in its build stand for.
_PLAY = {"guice": "play-guice", "ws": "play-ahc-ws", "jdbc": "play-jdbc", "evolutions": "play-jdbc-evolutions",
         "caffeine": "play-caffeine-cache", "ehcache": "play-ehcache", "filters": "play-filters-helpers",
         "javaJpa": "play-java-jpa", "javaJdbc": "play-java-jdbc", "javaWs": "play-ahc-ws", "openId": "play-openid",
         "javaForms": "play-java-forms", "cacheApi": "play-cache", "clusterSharding": "play-cluster-sharding"}  # fmt: skip


def _play(text: str, plugins: str, values: _Values, suffix: str) -> Iterator[Dependency]:
    m = re.search(rf'"(org\.playframework|com\.typesafe\.play)"\s*%\s*"sbt-plugin"\s*%\s*{_TERM}', plugins)
    kinds = set(re.findall(r"\b(PlayScala|PlayJava|PlayService|PlayMinimalJava|PlayWeb)\b", text))
    version = (values.get(m[2]) or _Values(plugins).get(m[2])) if m else None
    if m is None or not kinds or not version:
        return
    server = "play-pekko-http-server" if m[1] == "org.playframework" else "play-akka-http-server"
    names = ["play", "play-server", "play-logback", server, "play-filters-helpers"]
    if kinds & {"PlayJava", "PlayMinimalJava"}:
        names += ["play-java", "play-java-forms"]
    for listed in re.findall(r"libraryDependencies\s*\+{1,2}=\s*((?:Seq|List)?\s*\((?:[^()]|\([^()]*\))*\)|\w+)", text):
        words = set(re.findall(r"(?<![\w\".%])(\w+)(?![\w\".(])", re.sub(r'"[^"]*"', '""', listed)))
        names += [_PLAY[w] for w in _PLAY if w in words]
    for name in dict.fromkeys(names):
        yield Dependency(m[1], name + suffix, version, "compile")


def _mill(root: Path) -> JavaProject | None:
    from sbombox_core.generate.lockfiles import NOT_THE_PRODUCT

    main = next(p for n in ("build.mill", "build.sc") if (p := root / n).is_file())
    others = [p for g in ("*/package.mill", "mill-build/src/**/*.scala", "*.mill", "*.sc") for p in root.glob(g) if p != main]
    others = [p for p in others if not any(NOT_THE_PRODUCT.fullmatch(f) for f in p.relative_to(root).parts[:-1])]
    whole = [_without_comments(_read(p)) for p in [main, *others[:200]]]
    text = "\n".join(map(_without_tests, whole))
    values = _Values(text)
    scala = next(
        (v for m in re.finditer(rf"\bscalaVersion\s*=\s*(?:T\s*\{{)?\s*{_TERM}", text) if (v := values.get(m[1])) and v[0].isdigit()),
        None,
    )
    dependencies = [_library(scala)] if scala else []
    tests: list[Dependency] = []
    unread = 0
    shipped = re.findall(r'\b(?:mvn|ivy)"([^"\n]+)"', text)
    tested = [t for t in re.findall(r'\b(?:mvn|ivy)"([^"\n]+)"', "\n".join(whole)) if t not in shipped]
    for full, listed in [*((t, dependencies) for t in shipped), *((t, tests) for t in tested)]:
        value = values.get(f's"{full}"')
        m = re.fullmatch(r"([\w.-]+)(:{1,3})([\w.-]+)(::?)([^:;\s]+)(;.*)?", value or "")
        if m is None:
            unread += value is None and listed is dependencies
            continue
        suffix = {":": "", "::": _suffix(scala), ":::": f"_{scala}"}[m[2]]
        listed.append(Dependency(m[1], m[3] + suffix, m[5], "compile"))
    return _project("mill", main, dependencies, unread, tests)


def _without_tests(text: str) -> str:
    """Leave out ``object test extends …`` with everything in it."""
    while m := re.search(r"^([ \t]*)(?:object|trait)\s+\w*[tT]ests?\b[^\n]*\{[ \t]*\n", text, re.M):
        end = re.compile(rf"^{re.escape(m[1])}\}}", re.M).search(text, m.end())
        text = text[: m.start()] + (text[end.end() :] if end else "")
    return text


# ------------------------------------------------------------------ Clojure


class _Word(str):
    """A symbol or keyword, as opposed to a string."""


_EDN = re.compile(r'[\s,]+|;[^\n]*|#_|#\{|#"(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"|\\\S+|[()\[\]{}]|[\'`~@^]+|#\??@?|[^\s,()\[\]{}";]+')


def read_edn(text: str) -> list[Any]:
    """Clojure data: maps as ``dict``, everything else in brackets as ``list``. What it would run is not."""
    stack: list[tuple[str, list[Any]]] = [("", [])]
    skip = [0]
    for m in _EDN.finditer(text):
        token = m[0]
        if token[0].isspace() or token[0] in ",;" or re.fullmatch(r"['`~@^]+|#\??@?", token):
            continue
        if token == "#_":
            skip[-1] += 1
            continue
        if token in ("(", "[", "{", "#{"):
            stack.append((token, []))
            skip.append(0)
            if len(stack) > 200:
                return []
            continue
        if token in (")", "]", "}"):
            if len(stack) == 1:
                break
            kind, items = stack.pop()
            skip.pop()
            value: Any = items
            if kind == "{":
                value = {_hashable(k): v for k, v in zip(items[::2], items[1::2], strict=False)}
        elif token[0] == '"':
            value = re.sub(r"\\(.)", r"\1", token[1:-1])
        else:
            value = _Word(token)
        if skip[-1]:
            skip[-1] -= 1
        else:
            stack[-1][1].append(value)
    return stack[0][1]


def _hashable(value: Any) -> Any:
    return value if isinstance(value, str) else repr(value)


def _coordinates(name: str) -> Key:
    group, _, artifact = name.partition("$")[0].rpartition("/")
    return (group or artifact), artifact


def _edn_exclusions(value: Any) -> frozenset[Key]:
    names = [v[0] if isinstance(v, list) and v else v for v in value] if isinstance(value, list) else []
    return frozenset(_coordinates(n) for n in names if isinstance(n, _Word))


def _clojure(root: Path) -> JavaProject | None:
    dependencies: list[Dependency] = []
    tests: list[Dependency] = []
    unread = 0
    path = root / "deps.edn"
    if path.is_file():
        data = next(iter(read_edn(_read(path))), None)
        data = data if isinstance(data, dict) else {}
        aliases = data.get(":aliases")
        extra = [a.get(":extra-deps") for a in aliases.values() if isinstance(a, dict)] if isinstance(aliases, dict) else []
        for listed, found in [(data.get(":deps"), dependencies), *((e, tests) for e in extra)]:
            for name, given in listed.items() if isinstance(listed, dict) else ():
                version = given.get(":mvn/version") if isinstance(given, dict) else None
                if isinstance(version, str):
                    found.append(Dependency(*_coordinates(name), version, "compile", exclusions=_edn_exclusions(given.get(":exclusions"))))
        return _project("clojure", path, dependencies, unread, tests)
    path = root / "project.clj"
    values: dict[str, str] = {}
    for form in read_edn(_read(path)):
        if isinstance(form, list) and len(form) >= 3 and form[0] in ("def", "def-") and isinstance(form[-1], str):
            values[str(form[1])] = form[-1]
        if not isinstance(form, list) or not form or form[0] != "defproject":
            continue
        options = {str(k): v for k, v in zip(form[3::2], form[4::2], strict=False)}
        managed = {str(e[0]): e[1] for e in _lists(options.get(":managed-dependencies")) if len(e) > 1 and isinstance(e[1], str)}
        listed = [("compile", options.get(":dependencies")), ("provided", _profile(options, ":provided"))]
        for scope, entries in [*listed, *(("test", _profile(options, p)) for p in (":dev", ":test"))]:
            for entry in _lists(entries):
                name = str(entry[0])
                more = {str(k): v for k, v in zip(entry[2::2], entry[3::2], strict=False)}
                version = entry[1] if len(entry) > 1 and not str(entry[1]).startswith(":") else managed.get(name)
                if isinstance(version, _Word) or isinstance(version, list):
                    version = values.get(str(version[-1] if isinstance(version, list) and version else version))
                if not isinstance(version, str):
                    unread += scope != "test"
                else:
                    (tests if str(more.get(":scope", scope)) == "test" else dependencies).append(Dependency(*_coordinates(name), version, str(more.get(":scope", scope)),
                                                   exclusions=_edn_exclusions(more.get(":exclusions"))))  # fmt: skip
    return _project("leiningen", path, dependencies, unread, tests)


def _lists(value: Any) -> list[list[Any]]:
    return [v for v in value if isinstance(v, list) and v] if isinstance(value, list) else []


def _profile(options: dict[str, Any], name: str) -> Any:
    profiles = options.get(":profiles")
    profile = profiles.get(name) if isinstance(profiles, dict) else None
    return profile.get(":dependencies") if isinstance(profile, dict) else None


# ------------------------------------------------------------------ repositories

CLOJARS = "https://repo.clojars.org/"


def repositories(path: Path) -> list[str]:
    """The addresses of the other repositories a build file names, so that what may be private is known."""
    text = _read(path)
    if path.suffix in (".edn", ".clj"):
        found = re.findall(r':url\s+"([a-z0-9+]+://[^"]+)"', re.sub(r"(?s):license\s*\{.*?\}|:scm\s*\{.*?\}", "", text))
        named = re.search(r":(?:mvn/repos|repositories|plugin-repositories|mirrors)\b", text)
        listed = re.findall(r'\[\s*"[^"]+"\s+"([a-z0-9+]+://[^"]+)"', text)
        # A project's own home page is an address as well.
        home = re.findall(r'^\s*:url\s+"([^"]+)"', text, re.M)
        return [u for u in (*found, *listed) if u not in home] if named else []
    found = re.findall(r"\bat\s*\(?\s*\"([a-z0-9+]+://[^\"]+)\"", text)
    found += re.findall(r"\b(?:MavenRepository|MavenRepo|IvyRepository|url)\s*\(\s*(?:\"[^\"]*\"\s*,\s*)?(?:url\s*\(\s*)?\"([a-z0-9+]+://[^\"]+)\"", text) if "resolver" in text.lower() or "epositor" in text else []  # noqa: E501
    return found
