"""Resolve a .NET project that has no ``packages.lock.json``, without the .NET SDK.

A project file names the packages it uses; most of what is delivered comes
with those. This follows them as NuGet would, from the package descriptions
on nuget.org, and never runs the project's build:

* a version is a minimum, and the lowest one that fits all requests is used;
* what a project asks for itself wins over what its packages ask for;
* central versions (``Directory.Packages.props``), shared settings
  (``Directory.Build.props``) and references between projects count;
* a project built with the .NET 10 SDK or later leaves out what the framework contains.

Test projects are left out. Packages a project keeps to itself
(``PrivateAssets="all"``: analysers, build tools) are marked optional.
"""

from __future__ import annotations

import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.dotnet_frameworks import framework_version
from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, LockedPackage, Lockfile
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.ranges import RANGE
from sbombox_core.util.substitute import substitute

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import Answer, RegistryClient
    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["DotnetProject", "NuspecReader", "OPTIONAL", "read_dotnet_project"]

_NUGET = "https://api.nuget.org/v3-flatcontainer"
_SAFE = re.compile(r"[A-Za-z0-9_][\w.+-]*")
_MAX_IMPORTS = 200
_MAX_ROUNDS = 60
_MAX_PACKAGES = 20_000
#: Projects resolved side by side.
_AT_ONCE = 12
#: Package property: only the project's own build needs it.
OPTIONAL = "sbombox:nuget:private"
_TEST_PACKAGES = {"microsoft.net.test.sdk", "xunit", "xunit.v3", "nunit", "mstest", "mstest.testframework", "tunit"}
_TEST_NAME = re.compile(
    r"(?i)(?:.*[._-])?(?:unit|integration|functional|e2e)?(?:tests?|specs?|benchmarks?)(?:[._-].*)?"
)
_NOT_SHIPPED = re.compile(r"(?i)tests?|specs?|benchmarks?|samples?|examples?|playground")


# ------------------------------------------------------------------ versions


def _order(version: str) -> tuple[Any, ...]:
    """NuGet's order: four numbers, then a release after its previews."""
    number, _, preview = version.split("+")[0].partition("-")
    parts = [int(p) if p.isdigit() else 0 for p in number.split(".")[:4]]
    labels = [(0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in preview.split(".")] if preview else []
    return (*parts, *[0] * (4 - len(parts)), not preview, labels)


def _normal(version: str) -> str:
    """As NuGet writes it: ``1.0`` is ``1.0.0`` and ``1.2.3.0`` is ``1.2.3``."""
    number, dash, preview = version.split("+")[0].partition("-")
    parts = [str(int(p)) if p.isdigit() else p for p in number.split(".")]
    parts += ["0"] * (3 - len(parts))
    if len(parts) == 4 and parts[3] == "0":
        parts.pop()
    return ".".join(parts) + dash + preview


@dataclass(frozen=True)
class Range:
    """The versions a reference accepts."""

    low: str = ""
    above: bool = False
    high: str = ""
    below: bool = False
    #: ``1.*``: the newest version that starts with this.
    floating: str | None = None

    @classmethod
    def read(cls, text: str | None) -> Range | None:
        value = re.sub(r"\s+", "", text or "")
        if m := re.fullmatch(r"(\d[\w.-]*?)?\.?\*(-\*)?", value):
            return cls(low=_normal(m[1]) if m[1] else "0.0.0", floating=f"{m[1]}." if m[1] else "")
        if re.fullmatch(r"\d+(?:\.\d+){0,3}(?:-[\w.-]+)?(?:\+[\w.-]+)?", value):
            return cls(low=_normal(value))
        m = re.fullmatch(r"([\[(])([\w.+-]*)(,?)([\w.+-]*)([\])])", value)
        if m is None:
            return None
        low, high = (_normal(v) if v else "" for v in (m[2], m[4] if m[3] else m[2]))
        return cls(low=low, above=m[1] == "(", high=high, below=m[5] == ")")

    def __contains__(self, version: str) -> bool:
        order = _order(version)
        if self.low and (order < _order(self.low) or (self.above and order == _order(self.low))):
            return False
        return not (self.high and (order > _order(self.high) or (self.below and order == _order(self.high))))


# ------------------------------------------------------------------ frameworks

#: What of .NET Standard each .NET Framework and .NET Core version can use.
_STANDARD_OF_FRAMEWORK = [((4, 6, 1), (2, 0)), ((4, 6), (1, 3)), ((4, 5, 1), (1, 2)), ((4, 5), (1, 1))]


@dataclass(frozen=True)
class Framework:
    """A target framework: ``net8.0-windows7.0`` is ``("core", (8, 0), "windows")``."""

    family: str
    version: tuple[int, ...]
    platform: str = ""


@cache
def _framework(name: str | None) -> Framework | None:
    """The framework in either way of writing it, ``None`` for one that is not known."""
    text = (name or "").strip().lower().removeprefix(".")
    if not text or text == "any":
        return Framework("any", ())
    if m := re.fullmatch(r"netstandard(?:,version=v)?(\d)\.?(\d)", text):
        return Framework("standard", (int(m[1]), int(m[2])))
    if m := re.fullmatch(r"netcoreapp(?:,version=v)?(\d+)\.(\d+)", text):
        return Framework("core", (int(m[1]), int(m[2])))
    if m := re.fullmatch(r"net(\d+)\.(\d+)(?:-([a-z]+)[\d.]*)?", text):
        return Framework("core" if int(m[1]) >= 5 else "framework", (int(m[1]), int(m[2])), m[3] or "")
    if m := re.fullmatch(r"netframework(?:,version=v)?(\d(?:\.\d+)*)", text):
        return Framework("framework", tuple(int(p) for p in m[1].split(".")))
    if m := re.fullmatch(r"net(\d{2,3})(?:-(?:client|full))?", text):
        return Framework("framework", tuple(int(p) for p in m[1]))
    return None


def _nearest(names: Iterable[str], target: Framework) -> str | None:
    """The one of a package's frameworks NuGet uses for a project that targets ``target``."""
    best: tuple[Any, ...] | None = None
    chosen = None
    for name in names:
        framework = _framework(name)
        if framework is None:
            continue
        rank = _rank(framework, target)
        if rank is not None and (best is None or rank > best):
            best, chosen = rank, name
    return chosen


def _rank(offered: Framework, target: Framework) -> tuple[Any, ...] | None:
    """How well ``offered`` suits ``target``; ``None`` when it does not."""
    if offered.family == "any":
        return (0,)
    if offered.family == target.family:
        if offered.version > target.version or (offered.platform and offered.platform != target.platform):
            return None
        return (3, offered.version, bool(offered.platform))
    if offered.family == "standard":
        if target.family == "core":
            highest = (2, 1) if target.version >= (3, 0) else (2, 0) if target.version >= (2, 0) else (1, 6)
        else:
            highest = next((s for f, s in _STANDARD_OF_FRAMEWORK if target.version >= f), (0, 0))
        return (2, offered.version) if offered.version <= highest else None
    if offered.family == "framework" and target.family in ("core", "standard") and offered.version >= (4, 6, 1):
        return (1, offered.version) if target.version >= (2, 0) else None  # allowed with a warning
    return None


# ------------------------------------------------------------------ nuget.org


@dataclass
class Nuspec:
    """What a package needs, by target framework."""

    groups: dict[str, list[tuple[str, str]]]
    #: Only for building, by its author's word.
    development: bool = False

    def needs(self, target: Framework) -> list[tuple[str, Range]]:
        chosen = _nearest(self.groups, target)
        wanted = self.groups.get(chosen, []) if chosen is not None else []
        return [(name, r) for name, text in wanted if (r := Range.read(text) or Range())]


class NuspecReader:
    """Package descriptions from nuget.org, each read once."""

    def __init__(
        self,
        client: RegistryClient,
        cache: LookupCache | None = None,
        may_ask: Callable[[str], bool] = lambda _: True,
        installed: Callable[[str, str], str | None] = lambda _name, _version: None,
        as_of: datetime | None = None,
        users: dict[str, set[Path]] | None = None,
        feeds: Callable[[str, str], list[str]] = lambda _name, _version: [],
        found_in: Callable[[str, str, str | None], None] = lambda _name, _version, _feed: None,
    ) -> None:
        #: URL -> nuget.org's answer; licences and suppliers are in the same document.
        self.answers: dict[str, Answer] = {}
        self._client = client
        self._cache = cache
        self._may_ask = may_ask
        self._installed = installed
        self._as_of = as_of
        #: Name in lower case -> the folders of the projects that use the package.
        self.users = users if users is not None else {}
        #: The project's other public feeds that may have a package.
        self._feeds = feeds
        #: Told which of them had a package, or ``None`` when none did.
        self._found_in = found_in
        #: The floating version, such as ``1.*``, a version was picked from.
        self.picked: dict[tuple[str, str], str] = {}
        self._read: dict[tuple[str, str], Nuspec | None] = {}
        self._versions: dict[str, list[str]] = {}
        self._locks: dict[Any, threading.Lock] = {}
        self._guard = threading.Lock()

    def _lock(self, key: Any) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(key, threading.Lock())

    def nuspec(self, name: str, version: str) -> Nuspec | None:
        key = (name.lower(), version.lower())
        with self._lock(key):
            if key not in self._read:
                self._read[key] = self._fetch(*key)
            return self._read[key]

    def _fetch(self, name: str, version: str) -> Nuspec | None:
        if not (_SAFE.fullmatch(name) and _SAFE.fullmatch(version)):
            return None
        if text := self._installed(name, version):  # restored on this machine
            return _parse_nuspec(text)
        if not self._may_ask(name):
            return None
        key = f"nuspec//{name}@{version}"
        kept = self._cache.get(key) if self._cache is not None else None
        if kept is not None and isinstance(kept.get("groups"), dict):
            return Nuspec({k: [(n, r) for n, r in v] for k, v in kept["groups"].items()}, bool(kept.get("development")))
        answers = []
        for feed, base in self._bases(name, version):
            url = f"{base}/{name}/{version}/{name}.nuspec"
            answer = self._client.fetch(url, accept_json=False)
            answers.append(answer.final)
            if answer.final:
                self.answers[url] = answer
            if isinstance(answer.value, str):
                if feed:
                    self._found_in(name, version, feed)
                break
        else:
            if all(answers):
                self._found_in(name, version, None)
        found = _parse_nuspec(answer.value) if isinstance(answer.value, str) else None
        if found is not None and self._cache is not None:
            self._cache.put(key, {"groups": found.groups, "development": found.development})
        return found

    def _bases(self, name: str, version: str) -> Iterator[tuple[str, str]]:
        """Where nuget.org keeps packages, then where the project's other public feeds do."""
        from sbombox_core.enrich.registries import nuget_bases

        yield "", _NUGET
        yield from nuget_bases(lambda feed: self._client.fetch(feed).value, self._feeds(name, version))

    def versions(self, name: str) -> list[str]:
        """Every published version, from the lowest."""
        name = name.lower()
        with self._lock(name):
            if name not in self._versions:
                published: list[str] = []
                if _SAFE.fullmatch(name) and self._may_ask(name):
                    value = self._client.fetch(f"{_NUGET}/{name}/index.json").value
                    listed = value.get("versions") if isinstance(value, dict) else None
                    published = [v for v in listed or [] if isinstance(v, str)]
                self._versions[name] = sorted(published, key=_order)
            return self._versions[name]

    def _released(self, name: str, version: str) -> bool:
        """Whether a version was there on the day asked about."""
        if self._as_of is None:
            return True
        answer = self._client.fetch(f"{_NUGET}/{name}/{version.lower()}/{name}.nuspec", accept_json=False)
        return answer.modified is None or answer.modified <= self._as_of

    def lowest(self, name: str, wanted: Range) -> str | None:
        """The version NuGet uses for a reference that accepts ``wanted``."""
        if wanted.floating is not None:
            fitting = [v for v in self.versions(name) if v.startswith(wanted.floating) and "-" not in v]
            found = next((_normal(v) for v in reversed(fitting) if self._released(name.lower(), v)), None)
            if found:
                self.picked[name.lower(), found] = f"{wanted.floating}*"
            return found
        if wanted.low and not wanted.above and (
            self.nuspec(name, wanted.low) is not None or not self._may_ask(name) or self._feeds(name, wanted.low)
        ):
            return wanted.low
        published = [v for v in self.versions(name) if v in wanted]
        released = [v for v in published if "-" not in v] if "-" not in wanted.low else published
        return _normal((released or published)[0]) if published else wanted.low or None


def _parse_nuspec(text: str) -> Nuspec | None:
    root = _xml(text)
    metadata = _child(root, "metadata") if root is not None else None
    if metadata is None:
        return None
    groups: dict[str, list[tuple[str, str]]] = {}
    listed = _child(metadata, "dependencies")
    for node in listed if listed is not None else ():
        if _tag(node) == "group":
            wanted = groups.setdefault(node.get("targetFramework") or "any", [])
            wanted += [(n.get("id"), n.get("version") or "") for n in node if _tag(n) == "dependency" and n.get("id")]
        elif _tag(node) == "dependency" and node.get("id"):
            groups.setdefault("any", []).append((node.get("id"), node.get("version") or ""))
    return Nuspec(groups, (_text(metadata, "developmentDependency") or "").lower() == "true")


# ------------------------------------------------------------------ project files


@dataclass
class Reference:
    """A ``PackageReference``."""

    name: str
    version: str | None = None
    private: bool = False


@dataclass
class Target:
    """One project file as it is for one target framework."""

    path: Path
    framework: Framework
    packages: dict[str, Reference] = field(default_factory=dict)
    projects: list[tuple[Path, bool]] = field(default_factory=list)
    #: ``Directory.Packages.props``: name in lower case -> version.
    central: dict[str, str] = field(default_factory=dict)
    pinned: bool = False
    pruned: bool = False
    web: bool = False
    test: bool = False
    #: SDKs that can bring packages of their own, which only a restore would tell.
    sdks: set[str] = field(default_factory=set)


_PROPERTY = re.compile(r"\$\(\s*([A-Za-z_][\w-]*)\s*\)")
_ABOVE = re.compile(
    r"\$\(\[MSBuild\]::(GetPathOfFileAbove|GetDirectoryNameOfFileAbove)\(\s*([^()]*?)\s*\)\)", re.I
)


@cache
def _of_file(path: Path) -> dict[str, str]:
    return {
        "msbuildthisfiledirectory": f"{path.parent}/", "msbuildthisfile": path.name,
        "msbuildthisfilename": path.stem, "msbuildthisfilefullpath": str(path),
    }  # fmt: skip


class _Node(list["_Node"]):
    """An XML element, without what its ``Target`` elements do."""

    __slots__ = ("attrib", "get", "tag", "text")

    def __init__(self, node: Any) -> None:
        super().__init__(_Node(n) for n in node if (tag := _tag(n)) and tag != "Target")
        self.tag = _tag(node)
        self.text: str | None = node.text
        self.attrib: dict[str, str] = dict(node.attrib)
        self.get = self.attrib.get


class _Evaluation:
    """MSBuild's evaluation of a project file, as far as packages are concerned. Never runs anything."""

    def __init__(self, path: Path, root: Path, documents: dict[Path, Any], framework: str = "") -> None:
        self.path = path
        self._root = root
        self._documents = documents
        self._imports = 0
        self._global = {"targetframework"} if framework else set()
        self.properties = {
            "configuration": "Release", "platform": "AnyCPU", "msbuildprojectname": path.stem,
            "msbuildprojectfile": path.name, "msbuildprojectextension": path.suffix,
            "msbuildprojectdirectory": str(path.parent), "msbuildprojectfullpath": str(path),
            "targetframework": framework, "os": "Unix", "solutiondir": f"{root}/",
        }  # fmt: skip
        self.packages: dict[str, dict[str, str]] = {}
        self.central: dict[str, dict[str, str]] = {}
        self.projects: dict[str, dict[str, str]] = {}
        self.frameworks: dict[str, dict[str, str]] = {}
        document = self._document(path)
        self.sdk = (document.get("Sdk") or "") if document is not None else ""
        if document is None:
            return
        self.sdk = self.sdk or ";".join(
            n.get("Name") or n.get("Sdk") or "" for n in document if n.tag in ("Sdk", "Import")
        )
        before = self._above(path.parent, "Directory.Build.props")
        if self.sdk and before is not None:
            self._file(before)
        self._nodes(document, path)
        for name in ("Directory.Packages.props", "Directory.Build.targets"):
            after = self._above(path.parent, name)
            if self.sdk and after is not None:
                self._file(after)

    def _above(self, directory: Path, name: str) -> Path | None:
        for folder in (directory, *directory.parents):
            if (folder / name).is_file():
                return folder / name
            if folder == self._root:
                break
        return None

    def _document(self, path: Path) -> Any:
        if path not in self._documents:
            text = _read_text(path, MAX_MANIFEST_BYTES)
            document = _xml(text.lstrip("\ufeff")) if text else None
            # Kept as plain objects: every project reads the shared files again.
            self._documents[path] = _Node(document) if document is not None else None
        return self._documents[path]

    def _file(self, path: Path) -> None:
        self._imports += 1
        path = Path(os.path.normpath(path))
        if self._imports > _MAX_IMPORTS or not path.is_relative_to(self._root):
            return
        document = self._document(path)
        if document is not None:
            self._nodes(document, path)

    def _of_arcade(self) -> dict[str, str]:
        """The frameworks that Microsoft's own build tools name; its version is that of .NET."""
        major = _major(self._root, "msbuild-sdks", "Microsoft.DotNet.Arcade.Sdk")
        if not major:
            return {}
        current, minimum = f"net{major}.0", f"net{max(major - 2, 5)}.0"
        return {
            "netcurrent": current, "netprevious": f"net{max(major - 1, 5)}.0", "netminimum": minimum,
            "nettoolcurrent": current, "nettoolminimum": minimum, "netframeworkcurrent": "net481",
            "netframeworkminimum": "net462", "netframeworktoolcurrent": "net472",
        }  # fmt: skip

    def _nodes(self, parent: _Node, path: Path) -> None:
        for node in parent:
            tag = node.tag
            if tag not in ("PropertyGroup", "ItemGroup", "Import", "ImportGroup", "Choose", "When", "Otherwise"):
                continue
            if self._holds(node.get("Condition"), path) is False:
                continue
            if tag == "PropertyGroup":
                for entry in node:
                    name = entry.tag.lower()
                    if name and name not in self._global and self._holds(entry.get("Condition"), path):
                        self.properties[name] = self.fill(entry.text or "", path).strip()
            elif tag == "ItemGroup":
                for entry in node:
                    if self._holds(entry.get("Condition"), path) is not False:
                        self._item(entry, path)
            elif tag == "Import" and node.get("Sdk") == "Microsoft.DotNet.Arcade.Sdk":
                self.properties = {**self._of_arcade(), **self.properties}
                self._file(self._root / "eng" / "Versions.props")  # which it reads without being told
            elif tag == "Import":
                target = self.fill(node.get("Project") or "", path).replace("\\", "/")
                if target and "$(" not in target and "*" not in target and not node.get("Sdk"):
                    self._file(path.parent / target)
            elif tag == "Choose":
                for branch in node:
                    if branch.tag == "Otherwise" or self._holds(branch.get("Condition"), path):
                        self._nodes(branch, path)
                        break
            else:
                self._nodes(node, path)

    def _item(self, node: _Node, path: Path) -> None:
        tag = node.tag
        items = {
            "PackageReference": self.packages, "GlobalPackageReference": self.packages,
            "PackageVersion": self.central, "ProjectReference": self.projects,
            "FrameworkReference": self.frameworks,
        }.get(tag)  # fmt: skip
        if items is None:
            return
        data = {k.lower(): self.fill(v, path) for k, v in node.attrib.items()}
        data.update({c.tag.lower(): self.fill(c.text or "", path).strip() for c in node})
        if tag == "GlobalPackageReference":
            data.setdefault("privateassets", "all")
        for action in ("remove", "include", "update"):
            for name in (data.get(action) or "").split(";"):
                name = name.strip()
                key = str(path.parent / name.replace("\\", "/")) if tag == "ProjectReference" else name.lower()
                if not name:
                    continue
                if action == "remove":
                    items.pop(key, None)
                elif action == "include" or key in items:
                    items[key] = {**items.get(key, {}), **{k: v for k, v in data.items() if v}, "include": name}

    # ------------------------------------------------------------- expressions

    def fill(self, text: str, path: Path) -> str:
        """``$(Name)`` replaced; what cannot be told is left as it stands."""
        if "$(" not in text:
            return text
        own = _of_file(path)

        def value(m: re.Match[str]) -> str:
            return own.get(m[1].lower(), self.properties.get(m[1].lower(), ""))

        for _ in range(5):
            if "$(" not in text:
                break
            filled = substitute(_PROPERTY, value, text)
            if "$([" in filled:
                filled = substitute(_ABOVE, lambda m: self._found_above(m[1], m[2], path), filled)
            if filled == text:
                break
            text = filled
        return text

    def _found_above(self, function: str, arguments: str, path: Path) -> str:
        parts = [a.strip().strip("'\"") for a in arguments.split(",")]
        if function.lower() == "getdirectorynameoffileabove":
            parts.reverse()
        name, start = parts[0], parts[1] if len(parts) > 1 else str(path.parent)
        found = self._above(Path(os.path.normpath(path.parent / start.replace("\\", "/"))), name)
        if found is None:
            return ""
        return str(found if function.lower() == "getpathoffileabove" else found.parent)

    def _holds(self, condition: str | None, path: Path) -> bool | None:
        """Whether an MSBuild condition is true; ``None`` when it cannot be told."""
        if not condition or not condition.strip():
            return True
        return _Condition(self, condition or "", path).value()


class _Condition:
    """MSBuild's conditions: comparisons, ``and``, ``or``, ``!``, parentheses, ``Exists`` and framework checks."""

    _TOKEN = re.compile(
        r"\s*(?:(?P<text>'[^']*')|(?P<op>==|!=|>=|<=|>|<|!|\(|\))|(?P<function>\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))"
        r"|(?P<word>[\w.*-]+))"
    )

    def __init__(self, evaluation: _Evaluation, text: str, path: Path) -> None:
        self._evaluation = evaluation
        self._path = path
        self._tokens = list(self._words(text))

    @classmethod
    @cache
    def _words(cls, text: str) -> tuple[tuple[str, str], ...]:
        found: list[tuple[str, str]] = []
        position = 0
        while position < len(text.rstrip()):
            m = cls._TOKEN.match(text, position)
            if m is None:
                return (("bad", ""),)
            found.append((m.lastgroup or "", m[m.lastgroup or 0]))
            position = m.end()
        return tuple(found)

    def value(self) -> bool | None:
        try:
            result = self._any()
        except (IndexError, RecursionError):
            return None
        return None if self._tokens else result

    def _next(self, *words: str) -> bool:
        if self._tokens and self._tokens[0][1].lower() in words:
            self._tokens.pop(0)
            return True
        return False

    def _any(self) -> bool | None:
        result = self._all()
        while self._next("or"):
            other = self._all()
            result = True if True in (result, other) else None if None in (result, other) else False
        return result

    def _all(self) -> bool | None:
        result = self._one()
        while self._next("and"):
            other = self._one()
            result = False if False in (result, other) else None if None in (result, other) else True
        return result

    def _one(self) -> bool | None:
        if self._next("!"):
            result = self._one()
            return None if result is None else not result
        if self._next("("):
            result = self._any()
            self._next(")")
            return result
        kind, text = self._tokens.pop(0)
        if kind == "word" and self._next("("):
            argument = self._text(*self._tokens.pop(0))
            self._next(")")
            if text.lower() == "exists" and argument is not None:
                return (self._path.parent / argument.replace("\\", "/")).exists()
            return None
        left = self._text(kind, text)
        for operator in ("==", "!=", ">=", "<=", ">", "<"):
            if self._next(operator):
                right = self._text(*self._tokens.pop(0))
                if left is None or right is None:
                    return None
                return self._compare(left, operator, right)
        return {"true": True, "false": False}.get((left or "").lower())

    @staticmethod
    def _compare(left: str, operator: str, right: str) -> bool | None:
        if operator in ("==", "!="):
            return (left.lower() == right.lower()) == (operator == "==")
        if not all(re.fullmatch(r"v?\d+(\.\d+)*", v) for v in (left, right)):
            return None
        a, b = _order(left.removeprefix("v")), _order(right.removeprefix("v"))
        return {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[operator]

    def _text(self, kind: str, text: str) -> str | None:
        filled = self._evaluation.fill(text.strip("'") if kind == "text" else text, self._path)
        return self._function(filled) if "$(" in filled else filled

    def _function(self, text: str) -> str | None:
        """The property functions conditions use: framework checks and simple string ones."""
        target = self._evaluation.properties.get("targetframework", "")
        if m := re.fullmatch(r"\$\(\[MSBuild\]::(\w+)\(\s*([^()]*?)\s*\)\)", text, re.I):
            arguments = [a.strip().strip("'\"") for a in m[2].split(",")]
            function = m[1].lower()
            if function == "istargetframeworkcompatible" and len(arguments) == 2:
                offered, wanted = _framework(arguments[0]), _framework(arguments[1])
                if offered is None or wanted is None:
                    return None
                return str((_rank(wanted, offered) or (0,))[0] >= 2)
            if function == "gettargetplatformidentifier":
                framework = _framework(arguments[0])
                return framework.platform if framework is not None else None
            if function == "gettargetframeworkidentifier":
                framework = _framework(arguments[0])
                names = {"core": ".NETCoreApp", "standard": ".NETStandard", "framework": ".NETFramework"}
                return names.get(framework.family) if framework is not None else None
            if function.startswith("isosplatform"):
                return str(arguments[0].lower() == "linux")
            return None
        if m := re.fullmatch(r"\$\((\w+)\.(StartsWith|EndsWith|Contains)\(\s*['\"]([^'\"]*)['\"]\s*\)\)", text, re.I):
            value, part = self._evaluation.properties.get(m[1].lower(), "").lower(), m[3].lower()
            if m[1].lower() == "targetframework" and not target:
                return None
            return str(
                {"startswith": value.startswith(part), "endswith": value.endswith(part)}.get(
                    m[2].lower(), part in value
                )
            )
        return None


def _targets(path: Path, root: Path, documents: dict[Path, Any]) -> list[Target]:
    """A project file, once for each framework it is built for."""
    first = _Evaluation(path, root, documents)
    named = first.properties.get("targetframeworks") or first.properties.get("targetframework") or ""
    if not named and (old := first.properties.get("targetframeworkversion")):
        named = f"net{old.lstrip('v').replace('.', '')}"
    names = list(dict.fromkeys(n for v in named.split(";") if (n := v.strip())))
    found = []
    frameworks = [(n, f) for n in names if (f := _framework(n)) is not None and f.family != "any"]
    if not frameworks and (first.packages or first.projects):
        # Set by a tool that is not in the project. What it uses is listed all the same.
        assumed = f"net{_major(root, 'sdk', 'version') or 8}.0" if first.sdk else "net48"
        frameworks = [(assumed, framework)] if (framework := _framework(assumed)) else []
    newest = max((f.version[0] for _, f in frameworks if f.family == "core"), default=0)
    for name, framework in frameworks:
        full = first if first.properties.get("targetframework") == name else _Evaluation(path, root, documents, name)
        found.append(_target(full, framework, newest))
    return found


def _others_sdks(sdk: str) -> set[str]:
    """The SDKs a project is built with that are not Microsoft's own. They can bring packages the project does not name."""
    names = {part.partition("/")[0].strip() for part in sdk.split(";")}
    return {n for n in names if n and not n.lower().startswith(("microsoft.net.sdk", "microsoft.build.", "microsoft.dotnet."))}


def _major(root: Path, *keys: str) -> int:
    """The first number of a version in ``global.json``, or 0."""
    try:
        value = json.loads(_read_text(root / "global.json", MAX_MANIFEST_BYTES) or "{}")
        for key in keys:
            value = value[key]
    except (ValueError, TypeError, KeyError):
        return 0
    m = re.match(r"(\d{1,2})\.", value) if isinstance(value, str) else None
    return int(m[1]) if m and int(m[1]) >= 5 else 0


def _target(full: _Evaluation, framework: Framework, newest: int) -> Target:
    def on(name: str) -> bool:
        return full.properties.get(name, "").lower() == "true"

    central = {k: v["version"] for k, v in full.central.items() if v.get("version")} if (
        full.properties.get("managepackageversionscentrally", "").lower() == "true"
    ) else {}  # fmt: skip
    target = Target(full.path, framework, central=central, pinned=on("centralpackagetransitivepinningenabled"), sdks=_others_sdks(full.sdk))
    for key, item in full.packages.items():
        version = item.get("versionoverride") or item.get("version") or central.get(key)
        private = "all" in re.split(r"[;,\s]+", item.get("privateassets", "").lower())
        target.packages[key] = Reference(item["include"], version, private)
    for key, item in full.projects.items():
        if (
            item.get("referenceoutputassembly", "").lower() == "false"
            or item.get("outputitemtype", "").lower() == "analyzer"
        ):
            continue
        private = "all" in item.get("privateassets", "").lower()
        target.projects.append((Path(os.path.normpath(key)), private))
    setting = full.properties.get("restoreenablepackagepruning", "").lower()
    target.pruned = setting == "true" or (setting != "false" and newest >= 10)
    target.web = "web" in full.sdk.lower().split(".") or "microsoft.aspnetcore.app" in full.frameworks
    target.test = (
        on("istestproject") or bool(_TEST_PACKAGES & set(full.packages)) or full.sdk.lower().startswith("mstest")
        or _named_test(full.path, full._root)
    )  # fmt: skip
    return target


def _named_test(path: Path, root: Path) -> bool:
    """Whether the name of a project or the folders it is in say that it does not ship."""
    return _TEST_NAME.fullmatch(path.stem) is not None or any(
        _NOT_SHIPPED.fullmatch(p) for p in path.parent.relative_to(root).parts
    )


# ------------------------------------------------------------------ resolving


@dataclass
class DotnetProject:
    """The projects of a repository that have no lockfile."""

    path: Path
    targets: list[Target] = field(default_factory=list)
    #: ``packages.config``: the old format, which lists everything.
    listed: list[LockedPackage] = field(default_factory=list)
    #: Packages that are used, in a version that could not be told.
    unresolved: set[str] = field(default_factory=set)

    def resolve(self, reader: NuspecReader, pool: ThreadPoolExecutor) -> Lockfile:
        """Every package of the projects that are not tests, as a lockfile would list them."""
        lock = Lockfile(path=self.path, type="nuget", graph=True, direct=[])
        found = {(p.name.lower(), p.version): p for p in self.listed}
        by_path: dict[Path, list[Target]] = {}
        for target in self.targets:
            by_path.setdefault(target.path, []).append(target)
        assert lock.direct is not None
        shipping = [t for t in self.targets if not t.test]
        with ThreadPoolExecutor(max_workers=_AT_ONCE) as projects:  # not `pool`: they wait for it
            resolutions = list(projects.map(lambda t: _Resolution(t, by_path, reader, pool), shipping))
        for target, resolution in zip(shipping, resolutions, strict=True):
            for key, version in resolution.versions.items():
                name = resolution.names[key]
                package = found.get((key, version))
                optional = key not in resolution.shipped
                if package is None:
                    package = LockedPackage(type="nuget", name=name, version=version)
                    if optional:
                        package.properties[OPTIONAL] = "true"
                    if picked := reader.picked.get((name.lower(), version)):
                        package.properties[RANGE] = picked
                    found[key, version] = package
                elif not optional:
                    package.properties.pop(OPTIONAL, None)
                for other in resolution.edges.get(key, ()):
                    edge = (resolution.names[other], resolution.versions[other])
                    if edge not in package.requires:
                        package.requires.append(edge)
            for key in target.packages:
                if (
                    key in resolution.versions
                    and (d := (resolution.names[key], resolution.versions[key])) not in lock.direct
                ):
                    lock.direct.append(d)
            self.unresolved |= resolution.unknown
            if len(found) > _MAX_PACKAGES:
                break
        lock.direct += [(p.name, p.version) for p in self.listed]
        lock.packages = list(found.values())
        self.unresolved -= {p.name for p in lock.packages}
        return lock


class _Resolution:
    """The packages of one project for one framework."""

    def __init__(
        self, target: Target, projects: dict[Path, list[Target]], reader: NuspecReader, pool: ThreadPoolExecutor
    ) -> None:
        self.versions: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self.edges: dict[str, list[str]] = {}
        self.unknown: set[str] = set()
        self._target = target
        self._reader = reader
        self._pool = pool
        #: What the projects it references ask for.
        self._asked: list[tuple[str, Range]] = []
        self._own: dict[str, Range] = {}
        self._private: set[str] = set()
        self._read_references(projects)
        self._run()
        self.shipped = self._reach({k for k in self._roots() if k not in self._private})

    def _roots(self) -> set[str]:
        return {*self._own, *(k for k, _ in self._asked)}

    def _read_references(self, projects: dict[Path, list[Target]]) -> None:
        for key, reference in self._target.packages.items():
            self.names[key] = reference.name
            self._reader.users.setdefault(key, set()).add(self._target.path.parent)
            if reference.private:
                self._private.add(key)
            wanted = Range.read(reference.version)
            if wanted is None:
                self.unknown.add(reference.name)
            else:
                self._own[key] = wanted
        seen = {self._target.path}
        waiting = [path for path, _ in self._target.projects]
        while waiting:
            path = waiting.pop()
            if path in seen:
                continue
            seen.add(path)
            referenced = _for_framework(projects.get(path, []), self._target.framework)
            if referenced is None:
                continue
            waiting += [p for p, private in referenced.projects if not private]
            for key, reference in referenced.packages.items():
                wanted = Range.read(reference.version)
                if (
                    reference.private
                    or key in self._own
                    or (wanted and any(_contained(t, key, wanted) for t in (self._target, referenced)))
                ):
                    continue
                self.names.setdefault(key, reference.name)
                self._reader.users.setdefault(key, set()).add(self._target.path.parent)
                if wanted is None:
                    self.unknown.add(reference.name)
                else:
                    self._asked.append((key, wanted))

    def _run(self) -> None:
        """Repeated until nothing changes, as a higher version can need other packages."""
        for _ in range(_MAX_ROUNDS):
            requests: dict[str, list[Range]] = {k: [r] for k, r in self._own.items()}
            for key, wanted in self._asked:
                requests.setdefault(key, []).append(wanted)
            edges: dict[str, list[str]] = {}
            level = list(requests)
            seen = set(level)
            while level:
                following = []
                known = [(k, v) for k in level if (v := self.versions.get(k))]
                specs = self._pool.map(lambda kv: self._reader.nuspec(*kv), known)
                for (key, _), spec in zip(known, specs, strict=True):
                    if spec is not None and spec.development and key in self._own:
                        self._private.add(key)
                    for name, wanted in spec.needs(self._target.framework) if spec is not None else ():
                        other = name.lower()
                        if other not in self._own and _contained(self._target, other, wanted):
                            continue
                        self.names.setdefault(other, name)
                        self._reader.users.setdefault(other, set()).add(self._target.path.parent)
                        edges.setdefault(key, []).append(other)
                        if other not in self._own:
                            requests.setdefault(other, []).append(wanted)
                        if other not in seen:
                            seen.add(other)
                            following.append(other)
                level = following
            chosen = dict(zip(requests, self._pool.map(lambda kv: self._choose(*kv), requests.items()), strict=True))
            versions = {k: v for k, v in chosen.items() if v}
            if versions == self.versions and edges == self.edges:
                break
            self.versions, self.edges = versions, edges
        self.edges = {k: [o for o in v if o in self.versions] for k, v in self.edges.items()}

    def _choose(self, key: str, wanted: list[Range]) -> str | None:
        if key not in self._own and self._target.pinned and (central := Range.read(self._target.central.get(key))):
            return self._reader.lowest(key, central)
        # The highest minimum is the lowest version that fits every request.
        return self._reader.lowest(key, max(wanted, key=lambda r: (_order(r.low or "0"), r.above)))

    def _reach(self, start: set[str]) -> set[str]:
        found, waiting = set(start), list(start)
        while waiting:
            for other in self.edges.get(waiting.pop(), ()):
                if other not in found:
                    found.add(other)
                    waiting.append(other)
        return found


def _contained(target: Target, key: str, wanted: Range) -> bool:
    """Whether the project's framework has the package already, so NuGet leaves it out."""
    if not target.pruned:
        return False
    contained = framework_version(key, target.framework.family, target.framework.version, web=target.web)
    return contained is not None and _order(wanted.low or "0") <= _order(contained)


def _for_framework(targets: list[Target], framework: Framework) -> Target | None:
    best: tuple[tuple[Any, ...], Target] | None = None
    for target in targets:
        rank = _rank(target.framework, framework)
        if rank is not None and (best is None or rank > best[0]):
            best = rank, target
    return best[1] if best else None


def read_dotnet_project(files: ProjectFiles) -> DotnetProject | None:
    """The .NET projects below the root that have no lockfile, or ``None`` when there are none."""
    root = files.root
    locked = {p.parent for p in files.named("packages.lock.json")}
    documents: dict[Path, Any] = {}
    paths = [p for p in files.named("dotnet project") if p.is_relative_to(root)]
    found = DotnetProject(path=_main_file(root, paths))
    # Tests are read only when a project that ships refers to them.
    waiting = {} if files.include_tests else {
        n: p for p in paths if _named_test(p, root) and not (p.parent / "packages.config").is_file()
        for n in (Path(os.path.normpath(p)),)
    }  # fmt: skip
    queue = [p for p in paths if Path(os.path.normpath(p)) not in waiting]
    for path in queue:
        targets = _targets(Path(os.path.normpath(path)), root, documents)
        queue += [p for t in targets for r, _ in t.projects if (p := waiting.pop(r, None))]
        if path.parent in locked:
            targets = [replace(t, test=True) for t in targets]  # its lockfile says it better, but others may need it
        elif files.include_tests:
            targets = [replace(t, test=False) for t in targets]
        found.targets += targets
        config = path.parent / "packages.config"
        if config.is_file() and not (targets and targets[0].test) and (files.include_tests or not _TEST_NAME.fullmatch(path.stem)):
            found.listed += _packages_config(config)
    if not any(not t.test for t in found.targets) and not found.listed:
        return None
    return found


def _main_file(root: Path, projects: list[Path]) -> Path:
    solutions = [p for kind in ("*.slnx", "*.sln") for p in sorted(root.glob(kind))]
    central = [root / "Directory.Packages.props"] if (root / "Directory.Packages.props").is_file() else []
    return next(iter([*central, *solutions, *projects]), root)


def _packages_config(path: Path) -> list[LockedPackage]:
    document = _xml((_read_text(path, MAX_MANIFEST_BYTES) or "").lstrip("\ufeff"))
    found = []
    for node in document if document is not None else ():
        name, version = node.get("id"), node.get("version")
        if _tag(node) == "package" and name and version:
            package = LockedPackage(type="nuget", name=name, version=_normal(version))
            if (node.get("developmentDependency") or "").lower() == "true":
                package.properties[OPTIONAL] = "true"
            found.append(package)
    return found


# ------------------------------------------------------------------ XML


def _xml(text: str) -> Any:
    from lxml import etree

    parser = etree.XMLParser(
        resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False, remove_comments=True, remove_pis=True
    )
    try:
        return etree.fromstring(text.encode(), parser)
    except (etree.XMLSyntaxError, ValueError):
        return None


def _tag(node: Any) -> str:
    return node.tag.rpartition("}")[2] if isinstance(node.tag, str) else ""


def _child(node: Any, tag: str) -> Any:
    return next((c for c in node if _tag(c) == tag), None)


def _text(node: Any, tag: str) -> str | None:
    child = _child(node, tag)
    return child.text if child is not None else None
