"""What the packages of a project without a lockfile bring with them.

A manifest names direct dependencies only. A build takes the newest release
that fits each, and then of everything those need. That is followed here in the
public registries: from the manifest of each release to the next, as npm, pip,
Bundler, Composer, Cargo, Mix, Pub and R choose them. Nothing is downloaded but
these descriptions and nothing is run.

npm and Cargo install a package in several versions when they must. The others
have room for one, so a release is taken that everything asking for it allows.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from sbombox_core.generate.versions import Release, choose, crates_index, fits, releases, requirements

if TYPE_CHECKING:
    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient

__all__ = ["FOLLOWED_TYPES", "Need", "Node", "follow"]

_SEVERAL = {"npm", "cargo"}
#: Most packages followed, and most steps from the project, in one ecosystem.
_MAX_PACKAGES = 5_000
_MAX_STEPS = 60
_WORKERS = 32


@dataclass(frozen=True)
class Need:
    """One line of a release's manifest."""

    name: str
    wanted: str
    #: Extras of a Python package or features of a crate that are asked for.
    extras: tuple[str, ...] = ()
    #: Installed where it can be, such as the build for another system.
    optional: bool = False
    #: Expected to be there: brought in when nothing else does, never in a second version.
    peer: bool = False
    #: Not asked for: only which versions will do, should something else bring it.
    unasked: bool = False


@dataclass(eq=False)
class Node:
    """One package in the version chosen for it."""

    name: str
    version: str
    #: Whether the version is stated, and so cannot change.
    pinned: bool = False
    extras: set[str] = field(default_factory=set)
    #: Every range it was asked for in.
    wants: list[str] = field(default_factory=list)
    needs: list[tuple[Need, Node]] = field(default_factory=list)
    #: Whether it is there only because others expect it to be.
    peer: bool = False
    #: Whether only optional needs lead to it.
    optional: bool = True


Ask = Callable[[str], Any]


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _pairs(value: Any) -> list[tuple[str, str]]:
    return [(str(k), v) for k, v in _dict(value).items() if isinstance(v, str)]


# ------------------------------------------------------------------ what a release says it needs


def _npm(name: str, version: str, ask: Ask) -> Any:
    data = _dict(ask(f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version, safe='')}"))
    if data.get("version") != version:
        return None
    optional = {n for n, meta in _dict(data.get("peerDependenciesMeta")).items() if _dict(meta).get("optional")}
    return {
        "needs": _pairs(data.get("dependencies")), "optional": _pairs(data.get("optionalDependencies")),
        "peers": [(n, w) for n, w in _pairs(data.get("peerDependencies")) if n not in optional],
        "unasked": [(n, w) for n, w in _pairs(data.get("peerDependencies")) if n in optional],
    }  # fmt: skip


def _npm_needs(raw: dict[str, Any], extras: set[str]) -> list[Need]:
    found: dict[str, Need] = {}
    for kind in ("unasked", "needs", "peers", "optional"):  # an optional one is also among the others
        for name, wanted in raw.get(kind, []):
            if m := re.fullmatch(r"npm:((?:@[^@/]+/)?[^@/]+)(?:@(.+))?", wanted):
                name, wanted = m[1], m[2] or "*"
            if re.match(r"[a-z+]+:|[\w.-]+/|[./]", wanted):  # a repository, a folder or a file
                continue
            if kind != "peers" or name not in found or found[name].unasked:
                found[name] = Need(name, wanted, optional=kind == "optional", peer=kind in ("peers", "unasked"), unasked=kind == "unasked")
    return list(found.values())


def _pypi(name: str, version: str, ask: Ask) -> Any:
    info = _dict(_dict(ask(f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json")).get("info"))
    if not info:
        return None
    return {
        "needs": [x for x in _list(info.get("requires_dist")) if isinstance(x, str)],
        "version": str(info.get("version") or version), "withdrawn": info.get("yanked") is True,
    }  # fmt: skip


_SYSTEMS = (
    {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix", "platform_machine": "x86_64"},
    {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix", "platform_machine": "aarch64"},
    {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix", "platform_machine": "arm64"},
    {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt", "platform_machine": "AMD64"},
)
#: Versions of Python that get updates, and so are what a project without other word is run on.
PYTHONS = ("3.10", "3.11", "3.12", "3.13", "3.14")


def _python_needs(pythons: Iterable[str]) -> Callable[[dict[str, Any], set[str]], list[Need]]:
    from packaging.markers import Marker, UndefinedComparison, UndefinedEnvironmentName
    from packaging.requirements import InvalidRequirement, Requirement

    places = [
        {**system, "python_version": python, "python_full_version": f"{python}.0", "implementation_name": "cpython",
         "implementation_version": f"{python}.0", "platform_python_implementation": "CPython", "platform_release": "", "platform_version": ""}
        for python in pythons for system in _SYSTEMS
    ]  # fmt: skip
    known: dict[tuple[str, str], bool] = {}

    def applies(marker: Marker, extra: str) -> bool:
        key = (str(marker), extra)
        if key not in known:
            try:
                known[key] = any(marker.evaluate({**place, "extra": extra}) for place in places)
            except (UndefinedComparison, UndefinedEnvironmentName, ValueError):
                known[key] = "extra" not in key[0]
        return known[key]

    def needs(raw: dict[str, Any], extras: set[str]) -> list[Need]:
        found = []
        for line in raw.get("needs", []):
            try:
                asked = Requirement(line)
            except InvalidRequirement:
                continue
            if asked.url or asked.marker is not None and not any(applies(asked.marker, extra) for extra in ("", *sorted(extras))):
                continue
            found.append(Need(python_name(asked.name), str(asked.specifier) or "*", tuple(sorted(asked.extras))))
        return found

    return needs


def python_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _gem(name: str, version: str, ask: Ask) -> Any:
    """The index Bundler reads, which has each release in a line."""
    text = ask(f"text:https://rubygems.org/info/{quote(name, safe='')}")
    lines = [line.partition(" ") for line in (text.splitlines() if isinstance(text, str) else [])]
    # The release for every system, else that for one of them other than Java.
    fitting = [x for x in lines if x[0] == version] or [x for x in lines if x[0].startswith(f"{version}-") and not x[0].endswith("java")]
    if not fitting:
        return None
    listed = fitting[-1][2].partition("|")[0]
    return {"needs": [(n, w.replace("&", ", ") or "*") for n, _, w in (x.partition(":") for x in listed.split(",") if x)]}


def _composer(name: str, version: str, ask: Ask) -> Any:
    data = _list(_dict(_dict(ask(f"https://repo.packagist.org/p2/{quote(name)}.json")).get("packages")).get(name))
    needs: Any = {}
    instead: Any = {}
    for entry in map(_dict, data):  # each has only what differs from the one before it
        needs, instead = entry.get("require", needs), entry.get("replace", instead)
        if str(entry.get("version")).removeprefix("v") == version:
            listed = [(n, version if w == "self.version" else w) for n, w in _pairs(needs)]
            return {"needs": [(n.lower(), w) for n, w in listed if "/" in n and not n.endswith("-implementation")],
                    "replaces": [n.lower() for n in _dict(instead)]}  # fmt: skip
    return None


def _hex(name: str, version: str, ask: Ask) -> Any:
    data = _dict(ask(f"https://hex.pm/api/packages/{quote(name, safe='')}/releases/{quote(version, safe='')}"))
    listed = _dict(data.get("requirements"))
    return {"needs": [(n, str(_dict(r).get("requirement") or "*")) for n, r in listed.items() if not _dict(r).get("optional")]} if data else None


def _pub(name: str, version: str, ask: Ask) -> Any:
    data = _dict(_dict(ask(f"https://pub.dev/api/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}")).get("pubspec"))
    needs = []
    for other, wanted in _dict(data.get("dependencies")).items():
        entry = _dict(wanted)
        if not {"sdk", "git", "path"} & entry.keys():
            needs.append((str(other), str(entry.get("version") or "any") if entry else str(wanted or "any")))
    return {"needs": needs} if data else None


_WITH_R = frozenset("R base compiler datasets graphics grDevices grid methods parallel splines stats stats4 tcltk tools utils".split())


def _cran(name: str, version: str, ask: Ask) -> Any:
    data = _dict(ask(f"https://crandb.r-pkg.org/{quote(name, safe='')}/{quote(version, safe='')}"))
    listed = [pair for field in ("Depends", "Imports", "LinkingTo") for pair in _pairs(data.get(field))]
    return {"needs": [(n, w.replace("\n", " ")) for n, w in dict(listed).items() if n not in _WITH_R]} if data else None


def _plain(raw: dict[str, Any], extras: set[str]) -> list[Need]:
    return [Need(str(name), str(wanted)) for name, wanted in raw.get("needs", [])]


def _cargo(name: str, version: str, ask: Ask) -> Any:
    text = ask(f"text:{crates_index(name)}")
    for line in reversed(text.splitlines() if isinstance(text, str) else []):
        if f'"vers":"{version}' not in line:
            continue
        try:
            data = _dict(json.loads(line))
        except ValueError:
            continue
        if str(data.get("vers")).split("+")[0] == version.split("+")[0]:
            deps = [
                {k: d.get(k) for k in ("name", "req", "features", "optional", "default_features", "package")}
                for d in map(_dict, _list(data.get("deps"))) if d.get("kind") != "dev" and d.get("name")
            ]  # fmt: skip
            return {"needs": deps, "features": {**_dict(data.get("features")), **_dict(data.get("features2"))}}
    return None


def _cargo_needs(raw: dict[str, Any], extras: set[str]) -> list[Need]:
    """The dependencies that the features asked for turn on. A feature is a list of others and of ``dep:x``, ``x/y`` and ``x?/y``."""
    features = _dict(raw.get("features"))
    on: set[str] = set()
    more: dict[str, set[str]] = {}
    seen: set[str] = set()
    todo = sorted(extras)
    while todo:
        feature = todo.pop()
        if feature in seen:
            continue
        seen.add(feature)
        if feature.startswith("dep:"):
            on.add(feature[4:])
        elif "/" in feature:
            other, _, asked = feature.partition("/")
            more.setdefault(other.rstrip("?"), set()).add(asked)
            if not other.endswith("?"):
                todo.append(other) if other in features else on.add(other)
        elif feature in features:
            todo += [str(f) for f in _list(features[feature])]
        else:
            on.add(feature)  # an optional dependency is a feature of its own name
    found = []
    for entry in map(_dict, _list(raw.get("needs"))):
        name = str(entry.get("name"))
        if entry.get("optional") and name not in on:
            continue
        with_it = {str(f) for f in _list(entry.get("features"))} | more.get(name, set())
        if entry.get("default_features") is not False:
            with_it.add("default")
        found.append(Need(str(entry.get("package") or name), str(entry.get("req") or "*"), tuple(sorted(with_it))))
    return found


#: purl type -> what reads the manifest of a release, and what it needs of that with some extras.
_READ: dict[str, tuple[Callable[[str, str, Ask], Any], Callable[[dict[str, Any], set[str]], list[Need]] | None]] = {
    "npm": (_npm, _npm_needs), "pypi": (_pypi, None), "gem": (_gem, _plain), "composer": (_composer, _plain),
    "cargo": (_cargo, _cargo_needs), "hex": (_hex, _plain), "pub": (_pub, _plain), "cran": (_cran, _plain),
}  # fmt: skip
FOLLOWED_TYPES = tuple(_READ)



def _is_sound(raw: dict[str, Any]) -> bool:
    """Whether a kept answer has the shape of one."""
    pairs = [entry for kind in ("needs", "optional", "peers", "unasked") for entry in _list(raw.get(kind))]
    return isinstance(raw.get("needs"), list) and all(isinstance(e, (dict, str)) or isinstance(e, (list, tuple)) and len(e) == 2 for e in pairs)


# ------------------------------------------------------------------ choosing


class _Tree:
    def __init__(self, purl_type: str, client: RegistryClient, cache: LookupCache | None, as_of: datetime | None,
                 pythons: Iterable[str], known: Callable[[str], bool]) -> None:  # fmt: skip
        self.type = purl_type
        self.client, self.cache, self.as_of, self.may_ask = client, cache, as_of, known
        self.read, needs = _READ[purl_type]
        self.needs_of = needs or _python_needs(pythons)
        self.nodes: dict[str, list[Node]] = {}
        self.published: dict[str, list[Release]] = {}
        self.manifests: dict[tuple[str, str], dict[str, Any] | None] = {}
        self.texts: dict[str, Any] = {}
        self.guard, self.done = threading.Lock(), threading.Event()
        self.scouted: set[tuple[str, ...]] = set()
        #: Name -> the versions that will do for those which do not ask for it.
        self.unasked: dict[str, list[str]] = {}

    def key(self, name: str) -> str:
        return python_name(name) if self.type == "pypi" else name if self.type in ("npm", "cran") else name.lower()

    def ask(self, url: str) -> Any:
        """One file of an index is about every release of a package, so it is read once."""
        if not url.startswith("text:"):
            return self.client.fetch(url).value
        if url not in self.texts:
            self.texts[url] = self.client.fetch(url[5:], accept_json=False).value
        return self.texts[url]

    def manifest(self, place: tuple[str, str]) -> dict[str, Any] | None:
        name, version = place
        key = f"needs/{self.type}/{name}@{version}"
        kept = self.cache.get(key) if self.cache is not None else None
        if kept is not None and _is_sound(kept):
            return kept
        found = self.read(name, version, self.ask)
        if found is not None and self.cache is not None:
            self.cache.put(key, found)
        return _dict(found) if found is not None else None

    def releases(self, name: str) -> list[Release]:
        namespace, _, short = name.rpartition("/")
        return releases(self.type, namespace or None, short, self.client, self.cache)

    def fits(self, wanted: str, version: str) -> bool:
        alternatives = requirements(self.type, wanted)
        return alternatives is None or any(fits(self.type, tests, version) for tests in alternatives)

    def fitting(self, need: Need) -> Node | None:
        have = [n for n in self.nodes.get(self.key(need.name), []) if self.fits(need.wanted, n.version)]
        return have[-1] if have else None

    def place(self, need: Need) -> tuple[Node | None, bool]:
        """The package that answers ``need``, and whether what it brings has to be looked at (again)."""
        have = self.nodes.setdefault(self.key(need.name), [])
        others = self.unasked.setdefault(self.key(need.name), [])
        if need.unasked:
            others.append(need.wanted)
            if not (have and have[-1].peer) or self.fits(need.wanted, have[-1].version):
                return None, False
        node = self.fitting(need)
        if node is None and have and need.peer and not have[-1].peer:
            return have[-1], False
        if node is None:
            published = self.published.get(self.key(need.name), [])
            for other in have:  # one release for everything that asks
                if other.pinned or self.type == "npm" and not (need.peer and other.peer):
                    continue
                both = [r for r in published if all(self.fits(w, r.version) for w in other.wants)]
                if version := choose(self.type, need.wanted, both, self.as_of):
                    other.version = version
                    other.wants.append(need.wanted)
                    other.extras |= set(need.extras)
                    return other, True
            both = [r for r in published if all(self.fits(w, r.version) for w in others)] if need.peer else []
            version = None if need.peer and have else choose(self.type, need.wanted, both or published, self.as_of)
            if version is None:
                return (have[-1] if have else None), False
            node = Node(need.name, version, extras=set(need.extras), wants=[need.wanted], peer=need.peer)
            have.append(node)
            return node, True
        node.peer = node.peer and need.peer
        grown = not set(need.extras) <= node.extras
        node.extras |= set(need.extras)
        if need.wanted not in node.wants:
            node.wants.append(need.wanted)
        return node, grown

    def scout(self, need: Need) -> None:
        """Ask for what will most likely be asked for next, so that the answers are there when it is.

        What is chosen does not depend on it: a release that is not taken after all was read in vain.
        """
        from sbombox_core.enrich.client import RegistryUnreachableError

        asked = (self.key(need.name), need.wanted, *sorted(need.extras))
        if self.done.is_set() or need.unasked or not self.may_ask(need.name):
            return
        with self.guard:
            if asked in self.scouted or len(self.scouted) > _MAX_PACKAGES:
                return
            self.scouted.add(asked)
        try:
            version = choose(self.type, need.wanted, self.releases(need.name), self.as_of)
            raw = self.manifest((need.name, version)) if version and not self.done.is_set() else None
            for other in self.needs_of(raw, set(need.extras)) if raw else ():
                self.scouts.submit(self.scout, other)
        except (RegistryUnreachableError, RuntimeError):  # the registry does not answer, which is reported when it is asked in earnest, or all is done
            return

    def grow(self, direct: list[Node]) -> None:
        with ThreadPoolExecutor(_WORKERS) as self.scouts:
            try:
                self._grow(direct)
            finally:
                self.done.set()
                self.scouts.shutdown(cancel_futures=True)

    def _grow(self, direct: list[Node]) -> None:
        for node in direct:
            self.nodes.setdefault(self.key(node.name), []).append(node)
        work = list(direct)
        with ThreadPoolExecutor(_WORKERS) as pool:
            for _ in range(_MAX_STEPS):
                todo = sorted({(n.name, n.version) for n in work} - self.manifests.keys())
                if self.type in ("cargo", "gem"):
                    list(pool.map(self.manifest, {n: (n, v) for n, v in todo}.values()))
                self.manifests.update(zip(todo, pool.map(self.manifest, todo), strict=True))
                self.withdraw(work)
                asks: list[tuple[Node, Need]] = []
                for node in work:
                    node.needs = []
                    raw = self.manifests.get((node.name, node.version))
                    asks += [(node, need) for need in self.needs_of(raw, node.extras) if self.may_ask(need.name)] if raw else []
                for _, need in asks:
                    if self.fitting(need) is None:
                        self.scouts.submit(self.scout, need)
                names = {self.key(need.name): need.name for _, need in asks if not need.unasked and self.fitting(need) is None}
                unknown = sorted(names.keys() - self.published.keys())
                self.published.update(zip(unknown, pool.map(lambda k: self.releases(names[k]), unknown), strict=True))
                work = []
                asks.sort(key=lambda ask: (ask[1].peer, not ask[1].unasked))  # what asks for a version decides it before what takes any
                for node, need in asks:
                    target, look = self.place(need)
                    if target is not None:
                        node.needs.append((need, target))
                        if look and target not in work:
                            work.append(target)
                if not work or sum(map(len, self.nodes.values())) > _MAX_PACKAGES:
                    return

    def withdraw(self, work: list[Node]) -> None:
        """Take another release for one that its publisher withdrew, and write versions as the registry does."""
        for node in work:
            for _ in range(5):
                raw = self.manifests.get((node.name, node.version))
                if raw is None:
                    break
                if not raw.get("withdrawn") or node.pinned:
                    if (stated := str(raw.get("version") or node.version)) != node.version and self.fits(stated, node.version):
                        node.version = stated
                        self.manifests[node.name, stated] = raw
                    break
                key = self.key(node.name)
                published = self.published.get(key) or self.releases(node.name)
                self.published[key] = [replace(r, withdrawn=r.withdrawn or r.version == node.version) for r in published]
                both = [r for r in self.published[key] if all(self.fits(w, r.version) for w in node.wants)]
                version = choose(self.type, node.wants[0] if node.wants else "*", both, self.as_of)
                if version is None or version == node.version:
                    break
                node.version = version
                self.manifests[node.name, version] = self.manifest((node.name, version))

    def reached(self, direct: list[Node]) -> list[Node]:
        """What is still needed: a release that made way for another may have asked for more."""
        replaced = {n: node for nodes in self.nodes.values() for node in nodes
                    for n in _list(_dict(self.manifests.get((node.name, node.version))).get("replaces"))}  # fmt: skip
        found = dict.fromkeys(direct)
        for allow_optional in (False, True):
            todo = list(found)
            while todo:
                node = todo.pop()
                node.needs = [(need, replaced.get(need.name, target)) for need, target in node.needs if replaced.get(need.name) is not node]
                for need, target in node.needs:
                    if (allow_optional or not need.optional) and target not in found:
                        target.optional = allow_optional
                        found[target] = None
                        todo.append(target)
        return list(found)


def follow(
    purl_type: str,
    direct: list[Node],
    client: RegistryClient,
    cache: LookupCache | None = None,
    as_of: datetime | None = None,
    pythons: Iterable[str] = PYTHONS,
    may_ask: Callable[[str], bool] = lambda _: True,
) -> list[Node]:
    """``direct`` and everything these bring; a direct one that is not pinned may get another version.

    ``may_ask`` says whether a name may be looked up in the public registry.
    """
    tree = _Tree(purl_type, client, cache, as_of, pythons, may_ask)
    tree.grow(direct)
    for node in direct:
        node.optional = False
    return tree.reached(direct)
