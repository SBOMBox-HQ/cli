"""Which packages of a lockfile only development needs, where the file itself or the manifests beside it say.

npm, Yarn and Bun lockfiles have :attr:`Lockfile.shipped` for this. The others
do not say, or say it in a way that generators do not read. A package counts as
for development only when something asks for it in development and nothing that
is shipped needs it. In doubt it is part of the software.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, _dict, _json, _str, _toml, _yaml, package_key
from sbombox_core.generate.python import MAX_LOCKFILE_BYTES, _read_text, canonical_name

if TYPE_CHECKING:
    from sbombox_core.generate.lockfiles import LockedPackage, Lockfile
    from sbombox_core.generate.sources import ProjectFiles

__all__ = ["DEVELOPMENT", "DEVELOPMENT_GROUP", "development_packages", "gem_groups", "is_for_a_group", "is_development_requirements", "mix_dependencies", "opens_block", "python_listings", "requirements_kind"]

_log = logging.getLogger(__name__)

#: Component property of a package that is not part of the software.
DEVELOPMENT = "sbombox:component:development"
#: Groups, extras and requirements files that only people who work on the project install, by how they name them.
DEVELOPMENT_GROUP = re.compile(
    r"(?i)(?:.*[_-])?(?:tests?|testing|dev|develop|development|lint|linters?|linting)(?:[_-].*)?|"
    r"docs?|documentation|ci|typing|typecheck|mypy|coverage|bench|benchmarks?|debug|rubocop|danger"
)

#: Folders whose requirements files are for writing the documentation, or for checks before a commit.
_NOT_BUILT = re.compile(r"(?i)docs?|documentation|pre-commit")
#: Folders with code of others.
_COPIES = re.compile(r"(?i)vendor(?:ed|[_-]patched|[_-]prefixed)?|third[_-]?party|external")

#: The name and version of a package in a lockfile, as :func:`package_key` writes the name.
Key = tuple[str, str | None]
Found = dict[Path, set[Key]]


def development_packages(files: ProjectFiles) -> Found:
    """Lockfile -> the packages in it that only development needs."""
    found: Found = {}
    readers: tuple[tuple[str, Callable[[Path], set[Key]]], ...] = (
        ("uv.lock", _uv), ("poetry.lock", _poetry), ("pdm.lock", _pdm), ("pylock.toml", _pylock), ("Pipfile.lock", _pipenv),
    )  # fmt: skip
    for name, read in readers:
        for path in files.named(name):
            found[path] = _read(read, path)
    graphs: dict[str, Callable[[Lockfile], tuple[set[str], set[str]] | None]] = {
        "Cargo.lock": _cargo, "Gemfile.lock": _gem, "mix.lock": _mix, "pubspec.lock": _pub,
    }  # fmt: skip
    for lock in files.locks:
        if lock.path.name == "Cargo.lock" and _is_of_a_copy(lock.path, files):
            found[lock.path] = {(p.key, p.version) for p in lock.packages}
        elif asked := graphs.get(lock.path.name):
            asked = partial(_cargo, root=files.root) if asked is _cargo else asked
            found[lock.path] = _read(partial(_of_graph, lock, asked), lock.path)
    for path in files.named("composer.lock"):
        found[path] = _read(_composer, path)
    for path in files.requirements_files:
        folders = path.relative_to(files.root).parts[:-1]
        if not (is_development_requirements(path) or any(map(_NOT_BUILT.fullmatch, folders))):
            continue
        found[path] = {(package_key("pypi", None, n), v) for n, v in _pinned(path)}
    return {path: packages for path, packages in found.items() if packages}


def python_listings(files: ProjectFiles) -> Found:
    """Python lockfile or requirements file -> every package in it, for development or not."""
    found: Found = {}
    for name, table in (("uv.lock", "package"), ("poetry.lock", "package"), ("pdm.lock", "package"), ("pylock.toml", "packages")):
        for path in files.named(name):
            found[path] = _read(lambda p, table=table: {_python_key(e) for e in _entries(_toml(p), table)}, path)
    for path in files.named("Pipfile.lock"):
        found[path] = _read(lambda p: _pipenv_group(p, "default") | _pipenv_group(p, "develop"), path)
    for path in files.requirements_files:
        found[path] = {(package_key("pypi", None, n), v) for n, v in _pinned(path)}
    return found


def _of_graph(lock: Lockfile, asked: Callable[[Lockfile], tuple[set[str], set[str]] | None], _: Path) -> set[Key]:
    return _only(lock.packages, asked(lock))


def _read(read: Callable[[Path], set[Key]], path: Path) -> set[Key]:
    try:
        return read(path)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        _log.info("Cannot tell development packages from others in %s: %s", path, exc)
        return set()


# ------------------------------------------------------------------ graphs


def _only(packages: list[LockedPackage], asked: tuple[set[str], set[str]] | None) -> set[Key]:
    """The packages that the second of ``asked`` needs, and neither the first nor what nothing asks for does.

    ``asked`` holds names, or names and versions as in ``"serde 1.0.0"``.
    """
    if asked is None:
        return set()
    by_name: dict[str, list[LockedPackage]] = {}
    for package in packages:
        by_name.setdefault(_name(package).lower(), []).append(package)

    def named(name: str, version: str | None) -> list[LockedPackage]:
        found = by_name.get(name.lower(), [])
        return [p for p in found if p.version == version] or found if version else found

    def reach(start: Iterable[LockedPackage], seen: dict[int, LockedPackage]) -> dict[int, LockedPackage]:
        queue = list(start)
        while queue:
            package = queue.pop()
            if id(package) not in seen:
                seen[id(package)] = package
                if package.local and package.type != "pub":  # ``asked`` has what these need: a lockfile mixes both kinds
                    continue
                queue += [p for name, version in package.requires if name not in package.optional for p in named(name, version)]
        return seen

    def of(names: set[str]) -> list[LockedPackage]:
        return [p for text in names for p in named(text.partition(" ")[0], text.partition(" ")[2] or None)]

    shipped, development = reach(of(asked[0]), {}), reach(of(asked[1]), {})
    # What nothing is known to ask for may well be shipped, and so may what it needs.
    reach((p for p in packages if id(p) not in shipped and id(p) not in development), shipped)
    return {(p.key, p.version) for i, p in development.items() if i not in shipped and not p.local}


def _name(package: LockedPackage) -> str:
    return f"{package.namespace}/{package.name}" if package.namespace else package.name


def _manifests(lock: Path, name: str) -> list[Path]:
    """The manifests called ``name`` of the projects that share ``lock``: beside it, and below unless they have their own."""
    from sbombox_core.generate.sources import _SKIP_DIRS

    found: list[Path] = []
    queue = [(lock.parent, 0)]
    while queue:
        folder, depth = queue.pop()
        if depth and (folder / lock.name).exists():
            continue
        if (folder / name).is_file():
            found.append(folder / name)
        if depth < 6 and len(found) < 2000:
            queue += [
                (f, depth + 1) for f in folder.iterdir()
                if f.is_dir() and not f.is_symlink() and f.name not in _SKIP_DIRS and f.name not in ("target", "deps", "_build") and f.name[0] != "."
            ]  # fmt: skip
    return found


# ------------------------------------------------------------------ Python


def _python_key(entry: dict[str, Any]) -> Key:
    return package_key("pypi", None, canonical_name(str(entry.get("name")))), _str(entry.get("version"))


def _entries(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    listed = data.get(key)
    return [e for e in listed if isinstance(e, dict) and isinstance(e.get("name"), str)] if isinstance(listed, list) else []


def _python_graph(entries: list[dict[str, Any]], needs: Callable[[dict[str, Any]], Iterable[str]], asked: tuple[set[str], set[str]]) -> set[Key]:
    from sbombox_core.generate.lockfiles import LockedPackage

    packages = [
        LockedPackage(type="pypi", name=canonical_name(e["name"]), version=_str(e.get("version")), requires=[(canonical_name(n), None) for n in needs(e)])
        for e in entries
    ]
    names = {p.name for p in packages}
    if not all(n in names for n in asked[0]):  # the lockfile is older than the manifest
        return set()
    return _only(packages, asked)


def _uv(path: Path) -> set[Key]:
    """``uv.lock`` says what each extra and group asks for, so an extra counts as shipped only when something shipped asks for it."""
    data = _toml(path)
    entries = _entries(data, "package")
    by_name: dict[str, list[int]] = {}
    for i, entry in enumerate(entries):
        by_name.setdefault(canonical_name(entry["name"]), []).append(i)

    def edges(listed: Any, *, groups: bool) -> list[tuple[int, str]]:
        found: list[tuple[int, str]] = []
        for need in listed if isinstance(listed, list) else ():
            if not isinstance(need, dict) or not isinstance(need.get("name"), str) or not groups and _needs_a_group(need.get("marker")):
                continue
            named = by_name.get(canonical_name(need["name"]), [])
            version = _str(need.get("version"))
            extras = need.get("extra")
            for i in [i for i in named if version and entries[i].get("version") == version] or named:
                found += [(i, ""), *((i, str(extra)) for extra in (extras if isinstance(extras, list) else ()))]
        return found

    def reach(start: list[tuple[int, str]], *, groups: bool) -> set[tuple[int, str]]:
        seen: set[tuple[int, str]] = set()
        while start:
            i, extra = place = start.pop()
            if place not in seen:
                seen.add(place)
                start += edges(_dict(entries[i].get("optional-dependencies")).get(extra) if extra else entries[i].get("dependencies"), groups=groups)
        return seen

    def whole(i: int) -> list[tuple[int, str]]:
        return [(i, ""), *((i, str(extra)) for extra in _dict(entries[i].get("optional-dependencies")))]

    local = {i: next((str(v) for k, v in _dict(e.get("source")).items() if k in ("editable", "virtual", "directory")), None) for i, e in enumerate(entries)}
    listed = _dict(data.get("manifest")).get("members")
    members = {canonical_name(str(name)) for name in listed} if isinstance(listed, list) else set()
    own = [i for i, folder in local.items() if folder is not None and (folder == "." or canonical_name(entries[i]["name"]) in members)]
    own = own or [i for i, folder in local.items() if folder is not None]
    asked = [edge for i in own for group in _dict(entries[i].get("dev-dependencies")).values() for edge in edges(group, groups=True)]
    shipped = {i for i, _ in reach([place for i in own for place in whole(i)], groups=False)}
    development = {i for i, _ in reach(asked, groups=True)}
    # What nothing is known to ask for may well be shipped, and so may what it needs.
    shipped |= {i for i, _ in reach([place for i in range(len(entries)) if i not in shipped | development for place in whole(i)], groups=True)}
    return {_python_key(entries[i]) for i in development - shipped if local[i] is None}


def _needs_a_group(marker: Any) -> bool:
    """Whether a marker in a ``uv.lock`` holds only when a dependency group is asked for, which uv writes as an extra."""
    text = str(marker or "")
    return bool(text) and all(re.search(r"\bextra == 'group-", part) for part in re.split(r"\s+or\s+", text))


def _composer(path: Path) -> set[Key]:
    listed = _dict(_json(path)).get("packages-dev")
    return {
        (package_key("composer", *e["name"].rpartition("/")[::2]), _str(e.get("version")))
        for e in (listed if isinstance(listed, list) else ()) if isinstance(e, dict) and isinstance(e.get("name"), str)
    }  # fmt: skip


def _pipenv(path: Path) -> set[Key]:
    return _pipenv_group(path, "develop") - _pipenv_group(path, "default")


def _pipenv_group(path: Path, group: str) -> set[Key]:
    listed = _dict(_dict(_json(path)).get(group))
    return {(package_key("pypi", None, canonical_name(n)), str(_dict(e).get("version") or "").lstrip("=") or None) for n, e in listed.items()}


def _poetry(path: Path) -> set[Key]:
    """Poetry 2 writes the groups of each package, Poetry 1.4 and older its category. Those between write neither."""
    entries = _entries(_toml(path), "package")
    if any("groups" in e for e in entries):
        return {_python_key(e) for e in entries if isinstance(e.get("groups"), list) and e["groups"] and "main" not in e["groups"]}
    if any("category" in e for e in entries):
        return {_python_key(e) for e in entries if e.get("category") == "dev"}
    data = _toml(path.with_name("pyproject.toml"))
    project, poetry = _dict(data.get("project")), _dict(_dict(data.get("tool")).get("poetry"))
    main = {str(n) for n in _dict(poetry.get("dependencies"))} | set(_project_dependencies(project))
    groups = [poetry.get("dev-dependencies"), *(_dict(g).get("dependencies") for n, g in _dict(poetry.get("group")).items() if n != "main")]
    main |= {str(n) for n in _dict(_dict(_dict(poetry.get("group")).get("main")).get("dependencies"))}
    development = {str(n) for g in groups for n in _dict(g)} | set(_group_dependencies(data))
    asked = ({canonical_name(n) for n in main if n.lower() != "python"}, {canonical_name(n) for n in development})
    return _python_graph(entries, lambda e: _dict(e.get("dependencies")), asked)


def _project_dependencies(project: dict[str, Any]) -> Iterable[str]:
    extras = _dict(project.get("optional-dependencies")).values()
    for listed in (project.get("dependencies"), *extras):
        yield from _requirement_names(listed)


def _group_dependencies(data: dict[str, Any]) -> Iterable[str]:
    for listed in _dict(data.get("dependency-groups")).values():
        yield from _requirement_names(listed)


def _requirement_names(listed: Any) -> Iterable[str]:
    for text in listed if isinstance(listed, list) else []:
        if isinstance(text, str) and (m := re.match(r"\s*([A-Za-z0-9][\w.-]*)", text)):
            yield m[1]


def _pdm(path: Path) -> set[Key]:
    data, manifest = _toml(path), _toml(path.with_name("pyproject.toml"))
    entries = _entries(data, "package")
    older = _dict(_dict(_dict(manifest.get("tool")).get("pdm")).get("dev-dependencies"))
    groups = {canonical_name(str(n)) for n in [*_dict(manifest.get("dependency-groups")), *older]}
    groups -= {canonical_name(str(n)) for n in _dict(_dict(manifest.get("project")).get("optional-dependencies"))}
    if any("groups" in e for e in entries):
        wanted: dict[Key, bool] = {}
        for entry in entries:  # a package has one entry for each set of its extras
            listed = entry.get("groups")
            only = isinstance(listed, list) and bool(listed) and {canonical_name(str(g).lstrip(":")) for g in listed} <= groups
            wanted[_python_key(entry)] = wanted.get(_python_key(entry), True) and only
        return {key for key, only in wanted.items() if only}
    development = {*_group_dependencies(manifest), *(n for listed in older.values() for n in _requirement_names(listed))}
    shipped = {canonical_name(n) for n in _project_dependencies(_dict(manifest.get("project")))}
    return _python_graph(entries, lambda e: _requirement_names(e.get("dependencies")), (shipped, {canonical_name(n) for n in development}))


def _pylock(path: Path) -> set[Key]:
    """Packages of a :pep:`751` lockfile that are installed for a dependency group only."""
    wanted: dict[Key, bool] = {}
    for entry in _entries(_toml(path), "packages"):
        wanted[_python_key(entry)] = wanted.get(_python_key(entry), True) and is_for_a_group(entry.get("marker"))
    return {key for key, only in wanted.items() if only}


def is_for_a_group(marker: Any) -> bool:
    """Whether a ``pylock.toml`` marker holds only when a dependency group is asked for."""
    text = str(marker or "")
    return not re.search(r"\bnot\s+in\s+dependency_groups\b", text) and all(
        re.search(r"\bin\s+dependency_groups\b", part) for part in re.split(r"\s+or\s+", text)
    )


def requirements_kind(path: Path) -> str:
    """What a pip requirements file is for, by its name: ``dev`` for ``requirements-dev.txt`` and ``requirements/dev.txt``."""
    return re.sub(r"(?i)[-_.]*(?:requirements|reqs|deps)[-_.]*", "-", path.stem).strip("-")


def _named_for_development(path: Path) -> bool:
    return bool(DEVELOPMENT_GROUP.fullmatch(requirements_kind(path)))


def is_development_requirements(path: Path) -> bool:
    """Whether a requirements file is for development by its name, and no other one beside or above it includes it."""
    if not _named_for_development(path):
        return False
    others = [p for folder in (path.parent, path.parent.parent) for p in folder.glob("*.[ti][xn]*") if p.suffix in (".txt", ".in")]
    return not any(
        (other.parent / included).resolve() == path.resolve()
        for other in others if ("requirements" in other.name or other.parent.name == "requirements") and not _named_for_development(other)
        for included in re.findall(r"(?m)^\s*(?:-r|--requirement)[\s=]+(\S+)", _read_text(other, MAX_MANIFEST_BYTES) or "")
    )  # fmt: skip


def _pinned(path: Path) -> Iterable[tuple[str, str]]:
    for m in re.finditer(r"(?m)^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,\\#]+)", _read_text(path, MAX_LOCKFILE_BYTES) or ""):
        yield canonical_name(m[1]), m[2]


# ------------------------------------------------------------------ Rust


def _crates(lock: Path, root: Path) -> dict[str, dict[str, Any]]:
    """The manifests of the crates that share ``lock``, those that are in another folder of the project included."""
    queue = _manifests(lock, "Cargo.toml")
    found: dict[str, dict[str, Any]] = {}
    seen = set(queue)
    while queue:
        path = queue.pop()
        data = _toml(path)
        if not data:
            continue
        if name := _str(_dict(data.get("package")).get("name")):
            found.setdefault(name, data)
        workspace = _dict(data.get("workspace"))
        tables = [data, workspace, *(_dict(t) for t in _dict(data.get("target")).values())]
        members = workspace.get("members")
        folders = [m for m in (members if isinstance(members, list) else []) if isinstance(m, str) and ".." in m and "*" not in m]
        folders += [
            p for t in tables for f in ("dependencies", "build-dependencies", "dev-dependencies") for w in _dict(t.get(f)).values() if (p := _str(_dict(w).get("path")))
        ]  # fmt: skip
        for folder in folders:
            other = (path.parent / folder / "Cargo.toml").resolve()
            if other not in seen and len(seen) < 2000 and other.is_relative_to(root.resolve()) and other.is_file():
                seen.add(other)
                queue.append(other)
    return found


def _cargo(lock: Lockfile, root: Path | None = None) -> tuple[set[str], set[str]] | None:
    """A crate of the project has its development dependencies in the same list as the others."""
    manifests = _crates(lock.path, root or lock.path.parent)
    shared = _dict(_dict(_toml(lock.path.with_name("Cargo.toml")).get("workspace")).get("dependencies"))

    def names(tables: list[dict[str, Any]], *fields: str) -> set[str]:
        found = set()
        for table in tables:
            for field in fields:
                for name, wanted in _dict(table.get(field)).items():
                    entry = _dict(wanted)
                    entry = _dict(shared.get(name)) if entry.get("workspace") is True else entry
                    found.add((_str(entry.get("package")) or name).replace("_", "-"))
        return found

    shipped, development = set(), set()
    for crate in (p for p in lock.packages if p.local):
        needs = {f"{name} {version or ''}".strip() for name, version in crate.requires}
        data = manifests.get(crate.name)
        if data is None:
            shipped |= needs
            continue
        tables = [data, *(_dict(t) for t in _dict(data.get("target")).values())]
        only = names(tables, "dev-dependencies", "dev_dependencies")
        only -= names(tables, "dependencies", "build-dependencies", "build_dependencies")
        tests = {n for n in needs if n.partition(" ")[0].replace("_", "-") in only}
        development |= tests
        shipped |= needs - tests
        shipped.add(f"{crate.name} {crate.version or ''}".strip())
    return shipped, development


def _is_of_a_copy(path: Path, files: ProjectFiles) -> bool:
    """Whether this ``Cargo.lock`` came with a crate copied into the project. Cargo only uses the project's own."""
    folders = path.relative_to(files.root).parts[:-1]
    if not any(_COPIES.fullmatch(folder) for folder in folders):
        return False
    name = _str(_dict(_dict(_toml(path.with_name("Cargo.toml"))).get("package")).get("name"))
    above = {lock.path.parent: lock for lock in files.locks if lock.path.name == "Cargo.lock" and lock.path != path}
    return bool(name) and any(p.name == name for folder in path.parent.parents if folder in above for p in above[folder].packages)


# ------------------------------------------------------------------ Ruby


_BLOCK = re.compile(r"(?:if|unless|case|begin|while|until|def|for)\b|.*\bdo\b\s*(?:\|[^|]*\|)?\s*$")


def opens_block(line: str) -> bool:
    """Whether a line of Ruby opens a block that a later ``end`` closes."""
    return _BLOCK.match(line) is not None and not re.search(r"\bend\s*$", line)


def gem_groups(text: str) -> dict[str, bool] | None:
    """The gems of a ``Gemfile``, and whether each is in development groups only; ``None`` if it cannot be followed."""
    found: dict[str, bool] = {}
    blocks: list[bool] = []
    text = re.sub(r"(?m)(^|\s)#[^\n{]*$", "", text)
    for line in re.sub(r",\s*\n\s*", ", ", text).splitlines():
        line = line.strip()
        if m := re.match(r"gem\s*\(?\s*[\"']([\w.-]+)[\"'](.*)", line):
            given = re.search(r"\bgroups?\s*(?::|=>)\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+|[\"']\w+[\"'])", m[2])
            only = any(blocks) or bool(given and _is_development(given[1]))
            found[m[1]] = found.get(m[1], True) and only
        elif re.match(r"end\b", line):
            if not blocks:
                return None
            blocks.pop()
        elif opens_block(line):
            group = re.match(r"group\b\s*\(?(.*?)\)?\s*\bdo\b", line)
            # Bundler installs an optional group only for who asks for it.
            optional = bool(group and re.search(r"\boptional\s*(?::|=>)\s*true\b", group[1]))
            blocks.append(optional or bool(group and _is_development(re.sub(r",?\s*(?::?optional\s*(?::|=>)\s*\w+)", "", group[1]))))
    return None if blocks else found


def _is_development(groups: str) -> bool:
    names = re.findall(r"\w+", re.sub(r"%i", "", groups))
    return bool(names) and all(DEVELOPMENT_GROUP.fullmatch(n) for n in names) and "default" not in names


def _gem(lock: Lockfile) -> tuple[set[str], set[str]] | None:
    groups = gem_groups(_read_text(lock.path.with_name("Gemfile"), MAX_MANIFEST_BYTES) or "")
    if groups is None:
        return None
    for path in _gemspecs(lock.path.parent):
        if groups.get(path.stem):  # a gem of the repository's own that only development uses
            continue
        for kind, name in re.findall(r"(?m)^[^#\n]*\.add_(\w*?)_?dependency\s*\(?\s*[\"']([\w.-]+)[\"']", _read_text(path, MAX_MANIFEST_BYTES) or ""):
            groups[name] = groups.get(name, True) and kind == "development"
    direct = {name for name, _ in lock.direct or ()}
    development = {name for name, only in groups.items() if only and name in direct}
    here = [p for p in lock.packages if p.local and not (p.name in development and p.name in direct)]
    own = {name for p in here for name, _ in p.requires} | {p.name for p in here}
    ships = (direct - development) | own
    development |= {name for p in lock.packages if p.local and p not in here for name, _ in p.requires} - ships
    return ships, development


def _gemspecs(folder: Path) -> list[Path]:
    return sorted([*folder.glob("*.gemspec"), *folder.glob("*/*.gemspec")])[:200]


# ------------------------------------------------------------------ Elixir and Dart


def mix_dependencies(text: str) -> list[tuple[str, str, bool]]:
    """The dependencies in a ``mix.exs``: name, what follows it, and whether it is for development and tests only."""
    text = re.sub(r"(?<![\"\w])#[^\n{]*", "", text)
    found = []
    for name, more in re.findall(r"\{\s*:(\w+)\s*,\s*((?:[^{}]|\{[^{}]*\})*)\}", text):
        only = re.search(r"\bonly:\s*(?:(\[[^\]]*\]|:\w+)|~w[(\[{]([^)\]}]*)[)\]}]a)", more)
        environments = re.findall(r"\w+", only[1] or only[2]) if only else []
        found.append((name, more, bool(environments) and all(DEVELOPMENT_GROUP.fullmatch(e) for e in environments)))
    return found


def _mix(lock: Lockfile) -> tuple[set[str], set[str]] | None:
    asked: dict[str, bool] = {}
    for path in _manifests(lock.path, "mix.exs"):
        for name, more, only in mix_dependencies(_read_text(path, MAX_MANIFEST_BYTES) or ""):
            package = re.search(r"\bhex:\s*:\"?([\w.-]+)", more)
            name = package[1] if package else name
            asked[name] = asked.get(name, True) and only
    return {n for n, only in asked.items() if not only}, {n for n, only in asked.items() if only}


def _pub(lock: Lockfile) -> tuple[set[str], set[str]] | None:
    """``pubspec.lock`` does not say what a package needs: that is known once pub.dev has been asked.

    A package from a Git repository is not on pub.dev and may need any of the
    others, unless ``pub get`` has run and left what each one needs.
    """
    if not lock.graph:
        return None
    shipped, development = set(), set()
    for path in _manifests(lock.path, "pubspec.yaml"):
        data = _dict(_yaml(path))
        shipped |= {str(n) for field in ("dependencies", "dependency_overrides") for n in _dict(data.get(field))}
        development |= {str(n) for n in _dict(data.get("dev_dependencies"))}
    development -= shipped
    return shipped, development
