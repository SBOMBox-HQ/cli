"""What a project asks for where no lockfile says what it gets.

A manifest names direct dependencies, mostly as ranges. They are listed with
their range, and with a version only when just one is allowed. With a lockfile
beside or above it, a manifest adds nothing and is not read.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sbombox_core.generate.formats.languages import (
    NOT_SHIPPED,
    _names,
    _text,
    _yaml,
    pip_requirement,
)
from sbombox_core.generate.formats.listing import Listing, exact_version
from sbombox_core.generate.lockfiles import _dict, _json, _str, _toml


def _locked(path: Path, *names: str) -> bool:
    """Whether one of the lockfiles ``names`` is beside ``path``, or above it in the same repository."""
    here = path.parent
    for _ in range(8):
        if any((here / name).exists() for name in names) or (
            "Package.resolved" in names and any(here.glob("*.xc*/**/Package.resolved"))
        ):
            return True
        if (here / ".git").exists() or here.parent == here:
            return False
        here = here.parent
    return False


def _done(found: Listing) -> Listing | None:
    return found.finish() if found.components or found.own else None


def _from(registry: Any) -> dict[str, str] | None:
    """The purl qualifiers of a package from a registry of the project's own, by its address or the name it is given."""
    text = str(registry or "").strip()
    return {"repository_url": text if "://" in text else f"https://{text}.invalid"} if text else None


def _git(found: Listing, url: str, ref: str | None, name: str, *, optional: bool = False) -> None:
    found.repository(url, ref, name=name, wanted=None if ref else "*", direct=True, optional=optional)


# ------------------------------------------------------------------ JavaScript

_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
              "deno.lock", "node_modules", "rush.json")  # fmt: skip


def package_json(path: Path) -> Listing | None:
    data = _dict(_json(path))
    found = Listing("JavaScript", path)
    if name := _str(data.get("name")):
        found.own.append(("npm", name))
    if _locked(path, *_NPM_LOCKS):
        return _done(found)
    for field, optional in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
        for name, wanted in _dict(data.get(field)).items():
            _npm_package(found, name, str(wanted).strip(), optional)
    return _done(found)


def _npm_package(found: Listing, name: str, wanted: str, optional: bool = False) -> None:
    if re.match(r"(?:workspace|file|link|portal|patch|catalog):|\.{0,2}/|~/", wanted):
        return
    if alias := re.fullmatch(r"npm:((?:@[^/@]+/)?[^@]+)(?:@(.*))?", wanted):
        name, wanted = alias[1], alias[2] or "*"
    short = re.fullmatch(r"(?:github:)?([\w.-]+/[\w.-]+?)(?:\.git)?(?:#(.+))?", wanted)
    if short and not wanted.startswith("@"):
        _git(found, f"https://github.com/{short[1]}", short[2], name, optional=optional)
    elif "://" in wanted:
        url, _, ref = wanted.partition("#")
        if url.startswith("git") or url.endswith(".git"):
            _git(found, url.removeprefix("git+"), ref.removeprefix("semver:") or None, name, optional=optional)
        elif url.startswith("https://"):
            found.archive(url, name=name, direct=True, optional=optional)
    else:
        found.package("npm", name, exact_version(wanted), wanted=wanted or "*", direct=True, optional=optional)


def deno_json(path: Path) -> Listing | None:
    if _locked(path, "deno.lock"):
        return None
    text = re.sub(r"^\s*//[^\n]*|,(?=\s*[}\]])", "", _text(path), flags=re.M)
    found = Listing("Deno", path)
    for kind, name, wanted in re.findall(r'"(npm|jsr):/?((?:@[\w.-]+/)?[\w.-]+)(?:@([^"/]+))?[^"]*"', text):
        if kind == "jsr":
            scope, _, short = name.removeprefix("@").partition("/")
            found.package("npm", f"@jsr/{scope}__{short}", exact_version(wanted), wanted=wanted or "*", direct=True,
                          qualifiers={"repository_url": "https://npm.jsr.io"})  # fmt: skip
        else:
            found.package("npm", name, exact_version(wanted), wanted=wanted or "*", direct=True)
    return _done(found)


# ------------------------------------------------------------------ Python

_PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml", "pixi.lock")


def requirements_lock(path: Path) -> Listing | None:
    """``requirements.lock`` of Rye. Helm has a file of that name too, read with its ``requirements.yaml``."""
    return None if re.search(r"^dependencies:", _text(path), re.M) else requirements(path)


def _requirements(found: Listing, lines: Iterable[Any], *, optional: bool = False) -> None:
    for line in lines:
        if isinstance(line, str) and line.strip():
            pip_requirement(found, line, optional=optional)


def requirements(path: Path) -> Listing | None:
    """A pip requirements file: what is not pinned in it. Another tool finds the rest, which is the same package."""
    if path.suffix == ".in" and path.with_suffix(".txt").is_file():
        return None
    text = re.sub(r"\\\s*\n", " ", _text(path))
    found = Listing("Python", path)
    stem = f"{path.parent.name}-{path.stem}" if path.parent.name in ("requirements", "reqs", "deps") else path.stem
    kind = re.sub(r"(?i)^.*?(?:requirements|reqs|deps)[-_.]?|[-_.]?requirements$", "", stem)
    lines = [x.strip() for x in text.splitlines()]
    _requirements(
        found,
        (x for x in lines if x and not x.startswith(("#", ".", "/", "http")) and (not x.startswith("-") or "git+" in x)),
        optional=bool(kind and NOT_SHIPPED.fullmatch(kind)),
    )
    return _done(found)


def pyproject(path: Path) -> Listing | None:
    data = _dict(_toml(path))
    project, poetry = _dict(data.get("project")), _dict(_dict(data.get("tool")).get("poetry"))
    found = Listing("Python", path)
    if name := _str(project.get("name")) or _str(poetry.get("name")):
        found.own.append(("pypi", name))
    if _locked(path, *_PYTHON_LOCKS):
        return _done(found)
    _requirements(found, _names(project.get("dependencies")))
    for group in _dict(project.get("optional-dependencies")).values():
        _requirements(found, _names(group), optional=True)
    for group in _dict(data.get("dependency-groups")).values():
        _requirements(found, _names(group), optional=True)
    groups = _dict(poetry.get("group"))
    for listed, optional in (
        (poetry.get("dependencies"), False),
        (poetry.get("dev-dependencies"), True),
        *((_dict(g).get("dependencies"), True) for g in groups.values()),
    ):
        for name, wanted in _dict(listed).items():
            if name != "python":
                _python_table(found, name, wanted, optional)
    return _done(found)


def _python_table(found: Listing, name: str, wanted: Any, optional: bool) -> None:
    entry = _dict(wanted)
    if entry.get("path"):
        return
    if git := _str(entry.get("git")):
        _git(found, git, _str(entry.get("rev")) or _str(entry.get("tag")) or _str(entry.get("branch")), name, optional=optional)
        return
    text = str(entry.get("version") or "*") if entry else str(wanted)
    exact = re.fullmatch(r"={0,2}\s*(\d[\w.+!-]*)", text.strip())
    found.package("pypi", name, exact[1] if exact else None, wanted=text, direct=True,
                  optional=optional or entry.get("optional") is True)  # fmt: skip


def pipfile(path: Path) -> Listing | None:
    if _locked(path, *_PYTHON_LOCKS):
        return None
    data = _dict(_toml(path))
    found = Listing("Python", path)
    for field, optional in (("packages", False), ("dev-packages", True)):
        for name, wanted in _dict(data.get(field)).items():
            if _dict(wanted).get("path"):
                continue
            _python_table(found, name, wanted, optional)
    return _done(found)


def setup_py(path: Path) -> Listing | None:
    """``setup.py`` and ``setup.cfg``, as far as the lists are written out in them. Nothing is run."""
    found = Listing("Python", path)
    locked = _locked(path, *_PYTHON_LOCKS)
    if path.suffix == ".cfg":
        text = _text(path)
        if m := re.search(r"^name\s*=\s*([\w.-]+)\s*$", text, re.M):
            found.own.append(("pypi", m[1]))
        if not locked and (m := re.search(r"^install_requires\s*=\s*\n?((?:[ \t]+[^\n]*\n?|[ \t]*\n|[^\s=\[]+[^=\n]*\n)*?)(?=^\S|\Z)", text, re.M)):  # noqa: E501
            _requirements(found, (x.strip() for x in m[1].splitlines() if not x.strip().startswith("#")))
        return _done(found)
    try:
        tree = ast.parse(_text(path))
    except (SyntaxError, ValueError, MemoryError):
        return None
    named = {
        target.id: node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }

    def value(node: ast.expr | None) -> Any:
        node = named.get(node.id) if isinstance(node, ast.Name) else node
        try:
            return ast.literal_eval(node) if node is not None else None
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "setup":
            given = {k.arg: k.value for k in node.keywords if k.arg}
            if name := _str(value(given.get("name"))):
                found.own.append(("pypi", name))
            if not locked:
                needs = value(given.get("install_requires"))
                _requirements(found, needs if isinstance(needs, list | tuple) else [])
                for extra in _dict(value(given.get("extras_require"))).values():
                    _requirements(found, extra if isinstance(extra, list | tuple) else [], optional=True)
    return _done(found)


# ------------------------------------------------------------------ PHP, Ruby, Rust, Dart, Elixir, Swift, CocoaPods


def composer(path: Path) -> Listing | None:
    data = _dict(_json(path))
    found = Listing("PHP", path)
    if name := _str(data.get("name")):
        found.own.append(("composer", name))
    if not _locked(path, "composer.lock"):
        for field, optional in (("require", False), ("require-dev", True)):
            for name, wanted in _dict(data.get(field)).items():
                if "/" in name:  # not PHP itself or one of its extensions
                    found.package("composer", name, exact_version(str(wanted)), wanted=str(wanted), direct=True, optional=optional)
    return _done(found)


def gemfile(path: Path) -> Listing | None:
    """``Gemfile`` and ``*.gemspec``."""
    text = re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M)
    found = Listing("Ruby", path)
    if path.suffix == ".gemspec":
        if m := re.search(r"\.name\s*=\s*[\"']([\w.-]+)", text):
            found.own.append(("gem", m[1]))
        if not _locked(path, "Gemfile.lock", "gems.locked"):
            for kind, name, more in re.findall(r"\.add_(\w*?)_?dependency\s*\(?\s*[\"']([\w.-]+)[\"']([^\n]*)", text):
                wanted = ", ".join(re.findall(r"[\"']\s*([<>=~!]*\s*\d[^\"']*)[\"']", more))
                found.package("gem", name, exact_version(wanted), wanted=wanted or "*", direct=True, optional=kind == "development")
        return _done(found)
    if _locked(path, "Gemfile.lock", "gems.locked"):
        return None
    blocks: list[bool] = []
    places: list[str | None] = []
    for line in text.splitlines():
        line = line.strip()
        if re.match(r"(?:group|platforms?|source|git|path|if|unless|install_if)\b.*(?:\bdo\b|^(?:if|unless)\b)", line):
            blocks.append(bool(re.match(r"group\b.*:(?:development|test|ci|lint|docs?)\b", line)))
            place = re.match(r"source\s*\(?\s*[\"']([^\"']+)", line)
            places.append(place[1] if place and not re.match(r"https?://(?:index\.)?rubygems\.org", place[1]) else None)
        elif re.match(r"end\b", line) and blocks:
            blocks.pop()
            places.pop()
        elif m := re.match(r"gem\s*\(?\s*[\"']([\w.-]+)[\"'](.*)", line):
            if re.search(r"\bpath\s*(?::|=>)", m[2]):
                continue
            optional = any(blocks) or bool(re.search(r"group[s]?\s*(?::|=>)\s*\[?\s*:(?:development|test)", m[2]))
            git = re.search(r"(?:\b|:)(git|github)\s*(?::|=>)\s*[\"']([^\"']+)", m[2])
            if git:
                ref = re.search(r"(?:\b|:)(?:ref|tag|branch)\s*(?::|=>)\s*[\"']([^\"']+)", m[2])
                _git(found, git[2] if git[1] == "git" else f"https://github.com/{git[2]}", ref[1] if ref else None, m[1], optional=optional)
                continue
            wanted = ", ".join(re.findall(r"(?:^|,)\s*[\"']\s*([<>=~!]*\s*\d[^\"']*)[\"']", m[2]))
            given = re.search(r"\bsource\s*(?::|=>)\s*[\"']([^\"']+)", m[2])
            place = given[1] if given else next((p for p in reversed(places) if p), None)
            found.package("gem", m[1], exact_version(wanted), wanted=wanted or "*", direct=True, optional=optional,
                          qualifiers=_from(place) if place and "rubygems.org" not in place else None)  # fmt: skip
    return _done(found)


def cargo(path: Path) -> Listing | None:
    data = _dict(_toml(path))
    found = Listing("Rust", path)
    if name := _str(_dict(data.get("package")).get("name")):
        found.own.append(("cargo", name))
    if _locked(path, "Cargo.lock"):
        return _done(found)
    shared: dict[str, Any] = {}
    here = path.parent
    for _ in range(8):
        above = _dict(_toml(here / "Cargo.toml")) if (here / "Cargo.toml").is_file() else {}
        if "workspace" in above:
            shared = _dict(_dict(above.get("workspace")).get("dependencies"))
            break
        if (here / ".git").exists():
            break
        here = here.parent
    tables = [data, *(_dict(t) for t in _dict(data.get("target")).values())]
    for table in tables:
        for field, optional in (("dependencies", False), ("build-dependencies", True), ("dev-dependencies", True)):
            for name, wanted in _dict(table.get(field)).items():
                entry = _dict(wanted)
                if entry.get("workspace") is True:
                    wanted = shared.get(name, "*")
                    entry = _dict(wanted)
                real = _str(entry.get("package")) or name
                if git := _str(entry.get("git")):
                    _git(found, git, _str(entry.get("rev")) or _str(entry.get("tag")) or _str(entry.get("branch")), real, optional=optional)
                    continue
                text = str(entry.get("version") or ("" if entry.get("path") else "*")) if entry else str(wanted)
                if text and not entry.get("path"):
                    exact = exact_version(text) if text.strip().startswith("=") else None
                    found.package("cargo", real, exact, wanted=text, direct=True, optional=optional,
                                  qualifiers=_from(entry.get("registry") or entry.get("registry-index")))  # fmt: skip
    return _done(found)


def pubspec(path: Path) -> Listing | None:
    data = _yaml(path)
    found = Listing("Dart", path)
    if name := _str(data.get("name")):
        found.own.append(("pub", name))
    if not _locked(path, "pubspec.lock"):
        for field, optional in (("dependencies", False), ("dev_dependencies", True)):
            for name, wanted in _dict(data.get(field)).items():
                entry = _dict(wanted)
                if entry.get("sdk") or entry.get("path"):
                    continue
                if git := entry.get("git"):
                    url = git if isinstance(git, str) else _str(_dict(git).get("url"))
                    if url:
                        _git(found, url, _str(_dict(git).get("ref")), name, optional=optional)
                    continue
                text = str(entry.get("version") if entry else wanted if wanted is not None else "any")
                hosted = entry.get("hosted")
                url = hosted if isinstance(hosted, str) else _dict(hosted).get("url")
                found.package("pub", name, exact_version(text), wanted=text, direct=True, optional=optional, qualifiers=_from(url))
    return _done(found)


def mix(path: Path) -> Listing | None:
    if _locked(path, "mix.lock"):
        return None
    text = re.sub(r"(?<![\"\w])#[^\n]*", "", _text(path))
    body = re.search(r"\bdefp?\s+deps\b.*?(?=\n  end)", text, re.S)
    found = Listing("Elixir", path)
    for name, more in re.findall(r"\{\s*:(\w+)\s*,\s*([^{}]*)\}", body[0] if body else ""):
        optional = bool(re.search(r"\bonly:\s*\[?\s*:(?:dev|test|docs)", more)) and ":prod" not in more
        if re.search(r"\b(?:path|in_umbrella):", more):
            continue
        if git := re.search(r"\b(git|github):\s*\"([^\"]+)\"", more):
            ref = re.search(r"\b(?:ref|tag|branch):\s*\"([^\"]+)\"", more)
            _git(found, git[2] if git[1] == "git" else f"https://github.com/{git[2]}", ref[1] if ref else None, name, optional=optional)
            continue
        wanted = re.match(r"\"([^\"]+)\"", more)
        private = re.search(r"\b(?:repo|organization):\s*\"([^\"]+)\"", more)
        found.package("hex", name, exact_version(wanted[1]) if wanted else None, wanted=wanted[1] if wanted else "*", direct=True,
                      optional=optional, qualifiers=_from(private[1]) if private else None)  # fmt: skip
    return _done(found)


def package_swift(path: Path) -> Listing | None:
    if _locked(path, "Package.resolved"):
        return None
    text = re.sub(r"^\s*//[^\n]*", "", _text(path), flags=re.M)
    found = Listing("Swift", path)
    for more, url, rest in re.findall(r"\.package\(\s*([^()]*?)url:\s*\"([^\"]+)\"\s*,?((?:[^()]|\([^()]*\))*)\)", text):
        address = re.sub(r"^(?:https?://|git@|ssh://git@)|\.git$", "", url).replace(":", "/", 1)
        exact = re.search(r"exact[:(]\s*\"([^\"]+)\"", rest)
        found.package("swift", address, exact[1] if exact else None, wanted=" ".join(rest.split()) or "*", direct=True)
    return _done(found)


def podfile(path: Path) -> Listing | None:
    text = re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M)
    found = Listing("CocoaPods", path)
    if path.suffix == ".podspec":
        if m := re.search(r"\.name\s*=\s*[\"']([\w.+-]+)", text):
            found.own.append(("cocoapods", m[1]))
    if _locked(path, "Podfile.lock"):
        return _done(found)
    for name, more in re.findall(r"^\s*(?:pod|\w+\.(?:ios\.|osx\.)?dependency)\s*\(?\s*[\"']([\w.+/-]+)[\"']([^\n]*)", text, re.M):
        if re.search(r":?path\s*(?::|=>)", more):
            continue
        name = name.split("/")[0]
        git = re.search(r":git\s*=>\s*[\"']([^\"']+)", more) or re.search(r"\bgit:\s*[\"']([^\"']+)", more)
        ref = re.search(r":?(?:tag|commit|branch)\s*(?::|=>)\s*[\"']([^\"']+)", more)
        wanted = ", ".join(re.findall(r"[\"']\s*([<>=~!]*\s*\d[^\"']*)[\"']", more))
        if git:
            _git(found, git[1], ref[1] if ref else None, name)
        elif ("cocoapods", name) not in found.own:
            found.package("cocoapods", name, exact_version(wanted), wanted=wanted or "*", direct=True)
    return _done(found)


# ------------------------------------------------------------------ smaller languages


def julia_project(path: Path) -> Listing | None:
    data = _dict(_toml(path))
    found = Listing("Julia", path)
    if name := _str(data.get("name")):
        found.own.append(("julia", name))
    if not isinstance(data.get("deps"), dict) and not found.own:
        return None
    if not (_locked(path, "Manifest.toml") or any(path.parent.glob("*Manifest*.toml"))):
        compat = _dict(data.get("compat"))
        for name, uuid in _dict(data.get("deps")).items():
            found.package("julia", name, None, wanted=str(compat.get(name) or "*"), qualifiers={"uuid": str(uuid)}, direct=True)
    return _done(found)


def cpanfile(path: Path) -> Listing | None:
    if _locked(path, "cpanfile.snapshot"):
        return None
    found = Listing("Perl", path)
    depth = 0
    for line in re.sub(r"#[^\n]*", "", _text(path)).splitlines():
        if re.match(r"\s*(?:on|feature)\b.*(?:\{|sub)", line):
            depth += bool(re.search(r"test|develop|build|configure", line))
        elif re.match(r"\s*\}", line) and depth:
            depth -= 1
        elif m := re.match(r"\s*(?:requires|recommends)\s*\(?\s*[\"']([\w:]+)[\"'](?:\s*(?:=>|,)\s*[\"']?([^\"';)]+))?", line):
            if m[1] != "perl":  # a module, whose distribution most often has its name
                wanted = (m[2] or "*").strip()
                found.package("cpan", m[1].replace("::", "-"), exact_version(wanted[2:]) if wanted.startswith("==") else None,
                              wanted=wanted, direct=True, optional=depth > 0)  # fmt: skip
    return _done(found)


def shard(path: Path) -> Listing | None:
    if _locked(path, "shard.lock"):
        return None
    data = _yaml(path)
    found = Listing("Crystal", path)
    hosts = {"github": "https://github.com/", "gitlab": "https://gitlab.com/", "bitbucket": "https://bitbucket.org/", "git": ""}
    for field, optional in (("dependencies", False), ("development_dependencies", True)):
        for name, entry in _dict(data.get(field)).items():
            entry = _dict(entry)
            place = next((hosts[h] + str(entry[h]) for h in hosts if entry.get(h)), None)
            wanted = str(entry.get("version") or "*")
            ref = next((str(entry[k]) for k in ("tag", "commit", "branch") if entry.get(k)), None) or exact_version(wanted)
            if place:
                found.repository(place, ref, name=name, wanted=None if ref else wanted, direct=True, optional=optional)
    return _done(found)


def nimble_file(path: Path) -> Listing | None:
    if _locked(path, "nimble.lock"):
        return None
    found = Listing("Nim", path)
    for line in re.findall(r"^\s*requires\b[:(\s]*(.*(?:\n\s*\"[^\n]*)*)", re.sub(r"(?m)^\s*#.*$", "", _text(path)), re.M):
        for text in re.findall(r"\"([^\"]+)\"", line):
            for entry in text.split(","):
                m = re.fullmatch(r"\s*(\S+?)\s*((?:[<>=~^#@]).*)?", entry)
                if m is None or m[1].lower() == "nim":
                    continue
                wanted = (m[2] or "*").strip()
                exact = exact_version(wanted) if wanted.startswith("==") else None
                if "://" in m[1]:
                    found.repository(m[1], exact or (wanted[1:] if wanted.startswith("#") else None), wanted=wanted, direct=True)
                else:
                    found.package("generic", m[1], exact, wanted=wanted, direct=True)
    return _done(found)


def dub_file(path: Path) -> Listing | None:
    if _locked(path, "dub.selections.json"):
        return None
    found = Listing("D", path)
    listed: dict[str, str] = {}
    if path.suffix == ".sdl":
        for name, wanted in re.findall(r"^\s*dependency\s+\"([\w:-]+)\"[^\n]*?\bversion=\"([^\"]+)\"", _text(path), re.M):
            listed[name] = wanted
    else:
        for name, entry in _dict(_dict(_json(path)).get("dependencies")).items():
            wanted = entry if isinstance(entry, str) else _str(_dict(entry).get("version"))
            if wanted:
                listed[name] = wanted
    for name, wanted in listed.items():
        name = name.partition(":")[0]
        if not name:  # a part of this project
            continue
        version = exact_version(wanted)
        address = {"download_url": f"https://code.dlang.org/packages/{name}/{version}.zip"} if version else None
        found.package("generic", name, version, wanted=wanted, qualifiers=address, direct=True)
    return _done(found)


def gleam_toml(path: Path) -> Listing | None:
    data = _dict(_toml(path))
    if _locked(path, "manifest.toml"):
        return None
    found = Listing("Gleam", path)
    for field, optional in (("dependencies", False), ("dev-dependencies", True), ("dev_dependencies", True)):
        for name, wanted in _dict(data.get(field)).items():
            if isinstance(wanted, str):
                found.package("hex", name, exact_version(wanted), wanted=wanted, direct=True, optional=optional)
    return _done(found)


def cartfile(path: Path) -> Listing | None:
    if _locked(path, "Cartfile.resolved"):
        return None
    found = Listing("Carthage", path)
    for kind, source, wanted in re.findall(r"^\s*(github|git)\s+\"([^\"]+)\"\s*([^\n#]*)", _text(path), re.M):
        url = source if kind == "git" or "://" in source else f"https://github.com/{source}"
        exact = exact_version(wanted) if wanted.startswith("==") else None
        found.repository(url, exact, wanted=wanted.strip() or "*", direct=True)
    return _done(found)


def wally_toml(path: Path) -> Listing | None:
    if _locked(path, "wally.lock"):
        return None
    data = _dict(_toml(path))
    found = Listing("Wally", path)
    for field, optional in (("dependencies", False), ("server-dependencies", False), ("dev-dependencies", True)):
        for wanted in _dict(data.get(field)).values():
            name, _, asked = str(wanted).partition("@")
            if "/" in name:
                exact = exact_version(asked) if asked.startswith("=") else None
                found.package("generic", name, exact, wanted=asked or "*", direct=True, optional=optional)
    return _done(found)


def hpack(path: Path) -> Listing | None:
    """A Haskell ``package.yaml``."""
    data = _yaml(path)
    listed = data.get("dependencies")
    if not isinstance(listed, list) or any(path.parent.glob("*.cabal")):
        return None
    found = Listing("Haskell", path)
    parts = [listed, *(_dict(data.get("library")).get("dependencies") or [],)]
    for part in parts:
        for entry in part if isinstance(part, list) else [part]:
            text = entry if isinstance(entry, str) else str(_dict(entry).get("name") or "")
            if (m := re.match(r"([A-Za-z][\w-]*)\s*(.*)", text)) and m[1] != "base":
                exact = exact_version(m[2]) if m[2].startswith("==") else None
                found.package("hackage", m[1], exact, wanted=m[2] or "*", direct=True)
    return _done(found)


def paket_dependencies(path: Path) -> Listing | None:
    if _locked(path, "paket.lock"):
        return None
    found = Listing("Paket", path)
    for name, wanted in re.findall(r"^\s*nuget\s+([\w.-]+)\s*([^\n]*)", _text(path), re.M):
        wanted = re.split(r"\s+\w+:", wanted)[0].strip()
        found.package("nuget", name, exact_version(wanted), wanted=wanted or "*", direct=True)
    return _done(found)


def rebar(path: Path) -> Listing | None:
    if _locked(path, "rebar.lock"):
        return None
    text = re.sub(r"%[^\n]*", "", _text(path))
    body = re.search(r"\{deps,\s*\[(.*?)\]\s*\}\s*\.", text, re.S)
    found = Listing("Erlang", path)
    for name, wanted in re.findall(r"\{(\w+),\s*\"([^\"]+)\"\s*\}", body[1] if body else ""):
        found.package("hex", name, exact_version(wanted), wanted=wanted, direct=True)
    for name, url, ref in re.findall(r"\{(\w+),(?:\s*\"[^\"]*\",)?\s*\{git(?:_subdir)?,\s*\"([^\"]+)\"(?:,\s*(?:\{\w+,\s*)?\"([^\"]+)\")?", body[1] if body else ""):
        _git(found, url, ref or None, name)
    return _done(found)
