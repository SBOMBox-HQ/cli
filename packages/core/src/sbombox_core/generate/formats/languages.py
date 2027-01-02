"""Lockfiles of language package managers that generators miss, read as each format defines them."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sbombox_core.generate.development import is_for_a_group
from sbombox_core.generate.formats.listing import Listing, exact_version, file_in, sha256
from sbombox_core.generate.lockfiles import (
    MAX_MANIFEST_BYTES,
    _dict,
    _json,
    _sri,
    _str,
    _toml,
    _yaml_documents,
)
from sbombox_core.generate.python import MAX_LOCKFILE_BYTES, _read_text

#: Groups, environments and features whose packages do not ship, by how people name them.
NOT_SHIPPED = re.compile(r"(?i)(?:.*[_-])?(?:test|tests|testing|lint|linting|docs?|dev|develop|development|build|bench|"
                         r"benchmarks?|fake|format|fmt|tools?|analyzers?|ci|check|checks|coverage|typecheck|types|"
                         r"integration.*|.*tests?|docs?asp|examples?)(?:[_-].*)?")  # fmt: skip


def _text(path: Path) -> str:
    return _read_text(path, MAX_LOCKFILE_BYTES) or ""


def _yaml(path: Path, *, aliases: bool = False) -> dict[str, Any]:
    return _dict(next(iter(_yaml_documents(path, aliases=aliases)), None))


def _tables(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _names(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


# ------------------------------------------------------------------ Julia


def julia(path: Path) -> Listing | None:
    data = _toml(path)
    listed = data.get("deps") if "manifest_format" in data else data
    if not isinstance(listed, dict):
        return None
    own = _str(data.get("julia_version"))
    found = Listing("Julia", path)
    project = _dict(_toml(path.with_name("Project.toml")).get("deps"))
    for name, entries in listed.items():
        for entry in _tables(entries):
            if "path" in entry:
                continue
            uuid = _str(entry.get("uuid"))
            qualifiers = {"uuid": uuid} if uuid else {}
            source = _str(entry.get("repo-url"))
            # Part of Julia itself: it has Julia's version.
            found.package(
                "julia", name, _str(entry.get("version")) or own, qualifiers=qualifiers, direct=name in project,
                source=source,
            )  # fmt: skip
            needs = entry.get("deps")
            for other in needs if isinstance(needs, list | dict) else ():
                found.link(name, str(other))
    return found.finish() if found.components else None


# ------------------------------------------------------------------ R


def r_license(text: str | None) -> list[str]:
    """R's own licence notation as SPDX: ``MIT + file LICENSE``, ``GPL (>= 2) | BSD_3_clause``."""
    found = []
    for part in re.split(r"\s*\|\s*", text or ""):
        part = re.sub(r"\s*\+\s*file\s+LICEN[CS]E\s*$", "", part.strip(), flags=re.I)
        m = re.fullmatch(r"(A?L?GPL)(?:\s*\((>=|==)\s*([\d.]+)\)|-([\d.]+)|\s+([\d.]+))?", part)
        if m:
            number = m[3] or m[4] or m[5]
            if number:
                full = number if "." in number else f"{number}.0"
                found.append(f"{m[1]}-{full}-{'or-later' if m[2] == '>=' else 'only'}")
                continue
        fixed = {
            "MIT": "MIT", "BSD_3_clause": "BSD-3-Clause", "BSD_2_clause": "BSD-2-Clause", "CC0": "CC0-1.0",
            "Apache License 2.0": "Apache-2.0", "Apache License (== 2.0)": "Apache-2.0", "Apache-2.0": "Apache-2.0",
            "Apache License (>= 2)": "Apache-2.0", "Apache License (>= 2.0)": "Apache-2.0", "Apache License": "Apache-2.0",
            "Artistic-2.0": "Artistic-2.0", "BSL-1.0": "BSL-1.0", "MPL-2.0": "MPL-2.0", "Unlimited": "Unlimited",
            "Mozilla Public License 2.0": "MPL-2.0", "MPL (>= 2)": "MPL-2.0", "EUPL": "EUPL-1.2",
        }.get(part)  # fmt: skip
        if fixed is None:
            fixed = part if re.fullmatch(r"[A-Z][\w.-]*\d[\w.-]*", part) else None
        if fixed is None:
            return []
        found.append(fixed)
    return [" OR ".join(dict.fromkeys(found))] if found else []


_R_ITSELF = {"R", "base", "compiler", "datasets", "graphics", "grDevices", "grid", "methods", "parallel", "splines",
             "stats", "stats4", "tcltk", "tools", "utils"}  # fmt: skip


def _r_needs(entry: dict[str, Any]) -> Iterator[str]:
    for field in ("Requirements", "Depends", "Imports", "LinkingTo", "Requires"):
        value = entry.get(field)
        for item in value if isinstance(value, list) else str(value or "").split(","):
            if name := re.match(r"\s*([A-Za-z][\w.]*)", str(item)):
                if name[1] not in _R_ITSELF:
                    yield name[1]


def _r_package(found: Listing, entry: dict[str, Any], direct: bool) -> None:
    name, version = _str(entry.get("Package")), _str(entry.get("Version"))
    if not name or not version:
        return
    kind = str(entry.get("Source") or entry.get("RemoteType") or "").lower()
    owner, repository = entry.get("RemoteUsername") or entry.get("GithubUsername"), entry.get("RemoteRepo") or entry.get("GithubRepo")  # noqa: E501
    licenses = r_license(_str(entry.get("License")))
    if kind in ("github", "gitlab", "bitbucket") and owner and repository:
        host = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}[kind]
        revision = _str(entry.get("RemoteSha")) or _str(entry.get("GithubSHA1")) or _str(entry.get("RemoteRef"))
        found.repository(f"https://{host}/{owner}/{repository}", revision, name=name, version=version, key=name,
                         licenses=licenses, direct=direct)  # fmt: skip
    elif kind not in ("local", "unknown"):
        bioconductor = kind == "bioconductor" or "biocViews" in entry
        place = _str(entry.get("Repository")) or ""
        named = re.fullmatch(r"(?i)(?:CRAN|RSPM|PPM|P3M|Posit.*|Bioc.*|BioC.*)?", place)
        origin = {} if named else {"repository_url": place if "://" in place else f"https://{place}.invalid"}
        found.package("bioconductor" if bioconductor else "cran", name, version, licenses=licenses, direct=direct,
                      qualifiers=origin)  # fmt: skip
    for other in _r_needs(entry):
        found.link(name, other)


def renv(path: Path) -> Listing | None:
    packages = _dict(_dict(_json(path)).get("Packages"))
    found = Listing("R", path)
    declared = set(_r_needs(_dcf(path.with_name("DESCRIPTION"))[0])) if path.with_name("DESCRIPTION").is_file() else set()
    for name, entry in packages.items():
        _r_package(found, _dict(entry), name in declared)
    return found.finish() if found.components else None


def _dcf(path: Path) -> list[dict[str, Any]]:
    """The records of a file such as ``DESCRIPTION``: ``Field: value`` lines, records apart by an empty one."""
    records: list[dict[str, Any]] = [{}]
    field = None
    for line in _text(path).splitlines():
        if not line.strip():
            if records[-1]:
                records.append({})
            field = None
        elif line[0].isspace() and field:
            records[-1][field] += f" {line.strip()}"
        elif m := re.match(r"([\w@/.-]+):\s*(.*)", line):
            field = m[1]
            records[-1][field] = m[2]
    return records


def packrat(path: Path) -> Listing | None:
    found = Listing("R", path)
    for record in _dcf(path):
        _r_package(found, record, False)
    return found.finish() if found.components else None


def r_description(path: Path) -> Listing | None:
    """An R package or project without a lockfile: what it asks for, whose versions the day decides."""
    record = _dcf(path)[0]
    if not {"Package", "Imports", "Depends"} & set(record) or any(
        (path.parent / n).is_file() for n in ("renv.lock", "packrat/packrat.lock")
    ):
        return None
    found = Listing("R", path)
    for field in ("Depends", "Imports", "LinkingTo"):
        for item in str(record.get(field) or "").split(","):
            if (m := re.fullmatch(r"\s*([A-Za-z][\w.]*)\s*(?:\(([^)]*)\))?\s*", item)) and m[1] not in _R_ITSELF:
                pinned = m[2] and re.fullmatch(r"==\s*([\w.-]+)", m[2].strip())
                found.package("cran", m[1], pinned[1] if pinned else None, wanted=m[2] or "*", direct=True)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Perl


def cpan(path: Path) -> Listing | None:
    found = Listing("Perl", path)
    provides: dict[str, str] = {}
    current, section = None, ""
    needs: list[tuple[str, str]] = []
    for line in _text(path).splitlines():
        depth = len(line) - len(line.lstrip())
        text = line.strip()
        if depth == 2:
            current, section = text, ""
        elif depth == 4 and current:
            section = text.partition(":")[0]
            if section == "pathname":
                author = re.match(r"pathname:\s*\w/\w\w/([\w-]+)/", text)
                m = re.fullmatch(r"(.+?)-(v?\d[\w.]*(?:-TRIAL\d*)?)", current)
                if m:
                    found.package("cpan", f"{author[1]}/{m[1]}" if author else m[1], m[2], key=current)
        elif depth == 6 and current:
            module = text.split()[0]
            if section == "provides":
                provides.setdefault(module, current)
            elif section == "requirements":
                needs.append((current, module))
    for source, module in needs:
        if module in provides:
            found.link(source, provides[module])
    if not found.components:
        return None
    asked = re.findall(r"^\s*(?:requires|recommends)\s*\(?\s*['\"]([\w:]+)", _text(path.with_name("cpanfile")), re.M)
    found.mark_direct(*(provides[m] for m in asked if m in provides))
    return found.finish()


# ------------------------------------------------------------------ Crystal, Nim, D, Haxe, Lean, Fortran, Ada, V


def crystal(path: Path) -> Listing | None:
    shards = _dict(_yaml(path).get("shards"))
    manifest = _yaml(path.with_name("shard.yml"))
    direct, tests = _dict(manifest.get("dependencies")), _dict(manifest.get("development_dependencies"))
    found = Listing("Crystal", path)
    for name, entry in shards.items():
        entry = _dict(entry)
        version = str(entry.get("version") or entry.get("commit") or "")
        if name in tests and name not in direct:
            continue
        url = next((entry[k] for k in ("git", "hg", "fossil") if isinstance(entry.get(k), str)), None)
        for host in ("github", "gitlab", "bitbucket"):
            if isinstance(entry.get(host), str):
                url = f"https://{host}.{'org' if host == 'bitbucket' else 'com'}/{entry[host]}"
        if url is None:
            continue
        commit = re.search(r"\+git\.commit\.([0-9a-f]{40})", version)
        number = version.partition("+")[0]
        found.repository(url, commit[1] if commit else f"v{number}", name=name, version=number, direct=name in direct)
    return found.finish() if found.components else None


def nimble(path: Path) -> Listing | None:
    found = Listing("Nim", path)
    for name, entry in _dict(_dict(_json(path)).get("packages")).items():
        entry = _dict(entry)
        if url := _str(entry.get("url")):
            found.repository(url, _str(entry.get("vcsRevision")), name=name, version=_str(entry.get("version")))
            for other in _names(entry.get("dependencies")):
                found.link(name, other)
    return found.finish() if found.components else None


def dub(path: Path) -> Listing | None:
    manifest = _dict(_json(path.with_name("dub.json"))).get("dependencies")
    sdl = re.findall(r'^\s*dependency\s+"([^"]+)"', _text(path.with_name("dub.sdl")), re.M)
    direct = {n.partition(":")[0] for n in (*_dict(manifest), *sdl)}
    found = Listing("D", path)
    for name, entry in _dict(_dict(_json(path)).get("versions")).items():
        if isinstance(entry, dict):
            url = _str(entry.get("repository"))
            if url:
                found.repository(url.removeprefix("git+"), _str(entry.get("version")), name=name, direct=name in direct)
            continue
        version = str(entry).removeprefix("~")
        address = f"https://code.dlang.org/packages/{name}/{version}.zip"
        found.package("generic", name, version, qualifiers={"download_url": address}, direct=name in direct)
    return found.finish() if found.components else None


def haxe(path: Path) -> Listing | None:
    listed = _dict(_json(path)).get("dependencies")
    if isinstance(listed, dict):  # haxelib.json: name -> version, or nothing for any
        listed = [{"name": n, "type": "haxelib", "version": v} for n, v in listed.items()]
    found = Listing("Haxe", path)
    for entry in _tables(listed):
        name, version, url = _str(entry.get("name")), _str(entry.get("version")), _str(entry.get("url"))
        if not name:
            continue
        if url:
            found.repository(url, _str(entry.get("ref")), name=name)
        elif version and version.startswith("git:"):
            address, _, ref = version[4:].partition("#")
            found.repository(address, ref or None, name=name)
        else:
            address = f"https://lib.haxe.org/p/{name}/{version}/download/"
            found.package("generic", name, version, qualifiers={"download_url": address} if version else None)
    return found.finish() if found.components else None


def lean(path: Path) -> Listing | None:
    found = Listing("Lean", path)
    for entry in _tables(_dict(_json(path)).get("packages")):
        entry = _dict(entry.get("git")) or entry  # older manifests
        if url := _str(entry.get("url")):
            found.repository(url, _str(entry.get("rev")), name=_str(entry.get("name")), direct=not entry.get("inherited"))
    return found.finish() if found.components else None


def fortran(path: Path) -> Listing | None:
    found = Listing("Fortran", path)
    for name, entry in _dict(_toml(path).get("dependencies")).items():
        entry = _dict(entry)
        if url := _str(entry.get("git")):
            found.repository(url, _str(entry.get("tag")) or _str(entry.get("rev")) or _str(entry.get("branch")), name=name)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Lua


def luarocks(path: Path) -> Listing | None:
    text = _text(path)
    found = Listing("Lua", path)
    block = re.search(r"\bdependencies\s*=\s*\{(.*?)\}", re.sub(r"\b(?:test|build)_dependencies\s*=\s*\{.*?\}", "", text, flags=re.S), re.S)  # noqa: E501
    for quoted, plain, version in re.findall(
        r'(?:\[\s*["\']([^"\']+)["\']\s*\]|([\w.]+))\s*=\s*["\']([^"\']+)["\']', block[1] if block else ""
    ):
        found.package("luarocks", quoted or plain, version)
    return found.finish() if found.components else None


def rockspec(path: Path) -> Listing | None:
    if path.with_name("luarocks.lock").is_file():
        return None
    text = re.sub(r"--[^\n]*", "", _text(path))
    block = re.search(r"^\s*dependencies\s*=\s*\{(.*?)\}", text, re.S | re.M)
    found = Listing("Lua", path)
    for entry in re.findall(r'["\']([^"\']+)["\']', block[1] if block else ""):
        name, _, wanted = entry.strip().partition(" ")
        if name and name != "lua":
            found.package("luarocks", name, exact_version(wanted.replace("==", "")), wanted=wanted or "*", direct=True)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Elm, PureScript, Gleam, Deno


def elm(path: Path) -> Listing | None:
    """An Elm package is a GitHub repository, and its release a tag there."""
    data = _dict(_json(path))
    listed = _dict(data.get("dependencies"))
    found = Listing("Elm", path, public=True)
    if data.get("type") == "application":
        for kind in ("direct", "indirect"):
            for name, version in _dict(listed.get(kind)).items():
                found.repository(f"https://github.com/{name}", str(version), key=name, direct=kind == "direct")
    elif data.get("type") == "package":
        for name, wanted in listed.items():
            found.repository(f"https://github.com/{name}", None, key=name, wanted=str(wanted), direct=True)
    return found.finish() if found.components else None


def purescript(path: Path) -> Listing | None:
    data = _dict(_json(path))
    found = Listing("PureScript", path)
    for name, entry in _dict(data.get("packages")).items():
        entry = _dict(entry)
        version = _str(entry.get("version"))
        if entry.get("type") == "registry" and version:
            address = f"https://packages.registry.purescript.org/{name}/{version}.tar.gz"
            digest = _sri(entry.get("integrity"))
            found.package("generic", name, version, qualifiers={"download_url": address}, hashes=[digest] if digest else [])
        elif entry.get("type") == "git" and _str(entry.get("url")):
            found.repository(entry["url"], _str(entry.get("rev")), name=name)
        for other in _names(entry.get("dependencies")):
            found.link(name, other)
    for package in _dict(_dict(data.get("workspace")).get("packages")).values():
        core = _dict(_dict(package).get("core")) or _dict(package)
        wanted = core.get("dependencies")
        found.mark_direct(*(next(iter(d), "") if isinstance(d, dict) else str(d) for d in wanted or []))
    return found.finish() if found.components else None


def gleam(path: Path) -> Listing | None:
    data = _toml(path)
    listed = _tables(data.get("packages"))
    if not listed or "requirements" not in data:
        return None
    manifest = _toml(path.with_name("gleam.toml"))
    shipped = _dict(manifest.get("dependencies"))
    entries = {e["name"]: e for e in listed if isinstance(e.get("name"), str)}
    names = _reached(entries, shipped, "requirements") if manifest else set(entries)
    found = Listing("Gleam", path)
    for name in (n for n in entries if n in names):
        entry = entries[name]
        if entry.get("source") == "git" and _str(entry.get("repo")):
            found.repository(entry["repo"], _str(entry.get("commit")), name=name, direct=name in shipped)
        elif entry.get("source") == "hex":
            found.package("hex", name, _str(entry.get("version")), hashes=sha256(entry.get("outer_checksum")),
                          direct=name in shipped)  # fmt: skip
        for other in _names(entry.get("requirements")):
            found.link(name, other)
    return found.finish() if found.components else None


def _reached(entries: dict[str, dict[str, Any]], start: Any, field: str) -> set[str]:
    """The entries that ``start`` needs, through whatever ``field`` lists."""
    seen: set[str] = set()
    waiting = [n for n in start if n in entries]
    while waiting:
        name = waiting.pop()
        if name not in seen:
            seen.add(name)
            waiting += [n for n in _names(entries[name].get(field)) if n in entries]
    return seen


def deno(path: Path) -> Listing | None:
    data = _dict(_json(path))
    packages = _dict(data.get("packages")) or data
    found = Listing("Deno", path)
    specifiers = {str(k): str(v) for k, v in (_dict(data.get("specifiers")) or _dict(packages.get("specifiers"))).items()}
    npm = _dict(packages.get("npm"))
    for full, entry in _dict(npm.get("packages")).items() or npm.items():
        name, version = _at(full)
        if name and version and isinstance(entry, dict):
            digest = _sri(entry.get("integrity"))
            found.package("npm", name, version.partition("_")[0], key=f"npm:{full}", hashes=[digest] if digest else [])
            needs = entry.get("dependencies")
            for other in needs.values() if isinstance(needs, dict) else _names(needs):
                target = str(other)
                if target not in npm and (alone := [k for k in npm if k.rpartition("@")[0] == target]):
                    target = alone[0]
                found.link(f"npm:{full}", f"npm:{target}")
    for full, entry in _dict(packages.get("jsr")).items():
        name, version = _at(full)
        if name and version:
            # How JSR itself names a package for npm clients.
            scope, _, short = name.lstrip("@").partition("/")
            found.package("npm", f"@jsr/{scope}__{short}", version, key=f"jsr:{full}",
                          qualifiers={"repository_url": "https://npm.jsr.io"})  # fmt: skip
            for other in _names(_dict(entry).get("dependencies")):
                exact = specifiers.get(other) or next((v for k, v in specifiers.items() if k.startswith(f"{other}@")), "")
                found.link(f"jsr:{full}", f"{_at(other)[0] or other}@{_at(exact)[1] or exact}")
    for url in (*_dict(data.get("remote")), *(_dict(data) if "version" not in data else ())):
        _deno_remote(found, str(url))
    wanted = [str(d) for d in _names(_dict(data.get("workspace")).get("dependencies"))]
    found.mark_direct(*(f"{_at(w)[0]}@{_at(v)[1] or v}" for w in wanted if (v := specifiers.get(w))))
    return found.finish() if found.components else None


def _at(full: str) -> tuple[str, str]:
    """``@std/assert@1.0.13`` as its name and version."""
    name, _, version = full.partition("_")[0].rpartition("@") if full.count("@") > 1 else full.rpartition("@")
    return (name, version) if name and name not in ("npm:", "jsr:") else (full, "")


def _deno_remote(found: Listing, url: str) -> None:
    """Modules used by address: one component for each release, not for each of its files."""
    if m := re.match(r"https://deno\.land/(?:x/)?([\w.-]+)@v?([\w.+-]+)/", url):
        found.package("generic", m[1], m[2], qualifiers={"download_url": url[: m.end() - 1]})
    elif m := re.match(r"https://(?:esm\.sh|cdn\.skypack\.dev|unpkg\.com|cdn\.jsdelivr\.net/npm)/(?:v\d+/|stable/|\*)?"
                       r"((?:@[\w.-]+/)?[\w.-]+)@([\w.+-]+)", url):  # fmt: skip
        found.package("npm", m[1], m[2])
    elif m := re.match(r"https://raw\.githubusercontent\.com/([\w.-]+/[\w.-]+)/(?:refs/tags/)?([\w.-]+)/", url):
        found.repository(f"https://github.com/{m[1]}", m[2])


# ------------------------------------------------------------------ Conda and Python


def _conda_file(url: str) -> tuple[str, str, str, dict[str, str]] | None:
    """Name, version, build and purl qualifiers of a package at ``url``."""
    m = re.fullmatch(r"(.+)-([^-]+)-([^-]+)", file_in(url))
    if m is None:
        return None
    parts = re.split(r"[?#]", url)[0].split("/")
    qualifiers = {"build": m[3], "subdir": parts[-2], "channel": parts[-3]} if len(parts) > 3 else {"build": m[3]}
    if len(parts) > 5 and not re.search(r"//(?:conda\.anaconda\.org|repo\.anaconda\.com|(?:repo\.)?prefix\.dev)/", url):
        qualifiers["repository_url"] = "/".join(parts[:-2])
    return m[1], m[2], m[3], qualifiers


class _Conda:
    """One component for each release, though every platform has a build of its own."""

    def __init__(self, found: Listing) -> None:
        self._found = found
        self._entries: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def add(self, name: str, version: str, qualifiers: dict[str, str], digest: Any, **more: Any) -> None:
        self._entries.setdefault((name, version), []).append({"qualifiers": qualifiers, "digest": digest, **more})

    def finish(self) -> None:
        for (name, version), entries in self._entries.items():
            first = entries[0]
            shared = {k: v for k, v in first["qualifiers"].items() if all(e["qualifiers"].get(k) == v for e in entries)}
            digests = {str(e["digest"]) for e in entries}
            self._found.package(
                "conda", name, version, key=name, qualifiers=shared,
                hashes=sha256(first["digest"]) if len(digests) == 1 else [],
                licenses=next((e["licenses"] for e in entries if e.get("licenses")), None),
                direct=any(e.get("direct") for e in entries), optional=all(e.get("optional") for e in entries),
            )  # fmt: skip
            for entry in entries:
                for other in entry.get("needs", ()):
                    self._found.link(name, other)


def conda_lock(path: Path) -> Listing | None:
    data = _yaml(path)
    found = Listing("Conda", path)
    conda = _Conda(found)
    for entry in _tables(data.get("package")):
        name, version = _str(entry.get("name")), str(entry.get("version") or "")
        digest = _dict(entry.get("hash")).get("sha256")
        category = str(entry.get("category") or "main")
        if not name or not version or NOT_SHIPPED.fullmatch(category):
            continue
        needs = [n for n in _dict(entry.get("dependencies")) if not n.startswith("__")]
        if entry.get("manager") == "pip":
            found.package("pypi", name, version, hashes=sha256(digest))
            for other in needs:
                found.link(name, other)
        elif parts := _conda_file(str(entry.get("url") or "")):
            conda.add(name, version, parts[3], digest, needs=needs)
    conda.finish()
    return found.finish() if found.components else None


#: Folders with the environments of machines that run checks.
_FOR_CHECKS = re.compile(r"(?i)circle(?:ci)?|github|azure(?:-pipelines)?|gitlab|\.?ci|tests?|lint|docs?|dev")


def conda_explicit(path: Path) -> Listing | None:
    """A list of conda packages by address, as ``conda list --explicit`` and conda-lock write it."""
    text = _text(path)
    if not re.search(r"^@EXPLICIT\b", text, re.M) or _FOR_CHECKS.fullmatch(path.parent.name):
        return None  # not one, or of a machine that runs tests
    found = Listing("Conda", path)
    conda = _Conda(found)
    for address in re.findall(r"^(https?://\S+)", text, re.M):
        if parts := _conda_file(address):
            digest = address.partition("#")[2]
            conda.add(parts[0], parts[1], parts[3], digest.removeprefix("sha256:"))
    for name, version in re.findall(r"^#\s*pip\s+([\w.-]+)\s*@\s*\S+?/[\w.]+-([\w.!+]+)-[^/\s]+\.whl", text, re.M):
        found.package("pypi", name, version)
    conda.finish()
    return found.finish() if found.components else None


def cargo_lock(path: Path) -> Listing | None:
    """A ``Cargo.lock`` under another name, as Bazel's Rust rules keep it."""
    found = Listing("Rust", path)
    listed = _tables(_toml(path).get("package"))
    for entry in listed:
        name, version, source = _str(entry.get("name")), _str(entry.get("version")), str(entry.get("source") or "")
        key = f"{name} {version}"
        if source.startswith("git+"):
            address, _, commit = source.removeprefix("git+").partition("#")
            found.repository(address.partition("?")[0], commit or None, name=name, version=version, key=key)
        elif name and source:
            public = source.endswith("github.com/rust-lang/crates.io-index") or "index.crates.io" in source
            found.package("cargo", name, version, key=key, hashes=sha256(entry.get("checksum")),
                          qualifiers={} if public else {"repository_url": source.partition("+")[2]})  # fmt: skip
    versions = {str(e.get("name")): f"{e.get('name')} {e.get('version')}" for e in listed}
    for entry in listed:
        for other in _names(entry.get("dependencies")):
            words = other.split()
            target = " ".join(words[:2]) if len(words) > 1 else versions.get(words[0], "") if words else ""
            found.link(f"{entry.get('name')} {entry.get('version')}", target)
    return found.finish() if found.components else None


def pixi(path: Path) -> Listing | None:
    data = _yaml(path)
    shipped: set[str] = set()
    environments = _dict(data.get("environments"))
    for name, environment in environments.items():
        if name != "default" and ("default" in environments and NOT_SHIPPED.fullmatch(str(name))):
            continue
        for platform in _dict(_dict(environment).get("packages")).values():
            shipped |= {str(v) for item in _tables(platform) for k, v in item.items() if k in ("conda", "pypi")}
    manifest = _toml(path.with_name("pixi.toml"))
    manifest = manifest or _dict(_dict(_toml(path.with_name("pyproject.toml")).get("tool")).get("pixi"))
    direct = {str(n).lower() for t in ("dependencies", "pypi-dependencies") for n in _dict(manifest.get(t))}
    found = Listing("Conda", path)
    conda = _Conda(found)
    for entry in _tables(data.get("packages")):
        url = str(entry.get("conda") or entry.get("url") or entry.get("pypi") or "")
        optional = bool(shipped) and url not in shipped
        needs = [re.split(r"[\s<>=!~;\[(]", str(n).strip())[0] for n in entry.get("depends") or []]
        if "conda" in entry or entry.get("kind") == "conda":
            if parts := _conda_file(url):
                licence = _str(entry.get("license"))
                conda.add(parts[0], parts[1], parts[3], entry.get("sha256"), needs=[n for n in needs if n[:2] != "__"],
                          licenses=[licence] if licence else None, optional=optional, direct=parts[0] in direct)  # fmt: skip
        elif "pypi" in entry or entry.get("kind") == "pypi":
            name, version = _str(entry.get("name")), _str(entry.get("version"))
            if name and version and "://" in url:
                found.package("pypi", name, version, hashes=sha256(entry.get("sha256")), optional=optional,
                              direct=name.lower() in direct)  # fmt: skip
                for other in _names(entry.get("requires_dist")):
                    if "extra ==" not in other and (m := re.match(r"[\w.-]+", other)):
                        found.link(name, m[0])
    conda.finish()
    return found.finish() if found.components else None


def conda_environment(path: Path) -> Listing | None:
    """``environment.yml``: what is asked for, in the exact version if it gives one."""
    if any(path.parent.glob("*conda-lock.y*ml")) or path.with_name("pixi.lock").is_file():
        return None
    data = _yaml(path)
    if not isinstance(data.get("dependencies"), list):
        return None
    found = Listing("Conda", path)
    channel = next((c for c in _names(data.get("channels")) if c != "nodefaults" and "://" not in c), None)
    for entry in data["dependencies"]:
        for line in _names(_dict(entry).get("pip")):
            pip_requirement(found, line)
        if not isinstance(entry, str):
            continue
        own, _, text = entry.rpartition("::")
        m = re.fullmatch(r"([\w.-]+)\s*(.*)", text.strip())
        if m is None or not m[1]:
            continue
        exact = re.fullmatch(r"={1,2}\s*(\d[\w.!+]*)(?:=([\w.*]+))?", m[2].strip())
        version = exact[1] if exact and "*" not in m[2] else None
        where = own or channel
        found.package("conda", m[1], version, wanted=m[2] or "*", qualifiers={"channel": where} if where else None,
                      direct=True)  # fmt: skip
    return found.finish() if found.components else None


def pip_requirement(found: Listing, line: str, *, optional: bool = False, development: bool = False) -> None:
    """One line of a requirements file."""
    line = re.sub(r"\s+#.*", "", line).strip()
    if m := re.match(r"(?:-e\s+)?(?:([\w.-]+)(?:\[[^\]]*\])?\s*@\s*)?git\+(\S+)", line):
        address, _, more = m[2].partition("#")
        head, at, ref = address.rpartition("@")
        url, revision = (head, ref) if at and "/" not in ref else (address, None)
        egg = re.search(r"egg=([\w.-]+)", more)
        found.repository(url, revision, name=m[1] or (egg[1] if egg else None), direct=True, optional=optional, development=development)
    elif m := re.match(r"([A-Za-z0-9][\w.-]*)(?:\[([^\]]*)\])?\s*([^;#]*)", line):
        exact = re.fullmatch(r"={2,3}\s*([\w.!+-]+)", m[3].strip())
        found.package("pypi", m[1], exact[1] if exact else None, wanted=m[3].strip() or "*", direct=True,
                      optional=optional, development=development)  # fmt: skip
        if m[2] and not development:
            found.ask_for("pypi", m[1], m[2].split(","))


def pylock(path: Path) -> Listing | None:
    data = _toml(path)
    if "lock-version" not in data:
        return None
    found = Listing("Python", path)
    for entry in _tables(data.get("packages")):
        name, version = _str(entry.get("name")), _str(entry.get("version"))
        if not name:
            continue
        files = [*_tables(entry.get("wheels")), _dict(entry.get("sdist")), _dict(entry.get("archive"))]
        digests = [d for f in files if (d := _dict(f.get("hashes")).get("sha256"))]
        repository, development = _dict(entry.get("vcs")), is_for_a_group(entry.get("marker"))
        if url := _str(repository.get("url")):
            found.repository(url, _str(repository.get("commit-id")), name=name, version=version, development=development)
        elif version:
            found.package("pypi", name, version, hashes=sha256(digests[0]) if len(digests) == 1 else [], development=development)
        for other in _tables(entry.get("dependencies")):
            found.link(name, str(other.get("name")))
    return found.finish() if found.components else None


# ------------------------------------------------------------------ .NET with Paket


def paket(path: Path) -> Listing | None:
    from sbombox_core.generate.dotnet import _normal

    found = Listing(".NET", path)
    group, section, remote, current = "", "", "", None
    for line in _text(path).splitlines():
        depth, text = len(line) - len(line.lstrip()), line.strip()
        if depth == 0:
            if text.startswith("GROUP "):
                group = text[6:]
            section = text if text in ("NUGET", "GITHUB", "GIT", "HTTP", "GIST") else section if ":" in text else ""
            current = None
            continue
        if text.startswith("remote: "):
            remote = text[8:].strip()
            continue
        if group and NOT_SHIPPED.fullmatch(group):
            continue
        m = re.match(r"(\S+) \(([^)]*)\)", text)
        if m is None:
            continue
        if section == "NUGET" and depth == 4:
            current = f"{group}/{m[1].lower()}"
            origin = {} if re.match(r"https?://(?:api\.|www\.)?nuget\.org/", remote) else {"repository_url": remote}
            found.package("nuget", m[1], _normal(m[2]), key=current, qualifiers=origin)
        elif section == "NUGET" and depth == 6 and current:
            found.link(current, f"{group}/{m[1].lower()}")
        elif section == "GITHUB" and depth == 4 and re.fullmatch(r"[\w.-]+/[\w.-]+", remote):
            found.repository(f"https://github.com/{remote}", m[2])
        elif section == "GIT" and depth == 4:
            found.repository(remote, m[2])
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Swift with Carthage


def carthage(path: Path) -> Listing | None:
    found = Listing("Carthage", path)
    for kind, address, version in re.findall(r'^(github|git|binary)\s+"([^"]+)"\s+"([^"]+)"', _text(path), re.M):
        if kind == "binary":
            found.package("generic", file_in(address).removesuffix(".json"), version, qualifiers={"download_url": address})
        else:
            url = address if "://" in address or address.startswith("git@") else f"https://github.com/{address}"
            found.repository(url, version)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Roblox, Protocol Buffers, Solidity, Unity


def wally(path: Path) -> Listing | None:
    data = _toml(path)
    found = Listing("Wally", path)
    own = _dict(_toml(path.with_name("wally.toml")).get("package")).get("name")
    for entry in _tables(data.get("package")):
        name, version = _str(entry.get("name")), _str(entry.get("version"))
        if not name or not version or name == own:
            continue
        address = f"https://api.wally.run/v1/package-contents/{name}/{version}"
        found.package("generic", name, version, key=f"{name}@{version}", qualifiers={"download_url": address})
        for pair in entry.get("dependencies") or []:
            if isinstance(pair, list) and len(pair) == 2:
                found.link(f"{name}@{version}", str(pair[1]))
    return found.finish() if found.components else None


def buf(path: Path) -> Listing | None:
    found = Listing("Protocol Buffers", path)
    for entry in _tables(_yaml(path).get("deps")):
        name = _str(entry.get("name")) or "/".join(str(entry.get(k) or "") for k in ("remote", "owner", "repository"))
        commit = _str(entry.get("commit"))
        if commit and name.count("/") == 2:
            found.package("generic", name, commit, qualifiers={"download_url": f"https://{name}/archive/{commit}.zip"})
    return found.finish() if found.components else None


def soldeer(path: Path) -> Listing | None:
    found = Listing("Solidity", path)
    for entry in _tables(_toml(path).get("dependencies")):
        name, version, url = _str(entry.get("name")), _str(entry.get("version")), _str(entry.get("url"))
        repository = _str(entry.get("git")) or (_str(entry.get("source")) if entry.get("rev") else None)
        if name and repository:
            found.repository(repository, _str(entry.get("rev")), name=name, version=version)
        elif name and version:
            found.package("generic", name, version, qualifiers={"download_url": url} if url else None,
                          hashes=sha256(entry.get("checksum")))  # fmt: skip
    return found.finish() if found.components else None


def unity(path: Path) -> Listing | None:
    found = Listing("Unity", path)
    listed = _dict(_dict(_json(path)).get("dependencies"))
    for name, entry in listed.items():
        entry = _dict(entry)
        version, direct = str(entry.get("version") or ""), entry.get("depth") == 0
        if entry.get("source") == "registry" and version:
            host = str(entry.get("url") or "https://packages.unity.com").rstrip("/")
            address = f"{host}/{name}/-/{name}-{version}.tgz"
            found.package("generic", name, version, qualifiers={"download_url": address}, direct=direct)
        elif entry.get("source") == "git":
            url, _, ref = version.partition("#")
            found.repository(url.partition("?")[0], _str(entry.get("hash")) or ref, name=name, direct=direct)
        for other in _dict(entry.get("dependencies")):
            found.link(name, other)
    editor = re.search(r"m_EditorVersion:\s*(\S+)", _text(path.parent.parent / "ProjectSettings" / "ProjectVersion.txt"))
    if editor and listed:
        found.package("generic", "Unity", editor[1], direct=True)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ OCaml


_OPAM_DEV = re.compile(r"\bwith-(?:test|doc|dev-setup)\b|\{\s*(?:dev|build & dev)\b")


def _opam_depends(text: str) -> Iterator[tuple[str, str]]:
    text = re.sub(r"#[^\n]*", "", text)
    block = re.search(r"^depends:\s*\[(.*?)^\s*\]", text, re.S | re.M) or re.search(r"^depends:\s*\[(.*?)\]", text, re.S | re.M)  # noqa: E501
    for name, wanted in re.findall(r'"([\w+-]+)"\s*(\{[^}]*\})?', block[1] if block else ""):
        if not _OPAM_DEV.search(wanted):
            yield name, wanted.strip("{} ")


def opam_locked(path: Path) -> Listing | None:
    found = Listing("OCaml", path)
    text = _text(path)
    own = {p.stem for p in path.parent.glob("*.opam")}
    pins = dict(re.findall(r'\[\s*"([\w+-]+)\.[^"]*"\s*"([^"]+)"\s*\]', text))
    for name, wanted in _opam_depends(text):
        m = re.search(r'=\s*"([^"]+)"', wanted)
        if m and name not in own and not name.startswith(("base-", "host-", "conf-")):
            pin = pins.get(name, "")
            if pin.startswith("git+"):
                url, _, ref = pin[4:].partition("#")
                found.repository(url, ref or None, name=name, version=m[1] if m[1] not in ("dev", "~dev") else None)
            else:
                found.package("opam", name, m[1])
    return found.finish() if found.components else None


def opam(path: Path) -> Listing | None:
    """A package description: what it asks for, without versions unless one is exact."""
    folders = {path.parent, path.parent / "opam-lockfiles"}
    if any(p.name.endswith(".locked") for f in folders if f.is_dir() for p in f.iterdir()) or (path.parent / "dune.lock").is_dir():  # noqa: E501
        return None
    own = {p.stem for f in (path.parent, path.parent.parent) for p in f.glob("*.opam")}
    found = Listing("OCaml", path)
    for name, wanted in _opam_depends(_text(path)):
        if name not in own and not name.startswith(("base-", "host-", "conf-")):
            m = re.fullmatch(r'=\s*"([^"]+)"', wanted)
            found.package("opam", name, m[1] if m else None, wanted=wanted or "*", direct=True)
    return found.finish() if found.components else None


def dune_lock(path: Path) -> Listing | None:
    """The folder ``dune.lock``, which has a file for each package; ``path`` is its index."""
    found = Listing("OCaml", path)
    for file in sorted(path.parent.glob("*.pkg"))[:5000]:
        text = _read_text(file, MAX_MANIFEST_BYTES) or ""
        version = re.search(r"\(version\s+([^\s()]+)\)", text)
        if version is None or file.stem.startswith(("base-", "host-", "conf-")):
            continue
        digest = re.search(r"sha256=([0-9a-f]{64})", text)
        found.package("opam", file.stem.partition(".")[0], version[1], hashes=sha256(digest[1]) if digest else [])
        for block in re.findall(r"\(depends\s+([^()]*(?:\([^()]*\)[^()]*)*)\)", text):
            for other in re.findall(r"[\w+-]+", block):
                found.link(file.stem.partition(".")[0], other)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Bower


def bower(path: Path) -> Listing | None:
    """``bower.json``, with the versions in ``bower_components`` when they are there."""
    data = _dict(_json(path))
    chosen = _dict(data.get("resolutions"))
    found = Listing("Bower", path)
    for name, wanted in _dict(data.get("dependencies")).items():
        installed = _dict(_json(path.parent / "bower_components" / name / ".bower.json")) if re.fullmatch(r"[\w.@-]+", name) else {}  # noqa: E501
        text = str(chosen.get(name) or wanted)
        source, _, ref = text.rpartition("#")
        version = _str(installed.get("version")) or exact_version(ref)
        if "/" in source:
            url = source if "://" in source or source.startswith("git@") else f"https://github.com/{source}"
            found.repository(url, ref if exact_version(ref) else None, name=name, wanted=ref, direct=True)
        else:
            found.package("bower", name, version, wanted=text, direct=True)
    return found.finish() if found.components else None

