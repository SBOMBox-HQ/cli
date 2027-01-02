"""Build systems whose manifests name third-party code: Bazel, Nix, Zig, Meson, Haskell, embedded and packaging tools."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sbombox_core.generate.formats.languages import NOT_SHIPPED, _names, _tables, _text, _yaml
from sbombox_core.generate.formats.listing import Listing, exact_version, sha256
from sbombox_core.generate.formats.starlark import calls, requirements
from sbombox_core.generate.lockfiles import _dict, _json, _str, _toml
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.substitute import substitute

__all__: list[str] = []

# ------------------------------------------------------------------ Bazel

_BZL_CALL = re.compile(r"^[ \t]*(?:\w+\.)?(bazel_dep|http_archive|http_file|http_jar|git_repository|new_git_repository|"
                       r"tf_http_archive|archive_override|git_override|go_repository)\s*\(", re.M)  # fmt: skip
_BZL_TOOLS = re.compile(r"(?i)(?:rules_|bazel|build_bazel|io_bazel|stardoc|platforms$|buildifier|gazelle|toolchains|apple_support|"
                        r"aspect_|com_github_bazelbuild|tar\.bzl|yq\.bzl|jq\.bzl|hermetic_|llvm_toolchain)")  # fmt: skip


def bazel_module(path: Path) -> Listing | None:
    """``MODULE.bazel``, with every module chosen for it when ``MODULE.bazel.lock`` is there."""
    found = Listing("Bazel", path)
    asked: dict[str, tuple[str | None, bool]] = {}
    declared = _bzl_calls(path)
    for kind, given in declared:
        if kind == "bazel_dep" and given.get("name"):
            asked[given["name"]] = (given.get("version"), given.get("dev_dependency") == "True")
    lock = _dict(_json(path.with_name("MODULE.bazel.lock")))
    chosen: dict[str, str] = {}
    for url in _dict(lock.get("registryFileHashes")):
        # Only the version that is used has its source looked up.
        if m := re.search(r"/modules/([^/]+)/([^/]+)/source\.json$", str(url)):
            chosen[m[1]] = m[2]
    described: dict[str, Any] = {}  # Envoy says of each what it is for and under what terms
    for file in ("../bazel/deps.yaml", "api/bazel/deps.yaml", "bazel/deps.yaml"):
        described.update(_yaml(path.parent / file) if (path.parent / file).is_file() else {})
    for name in sorted({*asked, *chosen}):
        version, dev = asked.get(name, (None, False))
        said = _dict(described.get(name))
        uses = set(_names(said.get("use_category")))
        terms = _str(said.get("license"))
        found.package("bazel", name, chosen.get(name) or version, direct=name in asked,
                      optional=dev or bool(_BZL_TOOLS.match(name)) or bool(uses) and uses <= {"build", "test_only"}, wanted=version,
                      licenses=[terms] if terms else None, source=address if (address := _str(said.get("project_url"))) and "github.com/" in address else None)  # fmt: skip  # noqa: E501
    for extension, value in _dict(lock.get("moduleExtensions")).items():
        if not str(extension).startswith("//"):  # downloads of the rules themselves
            continue
        for system in _dict(value).values():
            for name, spec in _dict(_dict(system).get("generatedRepoSpecs")).items():
                attributes = _dict(_dict(spec).get("attributes"))
                urls = [*_names(attributes.get("urls")), *_names([attributes.get("url")])]
                _bzl_source(found, name, urls, attributes)
    for kind, given in declared:
        if kind != "bazel_dep":
            _bzl_download(found, given)
    return found.finish() if found.components else None


def bazel_workspace(path: Path) -> Listing | None:
    found = Listing("Bazel", path)
    for kind, given in _bzl_calls(path):
        if kind == "go_repository":
            module, version = given.get("importpath"), given.get("version")
            if module and version:
                found.package("golang", module, version, direct=True)
        elif kind != "bazel_dep":
            _bzl_download(found, given)
    return found.finish() if found.components else None


def _is_download(name: str) -> bool:
    return bool(re.fullmatch(r"\w*(?:http_archive|http_file|http_jar|git_repository)(?:_wrapper)?|bazel_dep|archive_override|git_override|"
                             r"go_repository|git_or_local_repository|github_release|github_archive", name))  # fmt: skip


def _bzl_calls(path: Path) -> list[tuple[str, dict[str, str]]]:
    """The downloads a Bazel file declares: read as the program it is, else line by line."""
    text = _text(path)
    plain = list(_bzl_lines(text))
    read = calls(text, _is_download, requirements(path)) or []
    if len(read) < len(plain):
        return plain
    found = []
    for kind, given in read:
        values = {k: v if isinstance(v, str) else str(v) for k, v in given.items() if isinstance(v, str | bool)}
        if urls := given.get("urls"):
            values["urls"] = " ".join(u for u in urls if isinstance(u, str)) if isinstance(urls, list) else str(urls)
        filled = {k: substitute(r"\{(\w+)\}", lambda f, known=values: known.get(f[1], f[0]), v) for k, v in values.items()}
        if kind == "github_release" and filled.get("repo"):
            filled["remote"] = f"https://github.com/{filled['repo']}"
        branch = filled.get("branch", "")
        if kind == "git_or_local_repository" and re.match(r"[./]", branch):
            continue
        if re.fullmatch(r"[0-9a-f]{40}", branch):
            filled.setdefault("commit", branch)
        elif branch and kind == "git_or_local_repository":
            filled.setdefault("tag", branch)
        said = next((filled[k] for k in ("commit#", "branch#", "tag#") if k in filled), "")
        if m := re.match(r"v?(\d+(?:\.\d+)+[\w.-]*)", said):
            filled["release"] = m[1]
        found.append((kind, filled))
    return found


def _bzl_lines(text: str) -> Iterator[tuple[str, dict[str, str]]]:
    text = re.sub(r"^\s*#[^\n]*", "", text, flags=re.M)
    values = dict(re.findall(r'^\s*(\w+)\s*=\s*"([^"\n]*)"\s*$', text, re.M))
    for m in _BZL_CALL.finditer(text):
        end = re.compile(r"^[ \t]*\)|\)[ \t]*$", re.M).search(text, m.end())
        body = text[m.end() : end.start() + 1 if end else m.end() + 4000]
        given = {k: v for k, v in re.findall(r'\b(\w+)\s*=\s*"([^"]*)"', body)}
        given.update({k: values[v] for k, v in re.findall(r"\b(\w+)\s*=\s*([A-Za-z_]\w*)\s*[,)\n]", body) if v in values})
        given.update({k: v for k, v in re.findall(r"\b(\w+)\s*=\s*(True|False)\b", body)})
        if urls := re.search(r"\burls\s*=\s*(?:\w+\()?\s*\[?(.*?)[\])]", body, re.S):
            given["urls"] = " ".join(re.findall(r'"([^"]+)"', urls[1]))
        known = {**values, **given}

        def fill(value: str, known: dict[str, str] = known) -> str:
            return substitute(r"\{(\w+)\}", lambda f: known.get(f[1], f[0]), value)

        yield m[1], {k: fill(v) for k, v in given.items()}


def _bzl_download(found: Listing, given: dict[str, str]) -> None:
    name = given.get("name") or given.get("module_name") or ""
    urls = [*given.get("urls", "").split(), *([given["url"]] if given.get("url") else [])]
    _bzl_source(found, name, urls, given)


def _bzl_source(found: Listing, name: str, urls: list[str], given: dict[str, Any]) -> None:
    optional = bool(_BZL_TOOLS.match(name))
    if remote := _str(given.get("remote")):
        revision = _str(given.get("commit")) or _str(given.get("tag"))
        moving = revision in ("nightly", "main", "master", "latest", "HEAD")
        found.repository(remote, None if moving else revision, version=_str(given.get("release")), key=name, optional=optional,
                         wanted=revision if moving else given.get("branch") or (None if revision else "*"))  # fmt: skip
        return
    # The address of the source itself rather than of a copy somebody keeps of it.
    ordered = sorted(urls, key=lambda u: ("mirror" in u, "github.com" not in u))
    if ordered and ordered[0].endswith(("-sources.jar", "-javadoc.jar")):
        return
    if name and ordered and ordered[0].startswith("http") and "{" not in ordered[0] and "%" not in ordered[0]:
        file = re.match(r"([A-Za-z][\w+-]*?)[-_]v?\d", ordered[0].rpartition("/")[2])
        if file and (m := re.fullmatch(rf"(?i).*_((?:lib)?{re.escape(file[1]).replace('-', '[-_]')})", name)):  # cross_deps_zlib is zlib
            name = m[1]
        found.archive(ordered[0], name=None if "github.com/" in ordered[0] else name, key=name,
                      hashes=sha256(given.get("sha256")), optional=optional)  # fmt: skip


# ------------------------------------------------------------------ Chromium's gclient


def gclient(path: Path) -> Listing | None:
    """``DEPS``: the repositories Chromium, V8 and Electron are put together from. Read as data, never run."""
    try:
        tree = ast.parse(_text(path))
    except (SyntaxError, ValueError):
        return None
    given: dict[str, Any] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
            given[statement.targets[0].id] = _gclient_value(statement.value, _dict(given.get("vars")))
    found = Listing("Chromium DEPS", path)
    values = _dict(given.get("vars"))
    for place, entry in _dict(given.get("deps")).items():
        entry = entry if isinstance(entry, dict) else {"url": entry}
        address, _, revision = str(entry.get("url") or "").rpartition("@")
        off = any(values.get(name) is False for name in re.findall(r"(?<!not )\b[a-z_]\w*", str(entry.get("condition") or "")))
        if off:
            continue
        for tool in _tables(entry.get("packages")):  # built ahead, from Google's own store
            name, version = str(tool.get("package") or "").replace("${{platform}}", "").strip("/"), str(tool.get("version") or "")
            if name and re.search(r"\d", version) and "$" not in name:
                found.package("generic", name, re.sub(r"^(?:version|git_revision):(?:\d+@)?", "", version), optional=True, direct=True,
                              qualifiers={"repository_url": "https://chrome-infra-packages.appspot.com"})  # fmt: skip
        if "://" not in address or not revision:
            continue
        mirrored = re.match(r"https://chromium\.googlesource\.com/external/(github\.com/[^/]+/[^/]+?)(?:\.git)?$", address)
        found.repository(f"https://{mirrored[1]}" if mirrored else address, revision, key=str(place), direct=True,
                         optional=bool(_GCLIENT_TOOLS.search(str(place))))  # fmt: skip
    return found.finish() if found.components else None


_GCLIENT_TOOLS = re.compile(r"(?i)(?:^|/)(?:tests?|testing|tools?|build|buildtools|benchmarks?|fuzz\w*|agents|clang|depot_tools|"
                            r"googletest|catapult)(?:/|$)")  # fmt: skip


def _gclient_value(node: ast.AST, values: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [_gclient_value(e, values) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {_gclient_value(k, values): _gclient_value(v, values) for k, v in zip(node.keys, node.values, strict=True)
                if k is not None and isinstance(k, ast.Constant | ast.BinOp)}  # fmt: skip
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return f"{_gclient_value(node.left, values) or ''}{_gclient_value(node.right, values) or ''}"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("Var", "Str") and node.args:
        name = _gclient_value(node.args[0], values)
        return values.get(name, "") if node.func.id == "Var" else name
    return None


# ------------------------------------------------------------------ Nix


def nix_flake(path: Path) -> Listing | None:
    data = _dict(_json(path))
    nodes = _dict(data.get("nodes"))
    root = _str(data.get("root")) or "root"
    found = Listing("Nix", path)
    direct = {v for v in _dict(_dict(nodes.get(root)).get("inputs")).values() if isinstance(v, str)}
    for name, node in nodes.items():
        locked = _dict(_dict(node).get("locked"))
        kind, revision = str(locked.get("type")), _str(locked.get("rev"))
        owner, repository = _str(locked.get("owner")), _str(locked.get("repo"))
        host = _str(locked.get("host")) or {"github": "github.com", "gitlab": "gitlab.com", "sourcehut": "git.sr.ht"}.get(kind)
        url = _str(locked.get("url"))
        if host and owner and repository:
            found.repository(f"https://{host}/{owner}/{repository}", revision, key=name, direct=name in direct)
        elif kind in ("git", "hg") and url:
            found.repository(url.partition("?")[0], revision, key=name, direct=name in direct)
        elif kind in ("tarball", "file") and url:
            found.archive(url, name=name, version=revision, direct=name in direct)
        for other in _dict(_dict(node).get("inputs")).values():
            if isinstance(other, str):
                found.link(name, other)
    return found.finish() if found.components else None


def niv(path: Path) -> Listing | None:
    """The ``sources.json`` of niv and npins."""
    data = _dict(_json(path))
    found = Listing("Nix", path)
    for name, entry in (_dict(data.get("pins")) or data).items():
        entry = _dict(entry)
        source = _dict(entry.get("repository"))
        owner, repository = entry.get("owner") or source.get("owner"), entry.get("repo") or source.get("repo")
        revision = _str(entry.get("rev")) or _str(entry.get("revision"))
        if owner and repository and revision:
            found.repository(f"https://github.com/{owner}/{repository}", revision, key=name, version=_str(entry.get("version")))
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Zig


def zig(path: Path) -> Listing | None:
    text = re.sub(r"^\s*//[^\n]*", "", _text(path), flags=re.M)
    start = re.search(r"\.dependencies\s*=\s*\.\{", text)
    found = Listing("Zig", path)
    # Zig has no place for these: some write them down in a table of their own.
    known = {n: dict(re.findall(r'\.(\w+)\s*=\s*"([^"]*)"', body)) for body, n in
             re.findall(r'\.\{((?:[^{}]*?)\.name\s*=\s*"([^"]+)"[^{}]*)\}', text)}  # fmt: skip
    for m in re.finditer(r'\.(?:@"([^"]+)"|(\w+))\s*=\s*\.\{([^{}]*)\}', text[start.end() :] if start else ""):
        given = dict(re.findall(r'\.(\w+)\s*=\s*"([^"]*)"', m[3]))
        name, url = m[1] or m[2], given.get("url", "")
        if not url:
            continue
        # From Zig 0.14 a hash starts with the package's own name and version.
        stated = re.match(r"[\w.]+-(\d+\.\d+\.\d+(?:-[\w.]+)?(?:\+[\w.]+)?)-[\w-]{20,}$", given.get("hash", ""))
        said = known.get(name, {})
        version = stated[1] if stated and not stated[1].startswith("0.0.0") else said.get("version")
        terms = [said["license"]] if said.get("license") else None
        if url.startswith("git+"):
            address, _, ref = url[4:].partition("#")
            query = re.search(r"[?&]ref=([^&]+)", address)
            found.repository(address.partition("?")[0], ref or (query[1] if query else None), key=name, version=version,
                             licenses=terms)  # fmt: skip
        else:
            found.archive(url, name=None if "github.com/" in url else name, version=version, key=name, licenses=terms)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Meson, xmake, Autotools: C and C++


_NOT_A_LIBRARY = re.compile(r"(?i)threads|appleframeworks|openmp|dl|m|rt|intl|iconv|gtest.*|gmock.*|catch2.*|python3?.*|valgrind|"
                            r"boost_unit.*|doctest|cmocka|check|coarrays|mpi|libtool|pkg-?config|git|doxygen|sphinx|bison|flex|"
                            r"perl|swig|clang.*|cppcheck|ccache|package.*|std.*|criterion|benchmark")  # fmt: skip


def meson_wrap(path: Path) -> Listing | None:
    if path.parent.name != "subprojects":
        return None
    given = dict(re.findall(r"^\s*([\w-]+)\s*=\s*(.+?)\s*$", _text(path), re.M))
    found = Listing("Meson", path)
    name = path.name.removesuffix(".wrap")
    if _NOT_A_LIBRARY.fullmatch(name):
        return None
    folder = re.search(r"-v?(\d[\w.]*)$", given.get("directory", ""))
    if url := given.get("source_url"):
        added = found.archive(url, name=name, version=folder[1] if folder else None, hashes=sha256(given.get("source_hash")))
    elif url := given.get("url"):
        added = found.repository(url, given.get("revision"), name=name, key=name)
    else:
        return None
    if added is not None:
        added.cpe = added.cpe or known_cpe(name, exact_version(added.version))
    return found.finish()


def meson(path: Path) -> Listing | None:
    """The libraries a Meson project looks for on the system, in the version asked for."""
    text = re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M)
    values = dict(re.findall(r"^\s*(\w+)\s*=\s*'([^'\n]*)'\s*$", text, re.M))
    found = Listing("Meson", path)
    for body in re.findall(r"\bdependency\s*\(((?:[^()]|\([^()]*\))*)\)", text):
        name = re.match(r"\s*'([\w.+-]+)'", body)
        if name is None or _NOT_A_LIBRARY.fullmatch(name[1]) or re.search(r"\bnative\s*:\s*true", body):
            continue
        wanted = re.search(r"\bversion\s*:\s*\[?\s*(?:'([^']+)'(?:\s*(?:\.format\(|\+)\s*(\w+))?|(\w+))", body)
        asked = (values.get(wanted[3], "") if wanted[3] else wanted[1] + values.get(wanted[2] or "", "")) if wanted else ""
        optional = bool(re.search(r"\brequired\s*:\s*(?!true)", body))
        _system_library(found, name[1], asked.replace("@0@", ""), optional)
    return found.finish() if found.components else None


def autotools(path: Path) -> Listing | None:
    text = re.sub(r"\bdnl\b[^\n]*|^\s*#[^\n]*", "", _text(path), flags=re.M)
    values = {k: v.strip("[]\"' ") for k, v in re.findall(r"^\s*(\w+)=([^\s;]+)", text, re.M)}
    values |= dict(re.findall(r"m4_define\(\[(\w+)\],\s*\[([^\]]*)\]", text))
    found = Listing("Autotools", path)
    for listed in re.findall(r"\bPKG_CHECK_(?:MODULES|EXISTS)\s*\(\s*(?:\[?\w+\]?\s*,)?\s*\[?([^,\])]+)", text):
        for name, wanted in re.findall(r"([A-Za-z][\w.+-]*)\s*((?:[<>=]=?\s*[\w.$]+)?)", listed):
            if not _NOT_A_LIBRARY.fullmatch(name):
                _system_library(found, name, substitute(r"\$?(\w+)", lambda m: values.get(m[1], m[0]), wanted), False)
    return found.finish() if found.components else None


def xmake(path: Path) -> Listing | None:
    found = Listing("xmake", path)
    for listed in re.findall(r"\badd_requires\s*\(([^)]*)\)", re.sub(r"--[^\n]*", "", _text(path))):
        for entry in re.findall(r'"([^"]+)"', re.sub(r"\{.*", "", listed, flags=re.S)):
            name, _, wanted = entry.rpartition("::")[2].partition(" ")
            if not _NOT_A_LIBRARY.fullmatch(name):
                found.package("generic", name, exact_version(wanted), wanted=wanted or "*", direct=True)
    return found.finish() if found.components else None


def _system_library(found: Listing, name: str, wanted: str, optional: bool) -> None:
    found.package("generic", name, None, wanted=wanted or "*", optional=optional, direct=True)


# ------------------------------------------------------------------ Haskell

_GHC = {"base", "ghc-prim", "ghc-bignum", "ghc-internal", "integer-gmp", "rts", "template-haskell", "ghc", "ghc-heap",
        "system-cxx-std-lib", "ghc-boot", "ghc-boot-th", "ghci", "hpc"}  # fmt: skip


def cabal(path: Path) -> Listing | None:
    """A package description: what its libraries and programs need, in the versions a freeze file or Stack settles."""
    text = re.sub(r"^\s*--[^\n]*", "", _text(path), flags=re.M)
    own = {p.stem for f in (path.parent, path.parent.parent) for p in f.glob("*/*.cabal")} | {path.stem}
    found = Listing("Haskell", path)
    frozen = _frozen(path)
    for name, wanted in build_depends(text):
        if name not in own and name not in _GHC:
            version = frozen.get(name)
            found.package("hackage", name, version, wanted=wanted or "*", direct=True)
    return found.finish() if found.components else None


def build_depends(text: str) -> Iterator[tuple[str, str]]:
    """Name and range of what the libraries and programs in a ``.cabal`` file need, tests and benchmarks left out."""
    section, inside, indent = "library", False, 0
    listed: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        depth = len(line) - len(line.lstrip())
        if depth == 0:
            section, inside = line.split()[0].lower(), False
            continue
        if inside and depth <= indent and not line.lstrip().startswith(","):
            inside = False
        if m := re.match(r"\s*build-depends\s*:(.*)", line, re.I):
            inside, indent = True, depth
            line = m[1]
        if inside and section not in ("test-suite", "benchmark"):
            listed.append(line)
            if m:
                listed[-1] = f",{line}"
    seen = set()
    for entry in ",".join(listed).split(","):
        m = re.fullmatch(r"\s*([A-Za-z0-9][\w-]*?)(?::[\w{},\s-]+)?\s*((?:[<>=^].*)?)", entry)
        if m and m[1] not in seen:
            seen.add(m[1])
            yield m[1], m[2].strip()


def _frozen(path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for folder in (path.parent, path.parent.parent):
        lock = _dict(_yaml(folder / "stack.yaml.lock"))
        for entry in _tables(lock.get("packages")):
            if m := re.match(r"(.+)-([\d.]+)@", str(_dict(entry.get("completed")).get("hackage") or "")):
                found.setdefault(m[1], m[2])
        found.update({n: v for n, v in re.findall(r"\bany\.([\w-]+)\s*==\s*([\d.]+)", _text(folder / "cabal.project.freeze"))})
    return found


def cabal_freeze(path: Path) -> Listing | None:
    found = Listing("Haskell", path)
    for name, version in re.findall(r"\bany\.([\w-]+)\s*==\s*([\d.]+)", _text(path)):
        if name not in _GHC:
            found.package("hackage", name, version)
    return found.finish() if found.components else None


def stack_lock(path: Path) -> Listing | None:
    found = Listing("Haskell", path)
    for entry in _tables(_yaml(path).get("packages")):
        completed = _dict(entry.get("completed"))
        if m := re.match(r"(.+)-([\d.]+)(?:@sha256:|@rev:|$)", str(completed.get("hackage") or "")):
            found.package("hackage", m[1], m[2])
        elif url := _str(completed.get("git")):
            found.repository(url, _str(completed.get("commit")), name=_str(completed.get("name")),
                             version=_str(completed.get("version")))  # fmt: skip
        elif url := _str(completed.get("url")):
            found.archive(url, name=_str(completed.get("name")), version=_str(completed.get("version")),
                          hashes=sha256(completed.get("sha256")))  # fmt: skip
    return found.finish() if found.components else None


# ------------------------------------------------------------------ embedded: PlatformIO, ESP-IDF, Zephyr


def platformio(path: Path) -> Listing | None:
    sections: dict[str, dict[str, list[str]]] = {}
    here: dict[str, list[str]] = {}
    current: list[str] = []
    for line in _text(path).splitlines():
        line = re.sub(r"(?:^|\s)[;#].*", "", line).rstrip()
        if m := re.fullmatch(r"\[([^\]]+)\]", line):
            here, current = sections.setdefault(m[1], {}), []
        elif m := re.match(r"([\w.]+)\s*=\s*(.*)", line):
            current = here[m[1]] = [m[2]] if m[2] else []
        elif line.strip():
            current.append(line.strip())

    def lines(section: str, key: str, depth: int = 0) -> Iterator[str]:
        for value in sections.get(section, {}).get(key, []):
            for part in re.split(r",\s*(?![^{]*\})", value):
                if (m := re.fullmatch(r"\$\{([\w:-]+)\.([\w.]+)\}", part.strip())) and depth < 10:
                    yield from lines(m[1], m[2], depth + 1)
                elif part.strip():
                    yield part.strip()

    found = Listing("PlatformIO", path)
    for section in sections:
        if not (section.startswith("env:") or section in ("env", "common", "platformio")) or NOT_SHIPPED.fullmatch(section):
            continue
        for entry in lines(section, "lib_deps"):
            _platformio_library(found, entry)
    return found.finish() if found.components else None


def _platformio_library(found: Listing, entry: str) -> None:
    named = re.match(r"([\w .-]+?)\s*=\s*(\S.*)", entry)
    source = named[2] if named else entry
    if "://" in source:
        url, _, ref = source.removeprefix("git+").partition("#")
        if re.search(r"\.(?:zip|tar\.\w+|tgz)$", url):
            found.archive(url, name=named[1] if named else None)
        else:
            found.repository(url, ref or None)
        return
    m = re.fullmatch(r"(?:([\w.-]+)/)?([\w .+-]+?)\s*(?:@\s*(.+))?", source)
    if m and "$" not in source and not m[2].isdigit():
        wanted = (m[3] or "").strip()
        name = f"{m[1]}/{m[2]}" if m[1] else m[2]
        found.package("generic", name, exact_version(wanted), wanted=wanted or "*", direct=True)


def esp_idf(path: Path) -> Listing | None:
    found = Listing("ESP-IDF", path)
    for name, entry in _dict(_yaml(path).get("dependencies")).items():
        entry = _dict(entry)
        source, version = _dict(entry.get("source")), _str(entry.get("version"))
        if source.get("type") == "git" and _str(source.get("git")):
            found.repository(source["git"], version, key=name)
        elif source.get("type") in ("service", "idf") and version:
            if name == "idf":
                found.repository("https://github.com/espressif/esp-idf", f"v{version}", name="esp-idf", version=version)
            else:
                address = f"https://components.espressif.com/api/downloads/?object_type=component&object_id={name}"
                found.package("generic", str(name), version, qualifiers={"download_url": address})
    return found.finish() if found.components else None


def zephyr(path: Path) -> Listing | None:
    manifest = _dict(_yaml(path).get("manifest"))
    remotes = {str(r.get("name")): str(r.get("url-base")) for r in _tables(manifest.get("remotes"))}
    usual = _dict(manifest.get("defaults"))
    found = Listing("Zephyr", path)
    for entry in _tables(manifest.get("projects")):
        name = str(entry.get("name") or "")
        base = remotes.get(str(entry.get("remote") or usual.get("remote")))
        url = _str(entry.get("url")) or (f"{base}/{entry.get('repo-path') or name}" if base else None)
        if url and name:
            found.repository(url, str(entry.get("revision") or usual.get("revision") or "") or None, key=name)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Flatpak, Snap, Spack


def flatpak(path: Path) -> Listing | None:
    data = _dict(_json(path)) if path.suffix == ".json" else _yaml(path)
    if not isinstance(data.get("modules"), list) or not (data.get("app-id") or data.get("id")):
        return None
    found = Listing("Flatpak", path)

    def read(modules: Any, folder: Path, depth: int = 0) -> None:
        for module in modules if isinstance(modules, list) and depth < 6 else ():
            if isinstance(module, str) and ".." not in module:
                file = folder / module
                inner = _json(file) if file.suffix == ".json" else _yaml(file)
                read(inner if isinstance(inner, list) else [inner], file.parent, depth + 1)
                continue
            module = _dict(module)
            name = _str(module.get("name"))
            sources = [s for s in _tables(module.get("sources")) if s.get("type") in ("archive", "git", "file", "extra-data")]
            for index, source in enumerate(sources):
                url = _str(source.get("url"))
                own = name if index == 0 else None  # the rest are the module's own dependencies
                if source["type"] == "git" and url:
                    found.repository(url, _str(source.get("tag")) or _str(source.get("commit")), name=own, key=name)
                elif url and (source["type"] == "archive" or len(sources) == 1):
                    found.archive(url, name=own, key=name, hashes=sha256(source.get("sha256")))
            read(module.get("modules"), folder, depth + 1)

    read(data["modules"], path.parent)
    runtime, version = _str(data.get("runtime")), str(data.get("runtime-version") or "")
    if runtime:
        found.package("generic", runtime, version or None, direct=True)
    return found.finish() if found.components else None


def snap(path: Path) -> Listing | None:
    data = _yaml(path)
    found = Listing("Snap", path)
    for name, part in _dict(data.get("parts")).items():
        part = _dict(part)
        source = str(part.get("source") or "")
        if source.startswith(("http", "git")) and "$" not in source:
            if source.endswith(".git") or part.get("source-type") == "git" or source.startswith("git"):
                found.repository(source, _str(part.get("source-tag")) or _str(part.get("source-commit")), key=name)
            else:
                found.archive(source, name=str(name), hashes=sha256(str(part.get("source-checksum") or "").removeprefix("sha256/")))
        for package in _names(part.get("stage-packages")):
            if re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", package):
                found.package("deb", f"ubuntu/{package}", None, wanted="*")
    if base := _str(data.get("base")):
        found.package("generic", base, None, wanted="*", direct=True)
    return found.finish() if found.components else None


def spack(path: Path) -> Listing | None:
    specs = _dict(_dict(_json(path)).get("concrete_specs"))
    roots = {str(r.get("hash")) for r in _tables(_dict(_json(path)).get("roots"))}
    found = Listing("Spack", path)
    needed = {str(d.get("hash")) for s in specs.values() for d in _tables(_dict(s).get("dependencies"))
              if set(_names(_dict(d.get("parameters")).get("deptypes")) or ["link"]) - {"build", "test"}}  # fmt: skip
    for digest, spec in specs.items():
        spec = _dict(spec)
        name, version = _str(spec.get("name")), _str(spec.get("version"))
        if name and version:
            found.package("generic", name, version, key=str(digest), direct=digest in roots,
                          optional=bool(roots) and digest not in roots and digest not in needed)  # fmt: skip
            for other in _tables(spec.get("dependencies")):
                found.link(str(digest), str(other.get("hash")))
    return found.finish() if found.components else None


# ------------------------------------------------------------------ configuration languages


def jsonnet(path: Path) -> Listing | None:
    found = Listing("Jsonnet", path)
    for entry in _tables(_dict(_json(path)).get("dependencies")):
        git = _dict(_dict(entry.get("source")).get("git"))
        if url := _str(git.get("remote")):
            found.repository(url, _str(entry.get("version")))
    return found.finish() if found.components else None


def pkl(path: Path) -> Listing | None:
    found = Listing("Pkl", path)
    for entry in _dict(_dict(_json(path)).get("resolvedDependencies")).values():
        m = re.match(r"(?:project)?package://(.+)@([^@]+)$", str(_dict(entry).get("uri")))
        if m and _dict(entry).get("type") == "remote":
            found.package("generic", m[1].rpartition("/")[2], m[2], hashes=sha256(_dict(entry["checksums"]).get("sha256")),
                          qualifiers={"download_url": f"https://{m[1]}@{m[2]}"})  # fmt: skip
    return found.finish() if found.components else None


def cue(path: Path) -> Listing | None:
    if path.parent.name != "cue.mod":
        return None
    found = Listing("CUE", path)
    for name, version in re.findall(r'"([\w./-]+)@v\d+"\s*:\s*\{[^}]*?\bv\s*:\s*"v([^"]+)"', _text(path)):
        found.package("generic", name, version, qualifiers={"repository_url": "https://registry.cue.works"})
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Ada, V, Raku


def alire(path: Path) -> Listing | None:
    found = Listing("Ada", path)
    for entry in _tables(_toml(path).get("depends-on")):
        for name, wanted in entry.items():
            if isinstance(wanted, str) and not re.fullmatch(r"gnat(?:_.*)?|gprbuild", name):
                found.package("generic", name, exact_version(wanted), wanted=wanted, direct=True)
    return found.finish() if found.components else None


def vlang(path: Path) -> Listing | None:
    block = re.search(r"\bdependencies\s*:\s*\[(.*?)\]", _text(path), re.S)
    found = Listing("V", path)
    for name in re.findall(r"['\"]([^'\"]+)['\"]", block[1] if block else ""):
        if "://" in name:
            found.repository(name, None)
        else:
            found.package("generic", name.replace(".", "/", 1), None, wanted="*", direct=True)
    return found.finish() if found.components else None


def raku(path: Path) -> Listing | None:
    data = _dict(_json(path))
    depends = data.get("depends")
    runtime = _dict(_dict(depends).get("runtime")).get("requires") if isinstance(depends, dict) else depends
    found = Listing("Raku", path)
    for entry in runtime if isinstance(runtime, list) else ():
        text = str(entry.get("name")) if isinstance(entry, dict) else str(entry)
        name = re.match(r"[\w'-]+(?:::[\w'-]+)*", text)
        version = re.search(r":ver<([^>]+)>", text)
        if name and not text.endswith((":from<native>", ":from<bin>")) and name[0] not in ("NativeCall", "Test"):
            found.package("generic", name[0], exact_version(version[1]) if version else None, direct=True,
                          wanted=version[1] if version else "*")  # fmt: skip
    return found.finish() if found.components else None


