"""What people build a project with: language versions, tool managers, dev containers, hooks. None of it ships.

Also Microsoft's ``cgmanifest.json``, in which people list the code they
copied in, and which does ship.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sbombox_core.generate.formats.delivery import _action, add_image
from sbombox_core.generate.formats.languages import _names, _tables, _text, _yaml
from sbombox_core.generate.formats.listing import Listing, exact_version, sha256
from sbombox_core.generate.lockfiles import _dict, _json, _str, _toml

__all__: list[str] = []

#: The file that names a language's version -> the language.
VERSION_FILES = {
    ".nvmrc": "node", ".node-version": "node", ".python-version": "python", ".ruby-version": "ruby", ".java-version": "java",
    ".go-version": "go", ".swift-version": "swift", ".crystal-version": "crystal", ".php-version": "php",
    ".bun-version": "bun", ".dvmrc": "deno", ".deno-version": "deno", ".bazelversion": "bazel",
    ".terraform-version": "terraform", ".opentofu-version": "opentofu",
}  # fmt: skip
_SAME = {"nodejs": "node", "golang": "go", "dotnet": "dotnet-sdk", "dotnet-core": "dotnet-sdk"}
#: Where a tool manager installs from -> the purl type of what it installs.
_BACKENDS = {"npm": "npm", "pipx": "pypi", "cargo": "cargo", "go": "golang", "gem": "gem", "dotnet": "nuget"}


def _jsonc(path: Path) -> dict[str, Any]:
    """JSON with comments and trailing commas."""
    text = re.sub(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", _text(path), flags=re.S)
    text = re.sub(r'("(?:[^"\\\n]|\\.)*")|,(?=\s*[}\]])', lambda m: m[1] or "", text)
    return _dict(json.loads(text)) if text.strip() else {}


def _tool(found: Listing, name: str, version: str | None) -> None:
    """A tool as mise and asdf name it: ``node``, ``npm:prettier``, ``github:owner/repository``."""
    backend, _, rest = name.partition(":")
    version = (version or "").strip()
    if version.startswith(("path:", "ref:", "system")):
        return
    exact = exact_version(version)
    if exact and "." not in exact and not re.fullmatch(r"\d{2}", exact):
        exact = None
    if rest and backend in _BACKENDS:
        found.package(_BACKENDS[backend], rest.partition("[")[0], exact, wanted=version or "*", optional=True, direct=True)
    elif rest and backend in ("github", "ubi", "aqua", "gitlab", "spm") and (m := re.match(r"([\w.-]+)/([\w.-]+)", rest)):
        host = "gitlab.com" if backend == "gitlab" else "github.com"
        revision = version if re.search(r"\d", version) else None
        found.repository(f"https://{host}/{m[1]}/{m[2]}", revision, key=name, optional=True, direct=True)
    elif not rest or backend in ("core", "asdf", "vfox"):
        short = (rest or name).rpartition("/")[2].removeprefix("asdf-").lower()
        found.package("generic", _SAME.get(short, short), exact, wanted=version or "*", optional=True, direct=True)


def version_file(path: Path) -> Listing | None:
    """The version of its language a project is built with."""
    found = Listing("Tools", path)
    wanted = next((line.strip() for line in _text(path).splitlines() if line.strip() and not line.startswith("#")), "")
    wanted = re.sub(r"^(?:ruby|node|python|cpython|temurin|openjdk|corretto|zulu|graalvm)[-@]", "", wanted)
    if re.match(r"v?\d", wanted) and len(wanted) < 40:
        _tool(found, VERSION_FILES[path.name], wanted)
    return found.finish() if found.components else None


def asdf(path: Path) -> Listing | None:
    found = Listing("Tools", path)
    for name, version in re.findall(r"^([a-z][\w.:/@-]*)[ \t]+([^\s#]+)", _text(path), re.M):
        _tool(found, name, version)
    return found.finish() if found.components else None


def mise(path: Path) -> Listing | None:
    """``mise.toml``, in the versions of the lockfile beside it."""
    found = Listing("Tools", path)
    lock = _dict(_toml(path.with_name("mise.lock")).get("tools"))
    for name, wanted in _dict(_toml(path).get("tools")).items():
        entries = lock.get(name)
        chosen = [str(e.get("version") or "") for e in (_tables(entries) or [_dict(entries)])]
        given = wanted if isinstance(wanted, list) else [wanted]
        versions = [str(_dict(g).get("version") or "") if isinstance(g, dict) else str(g) for g in given]
        for version in [v for v in chosen if v] or versions:
            _tool(found, name, version)
    return found.finish() if found.components else None


def sdkman(path: Path) -> Listing | None:
    found = Listing("Tools", path)
    for name, version in re.findall(r"^\s*([a-z]+)\s*=\s*([\w.+-]+)", _text(path), re.M):
        _tool(found, name, re.sub(r"-[a-z]+$", "", version))
    return found.finish() if found.components else None


def rust_toolchain(path: Path) -> Listing | None:
    found = Listing("Tools", path)
    channel = _str(_dict(_toml(path).get("toolchain")).get("channel")) if path.suffix else None
    m = re.search(r"^\s*(?:channel\s*=\s*\"?)?(\d+\.\d+(?:\.\d+)?)", channel or _text(path), re.M)
    if m:
        _tool(found, "rust", m[1])
    return found.finish() if found.components else None


def global_json(path: Path) -> Listing | None:
    """The .NET SDK and the MSBuild SDKs a solution builds with."""
    data = _jsonc(path)
    found = Listing(".NET", path)
    if version := _str(_dict(data.get("sdk")).get("version")):
        _tool(found, "dotnet-sdk", version)
    for name, version in _dict(data.get("msbuild-sdks")).items():
        found.package("nuget", name, _str(version), optional=True, direct=True)
    return found.finish() if found.components else None


def dotnet_tools(path: Path) -> Listing | None:
    found = Listing(".NET", path)
    for name, entry in _dict(_jsonc(path).get("tools")).items():
        found.package("nuget", name, _str(_dict(entry).get("version")), optional=True, direct=True)
    return found.finish() if found.components else None


def pre_commit(path: Path) -> Listing | None:
    found = Listing("Hooks", path)
    for entry in _tables(_yaml(path).get("repos")):
        address = str(entry.get("repo") or "")
        if "://" in address or address.startswith("git@"):
            found.repository(address, str(entry.get("rev") or "") or None, optional=True, direct=True)
    return found.finish() if found.components else None


def devcontainer(path: Path) -> Listing | None:
    """The image and features of a development container, in the versions of the lockfile beside it."""
    found = Listing("Dev Container", path)
    data = _jsonc(path)
    if image := _str(data.get("image")):
        add_image(found, image, optional=True)
    name = ".devcontainer-lock.json" if path.name.startswith(".") else "devcontainer-lock.json"
    lock = _dict(_dict(_json(path.with_name(name))).get("features"))
    for feature in _dict(data.get("features")):
        if feature.startswith(".") or "/" not in feature:
            continue
        chosen = _dict(lock.get(feature))
        version, digest = _str(chosen.get("version")), str(chosen.get("resolved") or "").partition("@")[2]
        plain = re.sub(r"(?<=[\w-]):[\w.-]+$|@sha256:\w+$", "", feature)
        add_image(found, f"{plain}:{version}@{digest}" if version and digest else feature, optional=True)
    return found.finish() if found.components else None


def agentic_actions(path: Path) -> Listing | None:
    """``.github/aw/actions-lock.json``, the lockfile of GitHub's agentic workflows."""
    found = Listing("CI", path)
    data = _dict(_json(path))
    for entry in _dict(data.get("entries")).values():
        owner, _, rest = str(_dict(entry).get("repo") or "").partition("/")
        if owner and rest and (version := _str(_dict(entry).get("version"))):
            _action(found, owner, rest.split("/")[0], None, version)
    for entry in _dict(data.get("containers")).values():
        add_image(found, str(_dict(entry).get("pinned_image") or _dict(entry).get("image") or ""), optional=True)
    return found.finish() if found.components else None


def _lower(value: Any) -> dict[str, Any]:
    """With its keys in lower case: people write them either way."""
    return {k.lower(): v for k, v in _dict(value).items()}


_CG_TYPES = {"npm": "npm", "nuget": "nuget", "pip": "pypi", "cargo": "cargo", "go": "golang", "rubygems": "gem",
             "pod": "cocoapods", "conda": "conda"}  # fmt: skip


def component_governance(path: Path) -> Listing | None:
    """``cgmanifest.json``, where Microsoft's projects list code that no package manager brings in."""
    found = Listing("Component manifest", path)
    for entry in _tables(_lower(_jsonc(path)).get("registrations")):
        entry = _lower(entry)
        component = _lower(entry.get("component"))
        kind = str(component.get("type") or "").lower()
        given = _lower(component.get(kind))
        name, version = _str(given.get("name")), _str(given.get("version"))
        terms = _str(entry.get("license"))
        more: dict[str, Any] = {
            "optional": bool(entry.get("developmentdependency")), "direct": True,
            "licenses": [terms] if terms and len(terms) < 80 else None,
        }  # fmt: skip
        if kind == "git" and (address := _str(given.get("repositoryurl"))):
            commit = _str(given.get("commithash"))
            found.repository(address, commit, name=name if name and "/" not in name else None,
                             version=_str(entry.get("version")), key=f"{address}@{commit}", **more)  # fmt: skip
        elif kind == "maven" and given.get("groupid"):
            found.package("maven", f"{given['groupid']}/{given.get('artifactid')}", version, **more)
        elif kind == "linux" and name:
            system = str(given.get("distribution") or "debian").lower()
            release = str(given.get("release") or "")
            found.package({"debian": "deb", "ubuntu": "deb", "alpine": "apk"}.get(system, "rpm"), f"{system}/{name}", version,
                          qualifiers={"distro": f"{system}-{release}"} if release else {}, **more)  # fmt: skip
        elif kind == "other" and name:
            address = str(given.get("downloadurl") or "")
            if version and re.search(r"\d", version) and " " not in version:
                qualifiers = {"download_url": address} if address.startswith("https://") else {}
                found.package("generic", name, version, qualifiers=qualifiers, hashes=sha256(given.get("hash")), **more)
        elif name and kind in _CG_TYPES:
            found.package(_CG_TYPES[kind], name, version, **more)
    return found.finish() if found.components else None


def meteor(path: Path) -> Listing | None:
    """``.meteor/versions``: every package of a Meteor application."""
    found = Listing("Meteor", path)
    asked = set(re.findall(r"^([\w:.-]+)", _text(path.with_name("packages")), re.M))
    for name, version in re.findall(r"^([\w:.-]+)@([\w.+-]+)\s*$", _text(path), re.M):
        found.package("generic", name, version, direct=name in asked,
                      qualifiers={"repository_url": "https://packages.meteor.com"})  # fmt: skip
    return found.finish() if found.components else None


def move(path: Path) -> Listing | None:
    """The repositories a Move package needs: ``Move.toml``, or ``Move.lock`` where Sui's tool wrote one."""
    found = Listing("Move", path)
    waiting: list[Any] = [_toml(path)]
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            address, revision = _str(value.get("git")), _str(value.get("rev"))
            if address and ("://" in address or address.startswith("git@")):
                found.repository(address, revision)
            waiting += value.values()
        elif isinstance(value, list):
            waiting += value
    return found.finish() if found.components else None


def scarb(path: Path) -> Listing | None:
    """``Scarb.lock`` of Cairo, the language of Starknet."""
    found = Listing("Cairo", path)
    listed = _tables(_toml(path).get("package"))
    for entry in listed:
        name, version, source = _str(entry.get("name")), _str(entry.get("version")), str(entry.get("source") or "")
        if not name or not source:
            continue
        if source.startswith("git+"):
            address, _, commit = source.removeprefix("git+").partition("#")
            found.repository(address.partition("?")[0], commit or None, name=name, version=version, key=name)
        else:
            _scarb_package(found, name, version, digest=entry.get("checksum"))
    for entry in listed:
        for other in _names(entry.get("dependencies")):
            found.link(str(entry.get("name")), other)
    return found.finish() if found.components else None


def _scarb_package(found: Listing, name: str, version: str | None, *, wanted: str | None = None, digest: Any = None,
                   optional: bool = False) -> None:  # fmt: skip
    address = {"download_url": f"https://scarbs.xyz/api/v1/dl/{name}/{version}"} if version else {}
    found.package("generic", name, version, wanted=wanted, qualifiers=address, hashes=sha256(digest), optional=optional)


def scarb_manifest(path: Path) -> Listing | None:
    if any((folder / "Scarb.lock").is_file() for folder in (path.parent, *path.parents[1:4])):
        return None
    data = _toml(path)
    found = Listing("Cairo", path)
    for table, optional in (("dependencies", False), ("dev-dependencies", True)):
        for name, wanted in {**_dict(_dict(data.get("workspace")).get(table)), **_dict(data.get(table))}.items():
            entry = _dict(wanted)
            if address := _str(entry.get("git")):
                revision = _str(entry.get("rev")) or _str(entry.get("tag"))
                found.repository(address, revision, name=name, optional=optional)
            elif "path" not in entry and "workspace" not in entry and name not in ("starknet", "cairo_test", "assert_macros"):
                text = str(entry.get("version") or "") if entry else str(wanted)
                _scarb_package(found, name, exact_version(text), wanted=text or "*", optional=optional)
    return found.finish() if found.components else None
