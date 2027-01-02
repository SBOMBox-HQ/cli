"""Files that one project, or a few, made up for itself to say what it is built with."""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path

from packageurl import PackageURL

from sbombox_core.generate.formats.languages import _names, _tables, _text, _yaml
from sbombox_core.generate.formats.listing import Listing, exact_version, sha256
from sbombox_core.generate.formats.scripts import _COPIED, on_cdn
from sbombox_core.generate.lockfiles import _dict, _json, _str
from sbombox_core.generate.native import _TOOLS, _number
from sbombox_core.model import Hash
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.substitute import substitute

__all__: list[str] = []


def puppet_modules(path: Path) -> Listing | None:
    """Zulip's ``puppet/deps.yaml``: modules of the Puppet Forge by name, with version and digest."""
    found = Listing("Puppet", path)
    for name, entry in _yaml(path).items():
        entry = _dict(entry)
        if re.fullmatch(r"\w+-\w+", str(name)) and entry.get("version") and entry.get("sha256sum"):
            found.package("puppet", str(name).replace("-", "/", 1), str(entry["version"]), hashes=sha256(entry["sha256sum"]), direct=True)
    return found.finish() if found.components else None


def obs_dependencies(path: Path) -> Listing | None:
    """OBS Studio's ``CMakePresets.json``, and the ``buildspec.json`` of its plug-ins: archives of libraries built ahead."""
    data = _dict(_json(path))
    given = data
    if path.name != "buildspec.json":
        holders = [data, *_tables(data.get("configurePresets"))]
        given = next((g for h in holders if (g := _dict(_dict(h.get("vendor")).get("obsproject.com/obs-studio")))), {})
    found = Listing("OBS", path)
    for part, optional in (("dependencies", False), ("tools", True)):
        for name, entry in _dict(given.get(part)).items():
            entry = _dict(entry)
            version, base = _str(entry.get("version")), _str(entry.get("baseUrl"))
            if not version or not base or not base.startswith("https://"):
                continue
            label = re.sub(r"(?i)^pre-?built\s+|\s+\d+$", "", _str(entry.get("label")) or str(name))
            if m := re.match(r"https://github\.com/([\w.-]+/[\w.-]+)/(?:releases/download|archive)", base):
                found.repository(f"https://github.com/{m[1]}", version, name=label, version=version, key=name, optional=optional, direct=True)
            else:
                found.package("generic", label.replace(" ", "-"), version, qualifiers={"download_url": base}, optional=optional, direct=True)
    return found.finish() if found.components else None


_CONSTANT = re.compile(r"^\s*(?:export\s+)?const\s+(\w+)(?:\s*:\s*\w+)?\s*=\s*[\"']([^\"'\n]+)[\"'];?[ \t]*(?://\s*(.*))?$", re.M)


def bun_dependency(path: Path) -> Listing | None:
    """A library Bun builds, one to a file: ``scripts/build/deps/zlib.ts``."""
    text = _text(path)
    if not re.search(r"\bkind:\s*[\"'](?:github-archive|prebuilt|git)[\"']|\brepo:\s*[\"']", text):
        return None
    values = {name: (value, said or "") for name, value, said in _CONSTANT.findall(text)}
    found = Listing("Bun", path)
    for repository, more in re.findall(r"\brepo:\s*[\"']([\w.-]+/[\w.-]+)[\"'](.*?)\}", text, re.S):
        m = re.search(r"\b(?:commit|tag|ref|version):\s*(?:[\"']([^\"']+)[\"']|(\w+))", more)
        revision, said = (m[1], "") if m and m[1] else values.get(m[2] or "", ("", "")) if m else ("", "")
        digest = re.search(r"\bsha256:\s*(?:[\"']([0-9a-f]{64})[\"']|(\w+))", more)
        named = re.search(r"\bname:\s*[\"']([\w.+-]+)[\"']", text)
        if revision:
            version = re.match(r"v?(\d+(?:\.\d+)+[\w.-]*)", said)
            found.repository(f"https://github.com/{repository}", revision, name=named[1] if named else None,
                             version=version[1] if version else None, direct=True,
                             hashes=sha256((digest[1] or values.get(digest[2] or "", ("",))[0]) if digest else None))  # fmt: skip
    if not found.components and path.stem == "webkit" and (version := values.get("WEBKIT_VERSION")):
        found.repository("https://github.com/oven-sh/WebKit", version[0], name="WebKit", direct=True)
    return found.finish() if found.components else None


def nuspec(path: Path) -> Listing | None:
    """The packages a NuGet package written by hand asks for. NuGet takes the lowest version that will do."""
    text = re.sub(r"<!--.*?-->", "", _text(path), flags=re.S)
    found = Listing("NuGet package", path)
    if m := re.search(r"<id>\s*([\w.-]+)\s*</id>", text):
        found.own.append(("nuget", m[1]))
    for given in re.findall(r"<dependency\s([^>]*)", text):
        values = dict(re.findall(r"(\w+)\s*=\s*\"([^\"]*)\"", given))
        name, wanted = values.get("id", ""), values.get("version", "").strip()
        if not name or "$" in name + wanted:
            continue
        lowest = re.fullmatch(r"\[?\s*(\d[\w.+-]*)\s*(?:\]|,[^\])]*[\])])?", wanted)
        found.package("nuget", name, lowest[1] if lowest else exact_version(wanted), wanted=wanted or "*", direct=True)
    return found.finish() if found.components or found.own else None


def gitrepo(path: Path) -> Listing | None:
    """``.gitrepo`` of git-subrepo: a repository copied into this one."""
    values = dict(re.findall(r"^\s*(\w+)\s*=\s*(\S+)\s*$", _text(path), re.M))
    if not values.get("remote") or not values.get("commit") or values["remote"] == "none":
        return None
    found = Listing("Git", path)
    found.repository(values["remote"], values["commit"], direct=True)
    return found.finish()


_NOTICE = re.compile(
    r"^(?:-{5,}|={5,}|\*{5,})[ \t]*\n(?:[ \t]*\n)*(?:\d+\.\s+)?(@?[\w.@/+-]*[A-Za-z][\w.@/+-]*)[ \t]+(?:version[ \t]+)?v?(\d+(?:\.\d+)+[\w.+-]*)"
    r"[ \t]*(?:-[ \t]*([^\n]{2,60}?)|\([^()\n]*\))?[ \t]*\n",
    re.M | re.I,
)


def notices(path: Path) -> Listing | None:
    """``ThirdPartyNotices.txt``: what is in a release, for what no other file lists."""
    found = Listing("Third-party notices", path, fallback=True)
    for name, version, terms in _NOTICE.findall(_text(path).replace("\r\n", "\n")):
        found.package("generic", name, version, licenses=[terms] if terms else None, direct=True)
    return found.finish() if found.components else None


def stack(path: Path) -> Listing | None:
    """The packages ``stack.yaml`` adds to its snapshot, where Stack has written no lockfile."""
    if path.with_name("stack.yaml.lock").is_file():
        return None
    data = _yaml(path)
    if not (data.get("resolver") or data.get("snapshot")):
        return None
    found = Listing("Haskell", path)
    listed = data.get("extra-deps")
    for entry in listed if isinstance(listed, list) else []:
        if isinstance(entry, str):
            if m := re.fullmatch(r"(.+?)-(\d[\d.]*)(?:@.*)?", entry.strip()):
                found.package("hackage", m[1], m[2], direct=True)
            continue
        entry = _dict(entry)
        address = _str(entry.get("git")) or (f"https://github.com/{entry['github']}" if entry.get("github") else None)
        folders = [Path(f).name for f in _names(entry.get("subdirs"))]
        for name in folders or [None]:
            if address and entry.get("commit"):
                found.repository(address, str(entry["commit"]), name=name, direct=True, key=f"{address}/{name}")
    return found.finish() if found.components else None


def _fetched(found: Listing, name: str, address: str, version: str | None = None, digest: str | None = None) -> None:
    """Add what is downloaded from ``address``, unless it is for tests."""
    title = re.sub(r"[_\s]+", "-", name.strip()).lower()
    if title.removeprefix("g") in _TOOLS or title in _TOOLS or not re.match(r"https?://[^\s$]+$", address):
        return
    if m := re.match(r"https://(?:www\.)?nuget\.org/api/v2/package/([\w.-]+)/(\d[\w.-]*)", address):
        found.package("nuget", m[1], m[2], direct=True, hashes=sha256(digest))
        return
    found.archive(address, name=title, version=version, direct=True, hashes=sha256(digest))


def archives(path: Path) -> Listing | None:
    """``cmake/deps.txt`` of ONNX Runtime and others: a name, an address and a digest on each line."""
    found = Listing("CMake", path)
    for name, address in re.findall(r"^([\w.+-]+);(https?://[^;\s]+);[0-9a-fA-F]{32,128}\s*$", _text(path), re.M):
        _fetched(found, name, address)
    return found.finish() if found.components else None


def arrow_versions(path: Path) -> Listing | None:
    """``versions.txt`` of Apache Arrow, and of what is built like it: versions, digests and addresses for a shell."""
    text = _text(path)
    values = dict(re.findall(r"^(\w+)=[\"']?([^\s\"'#]+)[\"']?\s*$", text, re.M))
    found = Listing("Third-party versions", path)
    for name, file, address in re.findall(r"^\s*\"(\w+)_URL\s+(\S+)\s+(https?://[^\"\s]+)\"", text, re.M):
        version = values.get(f"{name}_BUILD_VERSION")
        place = substitute(r"\$\{(\w+)((?:/+[^}]*)?)\}", lambda m: _substituted(values.get(m[1], m[0]), m[2]), address)
        if version and "$" not in place:
            title = re.split(r"[-_]?\$|[-_]v?\d", file)[0] or name
            _fetched(found, title, place, _number(version) or version, values.get(f"{name}_BUILD_SHA256_CHECKSUM"))
    return found.finish() if found.components else None


def _substituted(value: str, change: str) -> str:
    """What a shell makes of ``${value//./_}``."""
    if m := re.fullmatch(r"(//?)((?:\\.|[^/])+)/?(.*)", change):
        return value.replace(m[2].replace("\\", ""), m[3], -1 if m[1] == "//" else 1)
    return value


def julia_sources(path: Path) -> Listing | None:
    """``deps/curl.version`` and ``stdlib/Tar.version`` of Julia: the libraries and packages that it is built from."""
    pattern = r"^[ \t]*(\w+)[ \t]*[:?]?=[ \t]*([^\s#]+)[ \t]*$"
    text = _text(path)
    values = dict(re.findall(pattern, text, re.M))
    stated = [k for k in values if re.search(r"(?<!_JLL)_(?:VER|SHA1)$", k)]
    if not stated:
        return None
    recipe = path.with_suffix(".mk")
    if recipe.is_file():
        values = dict(re.findall(pattern, _text(recipe), re.M)) | values
    found = Listing("Julia", path)
    for prefix in dict.fromkeys(re.sub(r"_(?:VER|SHA1)$", "", k) for k in stated):
        version = values.get(f"{prefix}_VER")
        address, commit = values.get(f"{prefix}_GIT_URL"), values.get(f"{prefix}_SHA1")
        name = path.stem if len(stated) == 1 or path.stem.lower().endswith(prefix.lower()) else prefix.lower()
        if version and "." not in version:
            version = _number(values.get(f"{prefix}_BRANCH"))
        if address and commit and re.match(r"https://", address):
            component = found.repository(address, commit, version=version, direct=True)
            if component is not None and version:
                component.cpe = component.cpe or known_cpe(name, version)
        elif version and "$" not in version:
            found.package("generic", name, version, direct=True)
    return found.finish() if found.components else None


def foreign_resources(path: Path) -> Listing | None:
    """MediaWiki's list of the scripts and styles copied into it."""
    found = Listing("Foreign resources", path)
    for name, entry in _yaml(path).items():
        entry = _dict(entry)
        version, address, terms = (_str(entry.get(k)) for k in ("version", "src", "license"))
        if not version:
            continue
        more = {"licenses": [terms] if terms else None, "direct": True, "hashes": _integrity(entry.get("integrity"))}
        if m := re.match(r"https://(?:registry\.npmjs\.org|unpkg\.com)/((?:@[\w.-]+/)?[\w.-]+)(?:/-/|@)", address or ""):
            found.package("npm", m[1], version, **more)
            continue
        parts = on_cdn(str(entry))
        if parts or str(name).lower() in _COPIED:
            found.package("npm", parts[0][0] if parts else _COPIED[str(name).lower()], version, **more)
            continue
        try:
            purl = PackageURL.from_string(str(entry.get("purl")))
        except ValueError:
            page = re.match(r"https?://github\.com/([\w.-]+/[\w.-]+)", _str(entry.get("homepage")) or "")
            if page:
                found.repository(f"https://github.com/{page[1]}", version, version=version, **more)
            else:
                found.package("generic", str(name), version, **more)
            continue
        found.package(purl.type, f"{purl.namespace}/{purl.name}" if purl.namespace else purl.name, version, **more)
    return found.finish() if found.components else None


def _integrity(value: object) -> list[Hash]:
    m = re.fullmatch(r"sha(256|384|512)-([\w+/]+=*)", str(value or ""))
    try:
        return [Hash(alg=f"SHA-{m[1]}", content=base64.b64decode(m[2], validate=True).hex())] if m else []
    except binascii.Error:
        return []
