"""Files that one project, or a few, made up for itself to say what it is built with."""

from __future__ import annotations

import re
from pathlib import Path

from sbombox_core.generate.formats.languages import _names, _tables, _text, _yaml
from sbombox_core.generate.formats.listing import Listing, exact_version, sha256
from sbombox_core.generate.lockfiles import _dict, _json, _str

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
