"""Recipes that firmware and C projects are built from: CMake, Buildroot, OpenWrt, Yocto and ``repo`` manifests."""

from __future__ import annotations

import re
from pathlib import Path

from sbombox_core.generate.formats import delivery
from sbombox_core.generate.formats.builds import _NOT_A_LIBRARY
from sbombox_core.generate.formats.languages import _text, _yaml
from sbombox_core.generate.formats.listing import Listing, sha256
from sbombox_core.generate.lockfiles import _dict, _str
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.substitute import MAX_ADDED, substitute

__all__: list[str] = []

# ------------------------------------------------------------------ CMake

#: What CMake calls a library -> the name it is known by.
_CMAKE_NAMES = {
    "curl": "curl", "zlib": "zlib", "bzip2": "bzip2", "openssl": "openssl", "jpeg": "libjpeg", "png": "libpng", "tiff": "libtiff",
    "webp": "libwebp", "gif": "giflib", "sqlite3": "sqlite3", "libxml2": "libxml2", "libxslt": "libxslt", "liblzma": "xz",
    "expat": "expat", "freetype": "freetype", "fontconfig": "fontconfig", "harfbuzz": "harfbuzz", "alsa": "alsa-lib",
    "x11": "libx11", "xcb": "libxcb", "x11_xcb": "libxcb", "postgresql": "libpq", "mysql": "mysql", "gnutls": "gnutls",
    "libarchive": "libarchive", "libevent": "libevent", "pcre2": "pcre2", "pcre": "pcre", "eigen3": "eigen", "curses": "ncurses",
    "absl": "abseil", "hdf5": "hdf5", "gdal": "gdal", "opencv": "opencv", "imagemagick": "imagemagick", "ffmpeg": "ffmpeg",
    "sdl2": "sdl2", "lua": "lua", "luajit": "luajit", "mbedtls": "mbedtls", "libssh2": "libssh2", "libusb1": "libusb",
    "zeromq": "zeromq", "nlohmann_json": "nlohmann-json", "libuv": "libuv", "yaml-cpp": "yaml-cpp", "icu": "icu", "gettext": "gettext",
}  # fmt: skip
_CMAKE_TOOLS = re.compile(
    r"(?i)ecm|java|jni|opengl|opencl|opengl.*|gles.*|egl|glut|backtrace|python.*|numpy|cuda.*|.*sphinx.*|matlab|ruby|tcl.*|latex|"
    r"dart|qt\d*linguist.*|flex|bison|asciidoc.*|ccache|patch|rust|cargo|golang|node.*|npm|objc|cocoa|metal|directx.*|gperf|"
    r"makensis|wget|unixcommands|cygwin|msys|squish|filesystem|atomic|bash.*|systemd|oss|selfpackers|.*_test.*|.*test|clang.*|nasm|yasm|"
    r"no_module|components|config|module|flake8|pylint|avx\d*|sse\d*|neon|arm|sanitizers?|vecLib"
)


def cmake(path: Path) -> Listing | None:
    """The libraries a CMake project looks for, in the lowest version it accepts."""
    if re.match(r"(?i)find|.*config(?:version)?\.cmake$", path.name):
        return None  # says how to look for one library
    text = re.sub(r"#\[\[.*?\]\]|#[^\n]*", "", _text(path), flags=re.S)
    given = re.findall(r"\b(?:find_package|find_dependency|(pkg_(?:check_modules|search_module)))\s*\(([^()]*)\)", text, re.I)
    if not given:
        return None
    managed = any((folder / name).is_file() for folder in (path.parent, *path.parents[1:4]) for name in ("vcpkg.json", "conanfile.txt", "conanfile.py"))
    if managed:  # the versions are there
        return None
    values = {k: v.strip("\"") for k, v in reversed(re.findall(r"\bset\s*\(\s*(\w+)\s+(\"[^\"]*\"|[^\s()]+)\s*\)", text, re.I))}
    own = {m.lower() for m in re.findall(r"\bproject\s*\(\s*\"?([\w.-]+)", text, re.I)}
    found = Listing("CMake", path)
    for tool, body in given:
        body = substitute(r"\$\{(\w+)\}", lambda m: values.get(m[1], m[0]), body)
        words = [w for w in re.findall(r'"[^"]*"|\S+', body) if tool or "$" not in w]
        optional = "REQUIRED" not in words
        if tool:
            listed = re.sub(r"\s*([<>]=?|=)\s*", r"\1", " ".join(w.strip('"') for w in words[1:])).split()
            asked = [m for w in listed if (m := re.fullmatch(r"([A-Za-z][\w.+-]*)((?:[<>]=?|=).+)?", w)) and not re.fullmatch(r"[A-Z_]+", w)]
            if "search" in tool.lower() and asked:  # the names one library may have
                asked = [min(asked, key=lambda m: len(m[1]))]
            for m in asked:
                _library(found, m[1], "" if "$" in (m[2] or "") else m[2] or "", optional, own)
        elif words:
            wanted = words[1] if len(words) > 1 and re.match(r"\d", words[1]) else ""
            _library(found, words[0].strip('"'), wanted and (f"={wanted}" if "EXACT" in words else f">={wanted.partition('...')[0]}"), optional, own)
    return found.finish() if found.components else None


def _library(found: Listing, name: str, wanted: str, optional: bool, own: set[str]) -> None:
    short = name.removeprefix("unofficial-")
    if "$" in name or not re.fullmatch(r"[A-Za-z][\w.+-]*", short) or short.lower() in own:
        return
    if _NOT_A_LIBRARY.fullmatch(short) or _CMAKE_TOOLS.fullmatch(short):
        return
    known = _CMAKE_NAMES.get(short.lower()) or re.sub(r"-\d+(?:\.\d+)?$", "", short).lower()
    found.package("generic", known, None, wanted=wanted or "*", optional=optional, direct=True)


# ------------------------------------------------------------------ make


def _replaced(m: re.Match[str]) -> str:
    """``$(subst from,to,text)``."""
    return m[3].replace(m[1], m[2]) if m[3].count(m[1]) * len(m[2]) <= MAX_ADDED else m[0]


def _filled(text: str, values: dict[str, str]) -> str:
    """``text`` with its variables, and the few functions of make that names and addresses use."""
    for _ in range(12):
        before = text
        text = substitute(r"\$[({]([\w.-]+)[)}]", lambda m: values.get(m[1], m[0]), text)
        text = substitute(r"\$\(subst ([^,()]*),([^,()]*),([^()$]*)\)", _replaced, text)
        text = re.sub(r"\$\(strip ([^()$]*)\)", lambda m: m[1].strip(), text)
        text = re.sub(r"\$\(call github,([^,()$]+),([^,()$]+),([^()$]+)\)",
                      lambda m: f"https://github.com/{m[1].strip()}/{m[2].strip()}/archive/{m[3].strip()}", text)  # fmt: skip
        if text == before:
            break
    return text.strip()


def make_recipe(path: Path) -> Listing | None:
    """A recipe of Bitcoin's ``depends`` or of Buildroot."""
    text = re.sub(r"\\\n", " ", re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M))
    given = re.findall(r"^[ \t]*([\w$().-]+?)[ \t]*[:?]?=[ \t]*([^\n]*)$", text, re.M)
    values = {"package": next((v.strip() for k, v in given if k == "package"), "")}
    if values["package"]:
        for key, value in given:
            values.setdefault(_filled(key, values), value.strip())
        return _depends(path, values)
    values = {k: v.strip() for k, v in reversed(given)}
    return _buildroot(path, values)


def _depends(path: Path, values: dict[str, str]) -> Listing | None:
    name = values["package"]
    for other in path.parent.glob("*_details.mk"):  # Qt's versions are in a file of their own
        for key, value in re.findall(r"^[ \t]*([\w.-]+)[ \t]*[:?]?=[ \t]*([^\n]*)$", _text(other), re.M):
            values.setdefault(key, value.strip())
    version, place, file = (_filled(values.get(f"{name}_{k}", ""), values) for k in ("version", "download_path", "file_name"))
    digest = _filled(values.get(f"{name}_sha256_hash", ""), values)
    found = Listing("Depends", path)
    if not version or "$" in version:
        return None
    title = re.sub(r"^native_", "", name)
    url = f"{place.rstrip('/')}/{file}" if place.startswith("http") and "$" not in place + file else None
    found.package("generic", title, _sqlite(title, version), qualifiers={"download_url": url} if url else None, direct=True,
                  hashes=sha256(digest) if re.fullmatch(r"[0-9a-f]{64}", digest) else None, optional=name.startswith("native_"))  # fmt: skip
    return found.finish() if found.components else None


def _sqlite(name: str, version: str) -> str:
    """SQLite's archives have 3450100 for 3.45.1."""
    m = re.fullmatch(r"(3)(\d\d)(\d\d)00", version) if name.startswith("sqlite") else None
    return ".".join(str(int(n)) for n in m.groups()) if m else version


def _buildroot(path: Path, values: dict[str, str]) -> Listing | None:
    stem = re.sub(r"[.-]", "_", path.stem).upper()
    version = _filled(values.get(f"{stem}_VERSION", ""), values)
    if path.parent.name != path.stem or not version or "$" in version or f"{stem}_SITE" not in values:
        return None
    site = _filled(values[f"{stem}_SITE"], values)
    method = values.get(f"{stem}_SITE_METHOD", "")
    if method in ("local", "file") or site.startswith(("$", ".", "/")):
        return None
    licence = values.get(f"{stem}_LICENSE", "")
    return _source("Buildroot", path, path.stem, version, site, [licence] if licence and "$" not in licence else None,
                   is_git=method == "git" or site.endswith(".git"))  # fmt: skip


def openwrt(path: Path) -> Listing | None:
    """A ``Makefile`` of an OpenWrt package. One that builds the feed's own code is the project itself."""
    text = _text(path)
    if not re.search(r"^PKG_NAME\s*:?=", text, re.M) or "$(TOPDIR)" not in text and "rules.mk" not in text:
        return None
    values = {k: v.strip() for k, v in re.findall(r"^[ \t]*([\w-]+)[ \t]*[:?]?=[ \t]*([^\n\\]*)$", text, re.M)}
    name, version = (_filled(values.get(k, ""), values) for k in ("PKG_NAME", "PKG_VERSION"))
    revision = _filled(values.get("PKG_SOURCE_VERSION", ""), values)
    site = _filled(values.get("PKG_SOURCE_URL", ""), values).split(" ")[0]
    if not name or "$" in name or not site or "$" in site and not site.startswith("@"):
        return None
    licence, digest = values.get("PKG_LICENSE", ""), values.get("PKG_HASH", "")
    is_git = values.get("PKG_SOURCE_PROTO") == "git"
    return _source("OpenWrt", path, name, revision if is_git and revision else version or revision, site if site.startswith("http") else "",
                   [" AND ".join(licence.split())] if licence else None, digest=digest, is_git=is_git)  # fmt: skip


def _source(label: str, path: Path, name: str, version: str, site: str, licenses: list[str] | None, *, digest: str = "",
            is_git: bool = False) -> Listing | None:  # fmt: skip
    if not version or "$" in version:
        return None
    found = Listing(label, path)
    archive = re.match(r"(https?://github\.com/[\w.-]+/[\w.-]+?)(?:\.git)?/archive/", site)
    if (is_git or archive) and re.match(r"(?:https?|git|ssh)://|git@", site):
        component = found.repository(archive[1] if archive else site, version, name=name, licenses=licenses, direct=True)
        if component is not None:
            component.cpe = component.cpe or known_cpe(name, version.removeprefix("v"), programs=True)
    else:
        found.package("generic", name, version, licenses=licenses, direct=True, qualifiers={"download_url": site} if site.startswith("http") else None,
                      hashes=sha256(digest) if re.fullmatch(r"[0-9a-f]{64}", digest) else None)  # fmt: skip
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Omnibus


def omnibus(path: Path) -> Listing | None:
    """A software definition of Chef's Omnibus, which packages like GitLab's are built from."""
    text = re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M)
    name = re.search(r"^\s*name\s*\(?[\"']([\w.+-]+)[\"']", text, re.M)
    if not name or not re.search(r"^\s*(?:source\b|version\b.*\bdo\b|version\s*\(?[\"'])|Version\.new", text, re.M):
        return None
    given = re.search(r"\bVersion\.new\([^,)\n]*,\s*[\"']([^\"'#]+)[\"']", text) or re.search(r"^\s*default_version\s*\(?[\"']([^\"'#]+)[\"']", text, re.M)
    wanted = given[1] if given else ""
    if not wanted and "Version.new" in text:
        file = path.parents[2] / f"{name[1].replace('-', '_').upper()}_VERSION"
        wanted = next(iter(_text(file).split()), "") if file.is_file() else ""
    m = re.search(r"(?<![\da-z])v?(\d+(?:[._-]\d+)+(?:[a-z](?![a-z]))?(?:-(?:rc|beta)\d*)?)", wanted, re.I)
    if not m and not re.fullmatch(r"[0-9a-f]{40}", wanted):
        return None
    version = re.sub(r"(?<=\d)[_-](?=\d)", ".", m[1]) if m else wanted
    site = re.search(r"(?:git|url)(?::|\s*=>)\s*[\"'](https?://[^\"']+)[\"']", text)
    url = site[1].replace("#{version}", version).replace("#{name}", name[1]) if site else ""
    licence = re.search(r"^\s*license\s*\(?[\"']([^\"']+)[\"']", text, re.M)
    return _source("Omnibus", path, name[1], version, "" if "#{" in url else url, [licence[1]] if licence else None)


# ------------------------------------------------------------------ Yocto


def bitbake(path: Path) -> Listing | None:
    """A Yocto recipe: what it builds, from where, and under which licence."""
    text = re.sub(r"\\\n", " ", re.sub(r"^\s*#[^\n]*", "", _text(path), flags=re.M))
    values: dict[str, str] = {}
    for key, value in re.findall(r"^[ \t]*(?:export[ \t]+)?([A-Za-z][\w-]*)(?:[:_][\w-]+)?[ \t]*(?:\?\?|[?:+.])?=[ \t]*\"([^\"]*)\"", text, re.M):
        values.setdefault(key, value.strip())
    name, _, number = path.stem.partition("_")
    values.setdefault("PN", name)
    values.setdefault("BPN", name.removesuffix("-native"))
    values.setdefault("PV", number)
    values.setdefault("BP", f"{values['BPN']}-{number}")
    values.setdefault("P", f"{name}-{number}")
    values |= {"GITHUB_BASE_URI": values.get("GITHUB_BASE_URI", ""), "GNU_MIRROR": "https://ftp.gnu.org/gnu",
               "SOURCEFORGE_MIRROR": "https://downloads.sourceforge.net", "KERNELORG_MIRROR": "https://cdn.kernel.org/pub",
               "GNOME_MIRROR": "https://download.gnome.org/sources", "APACHE_MIRROR": "https://archive.apache.org/dist",
               "DEBIAN_MIRROR": "https://deb.debian.org/debian/pool"}  # fmt: skip
    sources = [_filled(s, values) for s in values.get("SRC_URI", "").split()]
    remote = next((s for s in sources if re.match(r"(?:https?|git|gitsm|ftp)://", s)), None)
    if remote is None:
        return None  # the layer's own files
    address, *options = remote.split(";")
    chosen = dict(o.split("=", 1) for o in options if "=" in o)
    licence = values.get("LICENSE", "").replace("&", " AND ").replace("|", " OR ")
    licence = "" if "CLOSED" in licence or "$" in licence else " ".join(licence.split())
    version = _filled(values["PV"], values).partition("+git")[0]
    version = "" if "$" in version or version == "git" else version
    if address.startswith("git"):
        url = re.sub(r"^git(?:sm)?://", f"{chosen.get('protocol', 'https')}://", address)
        revision = _filled(values.get("SRCREV", ""), values)
        revision = revision if re.fullmatch(r"[0-9a-f]{40}", revision) else chosen.get("tag", "")
        if url.startswith("file") or "$" in url or not (revision or version):
            return None
        found = Listing("Yocto", path)
        component = found.repository(re.sub(r"^(?:git|ssh|http)://", "https://", url), _filled(revision, values) or version, name=name,
                                     version=version or None, licenses=[licence] if licence else None, direct=True)  # fmt: skip
        if component is not None:
            component.cpe = component.cpe or known_cpe(name, version, programs=True)
        return found.finish()
    digest = re.search(r"SRC_URI\[(?:\w+\.)?sha256sum\]\s*=\s*\"([0-9a-f]{64})\"", text)
    if not version:
        return None
    found = Listing("Yocto", path)
    found.package("generic", name, version, licenses=[licence] if licence else None, direct=True, hashes=sha256(digest[1]) if digest else None,
                  qualifiers={"download_url": address} if "$" not in address else None)  # fmt: skip
    return found.finish() if found.components else None


def kas(path: Path) -> Listing | None:
    """The layers of a Yocto build put together with kas."""
    data = _yaml(path)
    if "repos" not in data or "header" not in data:
        return delivery.kubernetes(path)
    lock = path.with_name(f"{path.stem}.lock{path.suffix}")
    locked = _dict(_dict(_dict(_yaml(lock)).get("overrides")).get("repos")) if lock.is_file() else {}
    found = Listing("kas", path)
    for name, entry in _dict(data.get("repos")).items():
        entry = _dict(entry)
        revision = _dict(locked.get(name)).get("commit") or next((entry[k] for k in ("commit", "tag", "refspec", "branch") if entry.get(k)), None)
        if _str(entry.get("url")):
            found.repository(str(entry["url"]), _str(revision), name=str(name), direct=True)
    return found.finish() if found.components else None


# ------------------------------------------------------------------ Android's repo


def repo_manifest(path: Path) -> Listing | None:
    """A manifest of the ``repo`` tool, by which Android and Yocto trees are put together."""
    text = re.sub(r"<!--.*?-->", "", _text(path), flags=re.S)
    if "<project" not in text or "<remote" not in text:
        return None

    def attributes(tag: str) -> list[dict[str, str]]:
        return [dict(re.findall(r"([\w-]+)\s*=\s*\"([^\"]*)\"", m)) for m in re.findall(rf"<{tag}\b([^>]*)>", text)]

    remotes = {r["name"]: r for r in attributes("remote") if "name" in r}
    default = next(iter(attributes("default")), {})
    found = Listing("repo", path)
    for project in attributes("project"):
        remote = remotes.get(project.get("remote") or default.get("remote", ""), {})
        address = remote.get("fetch", "")
        revision = project.get("revision") or remote.get("revision") or default.get("revision")
        name = project.get("name", "")
        if name and re.match(r"(?:https?|git|ssh)://", address):
            tag = (revision or "").removeprefix("refs/tags/").removeprefix("refs/heads/") or None
            found.repository(f"{re.sub(r'^(?:git|ssh)://', 'https://', address).rstrip('/')}/{name}", tag, name=name.rpartition("/")[2], key=name, direct=True)
    return found.finish() if found.components else None
