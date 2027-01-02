"""C and C++ libraries whose source is copied into the project, by the version in their own header.

No package manager knows of these, so generators leave them out, or list a
folder name without a version. Only well-known libraries are here, each by the
file and the macro its authors keep the version in. What projects write down
about copied code themselves is read too: Chromium's ``README.chromium``,
Mozilla's ``moz.yaml``, Google's ``METADATA`` and a ``README.md`` that lists
the upstream and version of each folder.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from sbombox_core.generate.formats.languages import _text, _yaml
from sbombox_core.generate.formats.listing import Listing
from sbombox_core.generate.lockfiles import MAX_MANIFEST_BYTES, _dict, _json, _str
from sbombox_core.generate.native import _TOOLS, _order, _submodules, is_native
from sbombox_core.generate.python import _read_text
from sbombox_core.generate.upstream import public_library
from sbombox_core.model import Component
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.license_text import LICENSE_FILE, license_in, license_of_text

__all__ = ["vendored"]

#: End of a header's path -> library, and where its version is: the names of the macros that hold its numbers, or
#: an expression for the text that has it.
_HEADERS: dict[str, tuple[str, str]] = {
    # Compression
    "zlib.h": ("zlib", r'define ZLIB_VERSION "([\d.]+)"'),
    "zstd.h": ("zstd", "ZSTD_VERSION_MAJOR ZSTD_VERSION_MINOR ZSTD_VERSION_RELEASE"),
    "lz4.h": ("lz4", "LZ4_VERSION_MAJOR LZ4_VERSION_MINOR LZ4_VERSION_RELEASE"),
    "bzlib_private.h": ("bzip2", r'define BZ_VERSION "([\d.]+)'),
    "common/version.h": ("brotli", "BROTLI_VERSION_MAJOR BROTLI_VERSION_MINOR BROTLI_VERSION_PATCH"),
    "lzma/version.h": ("xz", "LZMA_VERSION_MAJOR LZMA_VERSION_MINOR LZMA_VERSION_PATCH"),
    "7zVersion.h": ("lzma-sdk", r'define MY_VERSION_NUMBERS "([\d.]+)'),
    "miniz.h": ("miniz", r"miniz\.[ch] v?(\d+\.\d+(?:\.\d+)?)"),
    "miniz.c": ("miniz", r"miniz\.c v?(\d+\.\d+(?:\.\d+)?)"),
    "snappy-stubs-public.h": ("snappy", "SNAPPY_MAJOR SNAPPY_MINOR SNAPPY_PATCHLEVEL"),
    "xxhash.h": ("xxhash", "XXH_VERSION_MAJOR XXH_VERSION_MINOR XXH_VERSION_RELEASE"),
    "blosc.h": ("c-blosc", r'define BLOSC_VERSION_STRING "([\d.]+)'),
    "archive.h": ("libarchive", r'define ARCHIVE_VERSION_ONLY_STRING "([\d.]+)'),
    # Cryptography and networking
    "openssl/opensslv.h": ("openssl", r'define OPENSSL_VERSION_TEXT "OpenSSL (\d[\w.]*(?:-(?:alpha|beta)[\w.]*)?)(?![^"\n]*compatible)'),
    "mbedtls/version.h": ("mbedtls", r'define MBEDTLS_VERSION_STRING "([\d.]+)"'),
    "mbedtls/build_info.h": ("mbedtls", r'define MBEDTLS_VERSION_STRING "([\d.]+)"'),
    "wolfssl/version.h": ("wolfssl", r'define LIBWOLFSSL_VERSION_STRING "([\d.]+)'),
    "sodium/version.h": ("libsodium", r'define SODIUM_VERSION_STRING "([\d.]+)'),
    "curl/curlver.h": ("curl", r'define LIBCURL_VERSION "([\d.]+)"'),
    "libssh2.h": ("libssh2", r'define LIBSSH2_VERSION "([\d.]+)"'),
    "ares_version.h": ("c-ares", r'define ARES_VERSION_STR "([\d.]+)"|ARES_VERSION_MAJOR ARES_VERSION_MINOR ARES_VERSION_PATCH'),
    "nghttp2/nghttp2ver.h": ("nghttp2", r'define NGHTTP2_VERSION "([\d.]+)"'),
    "nghttp3/version.h": ("nghttp3", r'define NGHTTP3_VERSION "([\d.]+)"'),
    "ngtcp2/version.h": ("ngtcp2", r'define NGTCP2_VERSION "([\d.]+)"'),
    "llhttp.h": ("llhttp", "LLHTTP_VERSION_MAJOR LLHTTP_VERSION_MINOR LLHTTP_VERSION_PATCH"),
    "http_parser.h": ("http-parser", "HTTP_PARSER_VERSION_MAJOR HTTP_PARSER_VERSION_MINOR HTTP_PARSER_VERSION_PATCH"),
    "mongoose.h": ("mongoose", r'define MG_VERSION "([\d.]+)"'),
    "civetweb.h": ("civetweb", r'define CIVETWEB_VERSION "([\d.]+)"'),
    "httplib.h": ("cpp-httplib", r'define CPPHTTPLIB_VERSION "([\d.]+)"'),
    "uv/version.h": ("libuv", "UV_VERSION_MAJOR UV_VERSION_MINOR UV_VERSION_PATCH"),
    "enet.h": ("enet", "ENET_VERSION_MAJOR ENET_VERSION_MINOR ENET_VERSION_PATCH"),
    "miniupnpc.h": ("miniupnpc", r'define MINIUPNPC_VERSION "([\d.]+)"'),
    "wslay/wslayver.h": ("wslay", r'define WSLAY_VERSION "([\d.]+)"'),
    "google/protobuf/stubs/common.h": ("protobuf", r"define GOOGLE_PROTOBUF_VERSION (\d+)(\d{3})(\d{3})\b"),
    "zmq.h": ("zeromq", "ZMQ_VERSION_MAJOR ZMQ_VERSION_MINOR ZMQ_VERSION_PATCH"),
    "mosquitto.h": ("mosquitto", "LIBMOSQUITTO_MAJOR LIBMOSQUITTO_MINOR LIBMOSQUITTO_REVISION"),
    "hiredis.h": ("hiredis", "HIREDIS_MAJOR HIREDIS_MINOR HIREDIS_PATCH"),
    "lwip/init.h": ("lwip", "LWIP_VERSION_MAJOR LWIP_VERSION_MINOR LWIP_VERSION_REVISION"),
    "asio/version.hpp": ("asio", r"ASIO_VERSION \d+ // (\d+\.\d+\.\d+)"),
    # Data formats
    "sqlite3.h": ("sqlite3", r'define SQLITE_VERSION "([\d.]+)"'),
    "sqlite3-binding.h": ("sqlite3", r'define SQLITE_VERSION "([\d.]+)"'),
    "expat.h": ("expat", "XML_MAJOR_VERSION XML_MINOR_VERSION XML_MICRO_VERSION"),
    "libxml/xmlversion.h": ("libxml2", r'define LIBXML_DOTTED_VERSION "([\d.]+)"'),
    "libxslt/xsltconfig.h": ("libxslt", r'define LIBXSLT_DOTTED_VERSION "([\d.]+)"'),
    "nlohmann/json.hpp": ("nlohmann-json", "NLOHMANN_JSON_VERSION_MAJOR NLOHMANN_JSON_VERSION_MINOR NLOHMANN_JSON_VERSION_PATCH"),
    "json.hpp": ("nlohmann-json", "NLOHMANN_JSON_VERSION_MAJOR NLOHMANN_JSON_VERSION_MINOR NLOHMANN_JSON_VERSION_PATCH"),
    "nlohmann/detail/abi_macros.hpp": ("nlohmann-json", "NLOHMANN_JSON_VERSION_MAJOR NLOHMANN_JSON_VERSION_MINOR NLOHMANN_JSON_VERSION_PATCH"),
    "json.h": ("nlohmann-json", "NLOHMANN_JSON_VERSION_MAJOR NLOHMANN_JSON_VERSION_MINOR NLOHMANN_JSON_VERSION_PATCH"),
    "rapidjson/rapidjson.h": ("rapidjson", "RAPIDJSON_MAJOR_VERSION RAPIDJSON_MINOR_VERSION RAPIDJSON_PATCH_VERSION"),
    "json/version.h": ("jsoncpp", r'define JSONCPP_VERSION_STRING "([\d.]+)"'),
    "simdjson.h": ("simdjson", r'define SIMDJSON_VERSION "([\d.]+)"'),
    "yyjson.h": ("yyjson", "YYJSON_VERSION_MAJOR YYJSON_VERSION_MINOR YYJSON_VERSION_PATCH"),
    "jansson.h": ("jansson", r'define JANSSON_VERSION "([\d.]+)"'),
    "cJSON.h": ("cjson", "CJSON_VERSION_MAJOR CJSON_VERSION_MINOR CJSON_VERSION_PATCH"),
    "ArduinoJson/version.hpp": ("arduinojson", r'define ARDUINOJSON_VERSION "([\d.]+)"'),
    "pugixml.hpp": ("pugixml", r"pugixml parser - version (\d+\.\d+(?:\.\d+)?)"),
    "tinyxml2.h": ("tinyxml2", "TINYXML2_MAJOR_VERSION TINYXML2_MINOR_VERSION TINYXML2_PATCH_VERSION"),
    "flatbuffers/base.h": ("flatbuffers", "FLATBUFFERS_VERSION_MAJOR FLATBUFFERS_VERSION_MINOR FLATBUFFERS_VERSION_REVISION"),
    "capnp/common.h": ("capnproto", "CAPNP_VERSION_MAJOR CAPNP_VERSION_MINOR CAPNP_VERSION_MICRO"),
    "pb.h": ("nanopb", r'define NANOPB_VERSION "?(?:nanopb-)?([\d.]+)'),
    "cmark_version.h": ("cmark", r'define CMARK_VERSION_STRING "([\d.]+)'),
    "lmdb.h": ("lmdb", "MDB_VERSION_MAJOR MDB_VERSION_MINOR MDB_VERSION_PATCH"),
    "leveldb/db.h": ("leveldb", r"kMajorVersion = (\d+);\s*static const int kMinorVersion = (\d+);"),
    "roaring_version.h": ("croaring", r'define ROARING_VERSION "([\d.]+)"'), "roaring.h": ("croaring", r'define ROARING_VERSION "([\d.]+)"'),
    "fast_float/float_common.h": ("fast_float", "FASTFLOAT_VERSION_MAJOR FASTFLOAT_VERSION_MINOR FASTFLOAT_VERSION_PATCH"),
    "jemalloc/jemalloc.h": ("jemalloc", r'define JEMALLOC_VERSION "([\d.]+)'),
    "rocksdb/version.h": ("rocksdb", "ROCKSDB_MAJOR ROCKSDB_MINOR ROCKSDB_PATCH"),
    "hdr_histogram_version.h": ("hdrhistogram_c", r'define HDR_HISTOGRAM_VERSION "([\d.]+)"'),
    # Text and languages
    "pcre2.h": ("pcre2", "PCRE2_MAJOR PCRE2_MINOR"), "pcre2.h.generic": ("pcre2", "PCRE2_MAJOR PCRE2_MINOR"),
    "pcre.h": ("pcre", "PCRE_MAJOR PCRE_MINOR"), "pcre.h.generic": ("pcre", "PCRE_MAJOR PCRE_MINOR"),
    "unicode/uvernum.h": ("icu", r'define U_ICU_VERSION "([\d.]+)"'),
    "oniguruma.h": ("oniguruma", "ONIGURUMA_VERSION_MAJOR ONIGURUMA_VERSION_MINOR ONIGURUMA_VERSION_TEENY"),
    "timelib.h": ("timelib", r'define TIMELIB_ASCII_VERSION "([\d.]+)"'),
    "mpdecimal.h": ("libmpdec", r'define MPD_VERSION "([\d.]+)"'),
    "utf8proc.h": ("utf8proc", "UTF8PROC_VERSION_MAJOR UTF8PROC_VERSION_MINOR UTF8PROC_VERSION_PATCH"),
    "simdutf.h": ("simdutf", r'define SIMDUTF_VERSION "([\d.]+)"'),
    "ada.h": ("ada-url", r'define ADA_VERSION "([\d.]+)"'),
    "lua.h": ("lua", r'define LUA_RELEASE "Lua (5\.[\d.]+)"|LUA_VERSION_MAJOR LUA_VERSION_MINOR LUA_VERSION_RELEASE|LUA_VERSION_MAJOR_N LUA_VERSION_MINOR_N LUA_VERSION_RELEASE_N'),
    "luajit.h": ("luajit", r'define LUAJIT_VERSION "LuaJIT ([\w.-]+)"'),
    "duktape.h": ("duktape", r"DUK_VERSION (\d)(\d\d)(\d\d)L"),
    "angelscript.h": ("angelscript", r'define ANGELSCRIPT_VERSION_STRING "([\d.]+)'),
    "ffi.h": ("libffi", r"libffi (\d+\.\d+(?:\.\d+)?)"), "ffi.h.in": ("libffi", r"libffi (\d+\.\d+(?:\.\d+)?)"),
    # C++ foundations
    "boost/version.hpp": ("boost", r'define BOOST_LIB_VERSION "(\d+)_(\d+)(?:_(\d+))?"'),
    "Eigen/src/Core/util/Macros.h": ("eigen", "EIGEN_WORLD_VERSION EIGEN_MAJOR_VERSION EIGEN_MINOR_VERSION"),
    "fmt/core.h": ("fmt", r"define FMT_VERSION (\d+)(\d\d)(\d\d)\b"), "fmt/base.h": ("fmt", r"define FMT_VERSION (\d+)(\d\d)(\d\d)\b"),
    "spdlog/version.h": ("spdlog", "SPDLOG_VER_MAJOR SPDLOG_VER_MINOR SPDLOG_VER_PATCH"),
    "absl/base/config.h": ("abseil", "ABSL_LTS_RELEASE_VERSION ABSL_LTS_RELEASE_PATCH_LEVEL"),
    "mimalloc.h": ("mimalloc", r"define MI_MALLOC_VERSION (\d)(\d)(\d)\b"),
    "tbb/version.h": ("onetbb", "TBB_VERSION_MAJOR TBB_VERSION_MINOR TBB_VERSION_PATCH"),
    "loguru.hpp": ("loguru", "LOGURU_VERSION_MAJOR LOGURU_VERSION_MINOR LOGURU_VERSION_PATCH"),
    "SimpleIni.h": ("simpleini", r"<th>Version\s*<td>(\d+\.\d+)"),
    "cxxopts.hpp": ("cxxopts", "CXXOPTS__VERSION_MAJOR CXXOPTS__VERSION_MINOR CXXOPTS__VERSION_PATCH"),
    "CLI/Version.hpp": ("cli11", r'define CLI11_VERSION "([\d.]+)"'),
    # Images, sound, fonts, graphics
    "png.h": ("libpng", r'define PNG_LIBPNG_VER_STRING "([\d.]+)"'),
    "jconfig.h": ("libjpeg-turbo", r"define LIBJPEG_TURBO_VERSION ([\d.]+)"),
    "tiffvers.h": ("libtiff", r"LIBTIFF, Version ([\d.]+)"),
    "gif_lib.h": ("giflib", "GIFLIB_MAJOR GIFLIB_MINOR GIFLIB_RELEASE"),
    "libraw_version.h": ("libraw", "LIBRAW_MAJOR_VERSION LIBRAW_MINOR_VERSION LIBRAW_PATCH_VERSION"),
    "lodepng.h": ("lodepng", r"LodePNG version (\d+)"),
    "freetype/freetype.h": ("freetype", "FREETYPE_MAJOR FREETYPE_MINOR FREETYPE_PATCH"),
    "hb-version.h": ("harfbuzz", r'define HB_VERSION_STRING "([\d.]+)"'),
    "spng.h": ("libspng", "SPNG_VERSION_MAJOR SPNG_VERSION_MINOR SPNG_VERSION_PATCH"),
    "gd.h": ("libgd", "GD_MAJOR_VERSION GD_MINOR_VERSION GD_RELEASE_VERSION"),
    "jasper/jas_version.h": ("jasper", r'define JAS_VERSION "([\d.]+)"'),
    "miniaudio.h": ("miniaudio", "MA_VERSION_MAJOR MA_VERSION_MINOR MA_VERSION_REVISION"),
    "SDL_version.h": ("sdl", "SDL_MAJOR_VERSION SDL_MINOR_VERSION SDL_PATCHLEVEL|SDL_MAJOR_VERSION SDL_MINOR_VERSION SDL_MICRO_VERSION"),
    "GLFW/glfw3.h": ("glfw", "GLFW_VERSION_MAJOR GLFW_VERSION_MINOR GLFW_VERSION_REVISION"),
    "glm/detail/setup.hpp": ("glm", "GLM_VERSION_MAJOR GLM_VERSION_MINOR GLM_VERSION_PATCH GLM_VERSION_REVISION"),
    "imgui.h": ("imgui", r'define IMGUI_VERSION "([\d.]+)'),
    "implot.h": ("implot", r'define IMPLOT_VERSION "([\d.]+)'),
    "raylib.h": ("raylib", r'define RAYLIB_VERSION "([\d.]+)'),
    "glslang/build_info.h": ("glslang", "GLSLANG_VERSION_MAJOR GLSLANG_VERSION_MINOR GLSLANG_VERSION_PATCH"),
    "cgltf.h": ("cgltf", r"Version: ([\d.]+)"),
    # Embedded
    "task.h": ("freertos-kernel", r'define tskKERNEL_VERSION_NUMBER "V([\d.]+)'),
    "lvgl.h": ("lvgl", "LVGL_VERSION_MAJOR LVGL_VERSION_MINOR LVGL_VERSION_PATCH"),
    "lv_version.h": ("lvgl", "LVGL_VERSION_MAJOR LVGL_VERSION_MINOR LVGL_VERSION_PATCH"),
    "tusb_option.h": ("tinyusb", "TUSB_VERSION_MAJOR TUSB_VERSION_MINOR TUSB_VERSION_REVISION"),
}  # fmt: skip
_BY_NAME: dict[str, list[str]] = {}
for _end in _HEADERS:
    _BY_NAME.setdefault(_end.rpartition("/")[2], []).append(_end)
    if _end.endswith(".h") and _end[:-2] + ".hpp" not in _HEADERS:  # as DuckDB renames them
        _BY_NAME.setdefault(_end.rpartition("/")[2] + "pp", []).append(_end)
#: One-file libraries that begin with their name and version.
_BANNERED = re.compile(r"(?:stb_\w+|dr_(?:wav|mp3|flac))\.[ch]")
_BANNER = re.compile(r"\bv(\d+\.\d+(?:\.\d+)?[a-z]?)\b")
#: Licences that have been the same for every release still in use, for copies without their licence file.
_LICENSES = {
    "zlib": "Zlib", "sqlite3": "blessing", "curl": "curl", "lua": "MIT", "expat": "MIT", "bzip2": "bzip2-1.0.6",
    "imgui": "MIT", "nlohmann-json": "MIT", "cjson": "MIT", "luajit": "MIT", "boost": "BSL-1.0", "libffi": "MIT",
    "libuv": "MIT", "http-parser": "MIT", "llhttp": "MIT", "pugixml": "MIT", "tinyxml2": "Zlib", "lz4": "BSD-2-Clause",
    "xxhash": "BSD-2-Clause", "cpp-httplib": "MIT",
}  # fmt: skip

_SKIPPED = re.compile(
    r"(?i)\.(?:git|hg|svn|tox|venv|github|gradle|idea|vscode|build)|node_modules|venv|target|obj|pods|site-packages|docs?|"
    r"documentation|(?:.*[_.-])?tests?(?:data|[_-]?suite)?|tests?[_-].*|__tests__|specs?|e2e|fixtures?|(?:.*[_-])?examples?|samples?|"
    r"demos?|benchmarks?|fuzz(?:ing|ers?)?|testing"
)
_COPIES = re.compile(
    r"(?i)(?:.*[_-])?(?:third[_-]?part(?:y|ies)|3rd[_-]?party?|3p|vendor(?:ed|s)?|deps?|dependencies|extern(?:al|als)?|contrib|"
    r"libs?|libraries|thirdparty.*|bundled|embedded|foreign|submodules?|components|packages|subprojects|ext|jni|cpp|native)"
)
_MAX_DEPTH = 14
_MAX_READ = 400
_CONTROL = "README.chromium moz.yaml METADATA README.md package.json library.properties library.json".split()
#: Folders that hold other people's code only, where a package.json is not one of the project's own.
_FOREIGN = re.compile(r"(?i)third[_-]?party|3rd[_-]?party?|vendor(?:ed|s)?")
_LINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+", re.M)

#: Folders in one of :data:`_FOREIGN` that are for all of the libraries in it.
_OF_ALL = re.compile(
    r"(?i)include|inc|src|sources?|libs?|cmake|patch(?:es)?|build|tools|scripts|bin|headers?|share|common|config|licen[sc]es?|forked|"
    r"win(?:32|64|dows)?|linux|darwin|mac(?:os)?|android|ios|x86(?:_64)?|x64|amd64|unittest|intel|nvidia|amd|apple|qualcomm|google|microsoft|arm(?:64|v\d\w*)?|aarch64|java|js|javascript|css|fonts|python|rust|go"
)
LABEL = "Copied C and C++ libraries"
_FOREIGN_NATIVE = re.compile(r"(?i)deps|extern(?:al|als)?|contrib|dependencies")
#: Folders at the top that hold the project's own libraries and those of others, each of these with its licence.
_LIBRARIES = re.compile(r"(?i)libs?|libraries|middlewares?")
_SOURCES = re.compile(r"(?i)src|sources?|code")
_NUMBER = r"v?(\d+\.\d+(?:\.\d+)*(?:[a-z]|-?(?:rc|beta|alpha)\.?\d*)?)"


def vendored(root: Path) -> Listing | None:
    """The libraries copied into the project at ``root``."""
    found = Listing(LABEL, root)
    itself = _names_of(root)
    submodules = {s.path for s in _submodules(root)}
    native = is_native(root)
    noted: list[tuple[Path, str]] = []
    foreign: list[Path] = []
    whole: set[Path] = set()  # those with a licence of their own, which is that of all in them
    read = 0
    for directory, folders, names in os.walk(root):
        here = Path(directory)
        below = here.relative_to(root)
        folders[:] = sorted(
            f for f in folders if not _SKIPPED.fullmatch(f) and (below / f).as_posix() not in submodules
        ) if len(below.parts) < _MAX_DEPTH else []  # fmt: skip
        if below.parts and (
            _FOREIGN.fullmatch(here.name)
            or native and (_FOREIGN_NATIVE.fullmatch(here.name) or _LIBRARIES.fullmatch(below.parts[0]) and len(below.parts) <= 3
                       or len(below.parts) == 2 and _SOURCES.fullmatch(below.parts[0]) and _LIBRARIES.fullmatch(here.name))
        ) and not whole.intersection((here, *here.parents)):  # fmt: skip
            stated = bool(_FOREIGN.fullmatch(here.name)) and "modules.txt" not in names
            whole.update(here / f for f in folders if _is_c_library(here / f))
            foreign += [here / f for f in folders if here / f in whole or stated and "." not in f and not _OF_ALL.fullmatch(f) and _has_c(here / f)]
        for name in sorted(names):
            control = name in _CONTROL and (name != "README.md" or bool(below.parts and _COPIES.fullmatch(below.parts[-1])))
            if not (control or name in _BY_NAME or _BANNERED.fullmatch(name)) or (here / name).is_symlink():
                continue
            if name.startswith("library."):  # Arduino's and PlatformIO's; the project may be one itself
                control = bool(below.parts) and (name == "library.json" or "library.json" not in names)
            if name == "package.json":
                place = next((i for i, p in enumerate(below.parts) if _FOREIGN.fullmatch(p) or native and p == "deps"), None)
                control = place is not None and 1 <= len(below.parts) - 1 - place <= 2 and below.parts[-1] not in ("tools", "dist", "scripts")
                if not control:
                    continue
            if control:
                noted.append((here / name, name))
                continue
            if (library := _library(here / name, below)) is None:
                continue
            title, version, text = library
            if plain_name(title) in itself or not _is_copy(title, below):
                continue
            read += 1
            component = found.package("generic", title, version, direct=True)
            if component is not None and "sbombox:component:source" not in component.properties:
                component.properties["sbombox:component:source"] = (below / name).as_posix()
                _license(component, here, root, text)
            if read >= _MAX_READ:
                break
    places = {plain_name(c.name): c for c in found.components}
    seen = [str(c.properties.get("sbombox:component:source")) for c in found.components]
    noted.sort(key=lambda n: n[1] == "README.md")  # the least exact last
    for path, kind in noted[:3000]:
        for component in _written_down(found, path, kind, places):
            component.properties.setdefault("sbombox:component:source", path.relative_to(root).as_posix())
            seen.append(path.relative_to(root).as_posix())
            if not component.licenses and kind not in ("README.md", "package.json"):
                component.licenses = license_in(path.parent)
    known = {plain_name(c.name) for c in found.components}
    for folder in foreign[:500]:
        place = folder.relative_to(root).as_posix() + "/"
        name, version = _by_folder(folder)
        if plain_name(name) in known | itself or any(s.startswith(place) for s in seen) or name.lower() in _TOOLS:
            continue
        if _own_version(folder, itself):
            continue
        said = _Notes("", "", "") if version else _notes(folder, name)
        version = version or said.version
        library = public_library(name)
        repository = said.repository or (f"https://github.com/{library[0]}" if library else "")
        if repository and said.commit:
            component = found.repository(repository, said.commit, name=name, version=version, direct=True)
        else:
            component = found.package("generic", name, version or said.commit or None, wanted=None if version or said.commit else "*",
                                      direct=True, source=said.repository or None)  # fmt: skip
        if component is not None:
            component.cpe = component.cpe or known_cpe(name, component.version)
            component.licenses = component.licenses or license_in(folder)
            component.properties.setdefault("sbombox:component:source", place)
    return found.finish() if found.components else None


def plain_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower().removeprefix("lib"))


def _names_of(root: Path) -> set[str]:
    """What the project itself may be called, so that zlib's own repository does not list zlib."""
    names = {root.resolve().name, *root.resolve().name.split("_")}
    config = _read_text(root / ".git" / "config", MAX_MANIFEST_BYTES) or ""
    names |= {m.removesuffix(".git") for m in re.findall(r"^\s*url\s*=\s*\S*?[/:]([\w.-]+?)/?\s*$", config, re.M)}
    names |= set(re.findall(r"^\s*project\s*\(\s*\"?([\w.-]+)", _read_text(root / "CMakeLists.txt", MAX_MANIFEST_BYTES) or "", re.I | re.M))
    names |= set(re.findall(r"\bAC_INIT\s*\(\s*\[?([\w.-]+)", _read_text(root / "configure.ac", MAX_MANIFEST_BYTES) or ""))
    return {plain_name(n) for n in names}


def _is_copy(title: str, below: Path) -> bool:
    """Whether the folder is of code from elsewhere: named as such, or after the library."""
    wanted = plain_name(title)
    for i, part in enumerate(below.parts):
        if _COPIES.fullmatch(part):
            return True
        ending = i == len(below.parts) - 1  # include/curl/curlver.h is how curl's own repository looks
        if plain_name(part).startswith(wanted) and not (ending and i and below.parts[i - 1] in ("include", "src", "source")):
            return True
    return title in ("sqlite3", "miniz", "nlohmann-json", "cjson", "mongoose", "cpp-httplib", "pugixml", "tinyxml2", "simdjson",
                     "simdutf", "miniaudio", "lodepng", "imgui", "http-parser", "llhttp", "yyjson") or title.startswith(("stb_", "dr_"))  # fmt: skip


def _library(path: Path, below: Path) -> tuple[str, str, str] | None:
    place = (Path(*below.parts[-4:]) / path.name).as_posix()
    text = ""
    for end in _BY_NAME.get(path.name, ()):
        here = place.removesuffix("pp") if end.endswith(".h") else place
        if here != end and not here.endswith("/" + end):
            continue
        title, where = _HEADERS[end]
        text = text or _header(path)
        if version := _version(text, where):
            if title == "lua" and (path.with_name("luajit.h")).exists():
                return None
            if title == "sdl":
                title = {"1": "sdl", "2": "sdl2"}.get(version[0], "sdl3")
            if title == "ada-url" and "ada" not in place.split("/")[-2:-1] and "ADA_IDNA" not in text:
                return None
            return title, version, text
    if _BANNERED.fullmatch(path.name):
        text = _header(path)
        if m := _BANNER.search(text[:400]):
            return path.name.rpartition(".")[0], m[1], text
    return None


def _header(path: Path) -> str:
    """The header with one space between the words of its macros."""
    try:
        with path.open("rb") as file:
            text = file.read(1_500_000).decode(errors="replace")
    except OSError:
        return ""
    return re.sub(r"[ \t]+", " ", _LINE.sub("#define ", text))


def _version(text: str, where: str) -> str | None:
    for way in re.split(r"\|(?=[A-Z]+_[A-Z_]+ )", where):
        if re.fullmatch(r"[A-Za-z_\d]+(?: [A-Za-z_\d]+)+", way):
            numbers = [m[1] if (m := re.search(rf"define {name} \(?\"?(\d+)", text)) else None for name in way.split()]
            if None not in numbers:
                return ".".join(str(n) for n in numbers)
        elif m := re.search(way, text):
            given = [g for g in m.groups() if g is not None]
            if len(given) == 1:
                return given[0]
            if "BOOST" in way and len(given) == 2:
                given.append("0")
            return ".".join(str(int(g)) for g in given)
    if where.startswith("BROTLI") and (m := re.search(r"define BROTLI_VERSION 0x([\da-fA-F]+)", text)):
        number = int(m[1], 16)
        return f"{number >> 24}.{number >> 12 & 0xFFF}.{number & 0xFFF}"
    return None


def _is_c_library(folder: Path) -> bool:
    """A folder with a licence of its own and C or C++ in it, or one level below."""
    try:
        names = [e.name for e in os.scandir(folder)]
        if folder.is_symlink() or not any(LICENSE_FILE.fullmatch(n) for n in names) or {"go.mod", "Cargo.toml", "setup.py", "pyproject.toml"} & set(names):
            return False
        below = [e.name for n in names[:200] if n.lower() in ("include", "src", "source", "lib", folder.name.lower()) and (folder / n).is_dir()
                 for e in os.scandir(folder / n)]  # fmt: skip
    except OSError:
        return False
    return any(n.endswith((".h", ".hpp", ".c", ".cc", ".cpp", ".cxx", ".hh")) for n in names + below)


def _has_c(folder: Path) -> bool:
    """Whether there is C or C++ in ``folder``, down to where a library most often has its headers."""
    if folder.is_symlink() or any((folder / n).exists() for n in ("go.mod", "Cargo.toml", "setup.py", "pyproject.toml", "package.json", "composer.json")):
        return False
    for directory, folders, names in os.walk(folder):
        if any(n.endswith((".h", ".hpp", ".c", ".cc", ".cpp", ".cxx", ".hh")) for n in names):
            return True
        if len(Path(directory).relative_to(folder).parts) >= 3:
            folders.clear()
    return False


def _by_folder(folder: Path) -> tuple[str, str | None]:
    """The name of a library's folder, and the version its build files or its name give."""
    m = re.fullmatch(rf"(.+?)[-_]{_NUMBER}", folder.name)
    name = m[1] if m else folder.name
    upper = re.escape(re.sub(r"\W", "_", name))
    for file, ways in (
        ("configure.ac", (rf"\bAC_INIT\s*\(\s*\[?[^,\]]+\]?\s*,\s*\[?{_NUMBER}\]?\s*[,)]",)),
        ("configure.in", (rf"\bAC_INIT\s*\(\s*\[?[^,\]]+\]?\s*,\s*\[?{_NUMBER}\]?\s*[,)]",)),
        ("CMakeLists.txt", (rf"\bproject\s*\([^)]*?\bVERSION\s+\"?{_NUMBER}", rf"\bset\s*\(\s*(?:(?:lib)?{upper}_)?VERSION\s+\"?{_NUMBER}")),
        ("meson.build", (rf"\bproject\s*\([^)]*?\bversion\s*:\s*'{_NUMBER}'",)),
        ("VERSION", (rf"\A\s*{_NUMBER}(?=[\s-]|\Z)",)), ("VERSION.txt", (rf"\A\s*{_NUMBER}\s*$",)), ("version.txt", (rf"\A\s*{_NUMBER}\s*$",)),
    ):  # fmt: skip
        if (folder / file).is_file():
            text = re.sub(r"^\s*(?:#|dnl\b)[^\n]*", "", _read_text(folder / file, MAX_MANIFEST_BYTES) or "", flags=re.M)
            for way in ways:
                if found := re.search(way, text, re.I):
                    return name, found[1]
    return name, m[2] if m else None


@dataclass(frozen=True)
class _Notes:
    """What the files in a library's folder say of where it is from."""

    version: str | None
    commit: str
    repository: str


_NOTE = re.compile(r"(?i)(?:.*readme.*|version.*|announce.*|news.*|change(?:s|log).*|.*info\.txt|upstream.*|meta(?:data)?(?:-.*)?|.*\.opam|release.*)")
_LOG = re.compile(r"(?i)announce.*|news.*|change(?:s|log).*|release.*")


def _notes(folder: Path, name: str) -> _Notes:
    """A macro in a header, a line in its README or the newest entry of its list of changes, and the commit it was taken at."""
    version, commit, repository = _macro(folder, name), "", ""
    title = r"[-_ ]?".join(re.escape(w) for w in re.split(r"[-_ ]", re.sub(r"(?i)^lib|\d+$", "", name)) if w)
    try:
        files = sorted((e for e in os.scandir(folder) if e.is_file() and _NOTE.fullmatch(e.name)), key=lambda e: (bool(_LOG.fullmatch(e.name)), e.name))
    except OSError:
        files = []
    for entry in files[:12]:
        text = (_read_text(Path(entry.path), 4_000_000) or "")[:200_000]
        # Of a repository only what is said to be the source: a README links to many.
        source = re.search(r"(?i)(?:source|upstream|url|taken|download|copied|imported|vendored?|available at|original)[^\n]{0,60}?\s*\n?[^\n]{0,60}?"
                           r"(https?://(?:github|gitlab)\.com/[\w.-]+/[\w.-]+?)(?=[/)\s>\]`#]|\.git|\.?$)(?!/\S*(?:issues|pull|merge_requests)/)", text, re.M) or re.search(
                           r"(https?://github\.com/[\w.-]+/[\w.-]+)/(?:commit|tree)/[0-9a-f]{40}", text)  # fmt: skip
        repository = repository or (source[1].rstrip(".") if source else "")
        if not _LOG.fullmatch(entry.name):
            taken = re.search(r"(?i)\bcommit\W{0,8}(?:hash|id|sha)?\W{0,8}([0-9a-f]{40})\b|/(?:commit|tree)/([0-9a-f]{40})\b", text)
            commit = commit or (taken[1] or taken[2] if taken else "")
            stated = (
                re.search(rf"(?im)^\W{{0,6}}(?:upstream |current |library )?(?:version|tag)\W{{0,6}}\s*{_NUMBER}(?!\S*[,/]| or | and up)(?=[\s*`()]|$)", text)
                or re.search(rf"(?i)\btag:\s*{_NUMBER}", text)
                or title and re.search(rf"(?i)\b(?:lib)?{title}(?:[-_]c)?(?: version)?[ -]{_NUMBER}(?=[\s\])]|$)(?! or | and |\+)", text[:3000])
            )
            said = set(re.findall(rf"(?im)^\W{{0,6}}version\W{{0,3}}{_NUMBER}[ \t]*$", text))
            if len(said) > 1:  # a list of changes in it
                version = version or max(said, key=_order)
                continue
        else:
            stated = title and re.search(rf"(?i)\b(?:lib)?{title}[ -]v?{_NUMBER}\b", text) or re.search(
                rf"(?im)^\W{{0,4}}(?:[\w-]+ )?(?:release|version|v)?\W{{0,3}}{_NUMBER}(?=[\s:)\]]|$)", text[:6000])  # fmt: skip
        version = version or (stated[1] if stated else None)
    return _Notes(version, commit, repository)


def _own_version(folder: Path, itself: set[str]) -> bool:
    """Whether a folder is a part of the project that has a build of its own: ``project(utf8_range VERSION ${protobuf_VERSION})``."""
    text = _read_text(folder / "CMakeLists.txt", MAX_MANIFEST_BYTES) or ""
    return any(plain_name(m) in itself for m in re.findall(r"\bVERSION\s+\"?\$\{(\w+?)_VERSION\}", text))


def _macro(folder: Path, name: str) -> str | None:
    """The version in a macro named after the library, or in the only full set of numbers there is."""
    headers: list[Path] = []
    for place in dict.fromkeys((folder, folder / "include", folder / "src", folder / name, folder / "include" / name, *sorted(p for p in folder.glob("*") if p.is_dir())[:12],
                                 *sorted(folder.glob("include/*"))[:6], *sorted(folder.glob("*/include/*"))[:6])):  # fmt: skip
        if place.is_dir() and not _SKIPPED.fullmatch(place.name):
            headers += [p for p in sorted(place.glob("*.h*")) + sorted(place.glob("*.c")) + sorted(place.glob("META*")) + sorted(place.glob("*.opam")) if p.is_file()]
    wanted = plain_name(name)
    sets: set[str] = set()
    package = None
    dated: set[str] = set()
    for path in dict.fromkeys(headers[:150]):
        text = _header(path)
        if path.suffix in (".opam", "") and (m := re.search(rf'(?m)^version\s*[:=]\s*"{_NUMBER}"', text)):
            return m[1]
        # What the vendoring of R's cpp11 writes, a constant of C++, or what made the file.
        if m := re.search(rf"(?mi)^\W*(?:{re.escape(name)} version: |loader generated by {re.escape(name)} |constexpr [\w: ]+\b{re.escape(name)}_VERSION = \"){_NUMBER}", text[:20_000]):
            return m[1]
        for macro, value in re.findall(r'define (\w*?)_?VERSION(?:_?STR(?:ING)?|_TEXT)?(?:_LONG)? "[vV]?(\d+(?:(?:\.|, )\d+)+[\w.-]*)', text):
            short, value = plain_name(macro), value.replace(", ", ".")
            if short in ("package", "") and "config" in path.name:
                package = package or value
            elif short and (short in wanted or wanted in short or _initials(name).startswith(short)):
                return value
        for prefix in dict.fromkeys(re.findall(r"define (\w+?)_?VER(?:SION)?_MAJOR \(?\d+", text)):
            numbers = [re.search(rf"define {prefix}_?VER(?:SION)?_(?:{part}) \(?(\d+)", text) for part in ("MAJOR", "MINOR", "PATCH|MICRO|REVISION|BUILD|TINY")]
            if all(numbers):
                value, short = ".".join(m[1] for m in numbers if m), plain_name(prefix)
                if short in wanted or wanted in short or _initials(name).startswith(short):
                    return value
                if path.parent in (folder, folder / "include"):
                    sets.add(value)
        if m := re.search(rf"(?mi)^[\W_]*@?version:?\s+{_NUMBER}\s*$", text[:3000]):
            dated.add(m[1])
        if wanted.startswith("treesitter") and path.name == "parser.c":  # a grammar has its version at the very end
            m = re.search(r"\.major_version = (\d+),\s*\.minor_version = (\d+),\s*\.patch_version = (\d+)", _tail(path))
            if m:
                return ".".join(m.groups())
    return package or next((s.pop() for s in (sets, dated) if len(s) == 1), None)


def _tail(path: Path) -> str:
    with path.open("rb") as file:
        file.seek(max(0, path.stat().st_size - 3000))
        return file.read().decode(errors="replace")


def _initials(name: str) -> str:
    """How a library may shorten its name in its macros: ``ptw32`` for w32-pthreads is beyond it, ``ao`` for atomic_ops is not."""
    return "".join(w[0] for w in re.split(r"[-_ ]", name.lower().removeprefix("lib")) if w)


def _license(component: Component, here: Path, root: Path, text: str) -> None:
    """The licence file beside the header or above it, the text in the header, or the one the library always had."""
    from sbombox_core.generate.complete import _license_choices

    folder = here
    for _ in range(5):
        if folder == root or _COPIES.fullmatch(folder.name) and folder.name.lower() not in ("lib", "libs", "ext", "native", "cpp"):
            break
        if licenses := license_in(folder):
            component.licenses = licenses
            return
        folder = folder.parent
    name = license_of_text(text[:6000]) or license_of_text(text[-4000:]) or _LICENSES.get(component.name)
    if name:
        component.licenses = _license_choices([name])


# ------------------------------------------------------------------ what a project wrote down


def _written_down(found: Listing, path: Path, kind: str, known: dict[str, Component]) -> Iterator[Component]:
    if kind.startswith("library."):
        if component := _arduino(found, path, text=_text(path)):
            yield component
        return
    if kind == "package.json":
        given = _dict(_json(path))
        name, version = _str(given.get("name")), _str(given.get("version"))
        if name and version and given.get("private") is not True and re.match(r"\d", version) and version != "0.0.0":
            licence = given.get("license")
            component = found.package("npm", name, version, licenses=[licence] if isinstance(licence, str) else None, direct=True)
            if component is not None:
                yield component
        return
    text = _text(path)
    entries: list[dict[str, str]] = []
    if kind == "README.chromium":
        for part in re.split(r"^-{3,} *DEPENDENCY DIVIDER *-{3,}\s*$", text, flags=re.M):
            given = {k.lower(): v.strip() for k, v in re.findall(r"^([A-Z][A-Za-z ]+?):[ \t]*([^\n]+)$", part, re.M)}
            if given.get("name") and given.get("shipped", "yes").lower() != "no":
                entries.append({"name": given.get("short name") or given["name"], "url": given.get("url", ""),
                                "version": given.get("version", ""), "revision": given.get("revision", ""),
                                "license": given.get("license", ""), "cpe": given.get("cpeprefix", "")})  # fmt: skip
    elif kind == "moz.yaml":
        origin = _dict(_yaml(path).get("origin"))
        release = re.match(r"\S*?v?(\d+(?:[._]\d+)+\S*)", str(origin.get("release") or ""))
        entries.append({"name": str(origin.get("name") or ""), "url": str(origin.get("url") or ""), "version": release[1] if release else "",
                        "revision": str(origin.get("revision") or ""), "license": str(origin.get("license") or ""), "cpe": ""})  # fmt: skip
    elif kind == "METADATA" and re.search(r"^\s*third_party\s*\{", text, re.M):
        given = {k: v for k, v in reversed(re.findall(r'\b(name|value|version)\s*:\s*"([^"]*)"', text))}
        entries.append({"name": given.get("name") or path.parent.name, "url": given.get("value", ""), "version": given.get("version", ""),
                        "revision": "", "license": "", "cpe": ""})  # fmt: skip
    elif kind == "README.md":
        for title, body in re.findall(r"^#{2,4} +`?([\w./+-]+)`?[ \t]*\n(.*?)(?=^#{1,4} |\Z)", text, re.M | re.S):
            url = re.search(r"^[-* ]*\**(?:Upstream|Source|URL|Repository|Homepage|Origin)\**\s*:\s*<?(https?://[^\s>)]+)", body, re.M | re.I)
            version = re.search(r"^[-* ]*\**Version\**\s*:\s*([^\n]+)", body, re.M | re.I)
            if url and version:
                commit = re.search(r"\b[0-9a-f]{40}\b", version[1])
                number = re.match(r"v?(\d[\w.+-]*)", version[1])
                licence = re.search(r"^[-* ]*\**Licen[sc]e\**\s*:\s*([^\n]+)", body, re.M | re.I)
                entries.append({"name": title, "url": url[1], "version": number[1] if number else "", "revision": commit[0] if commit else "",
                                "license": licence[1].strip() if licence else "", "cpe": ""})  # fmt: skip
    for entry in entries:
        yield from _entry(found, entry, known)


def _arduino(found: Listing, path: Path, text: str) -> Component | None:
    """A library of Arduino or PlatformIO, by the file that describes it."""
    if path.name == "library.json":
        data = _dict(_json(path))
        name, version, licence = _str(data.get("name")), _str(data.get("version")), _str(data.get("license"))
        url = _str(_dict(data.get("repository")).get("url")) or _str(data.get("homepage")) or ""
    else:
        given = dict(re.findall(r"^\s*(\w+)\s*=\s*(.*?)\s*$", text, re.M))
        name, version, licence, url = given.get("name"), given.get("version"), given.get("license"), given.get("url") or ""
    if not name or not version or not re.match(r"\d", version) or not (path.parent / "src").is_dir() and not any(path.parent.glob("*.[hc]*")):
        return None
    licences = [licence] if licence else None
    if re.match(r"https?://github\.com/[\w.-]+/[\w.-]+/?$", url):
        return found.repository(url, version, name=name, licenses=licences, direct=True)
    return found.package("generic", name, version, licenses=licences, direct=True, source=url if url.startswith("http") else None)


def _entry(found: Listing, entry: dict[str, str], known: dict[str, Component]) -> Iterator[Component]:
    from sbombox_core.generate.complete import _license_choices

    name, version, revision = entry["name"].strip()[:100], entry["version"].removeprefix("v"), entry["revision"]
    if not name:
        return
    if re.fullmatch(r"[0-9a-f]{40}", version):
        version, revision = "", version
    if not re.match(r"\d", version) or version == "0" or version.lower() in ("n/a", "unknown"):
        version = ""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        revision = ""
    licence = [entry["license"]] if entry["license"] and len(entry["license"]) < 80 else []
    if name.lower() in _TOOLS or not (version or revision):  # what is not known is of no use here
        return
    same = known.get(plain_name(name)) or known.get(plain_name(entry["url"].rstrip("/").rpartition("/")[2].removesuffix(".git")))
    if same is not None:  # its own header has said which version it is
        if licence and not same.licenses:
            same.licenses = _license_choices(licence)
        return
    url = entry["url"].split()[0].rstrip(",") if entry["url"].strip() else ""
    is_repository = bool(re.match(r"https?://(?:www\.)?(?:github|gitlab|bitbucket|chromium\.googlesource)\.[\w.]+/[\w./-]+$", url.rstrip("/")))
    if is_repository and revision:
        component = found.repository(url, revision, name=name, version=version or None, licenses=licence, direct=True)
    else:
        slug = re.sub(r"[^\w.+-]+", "-", name).strip("-").lower()
        component = found.package("generic", slug, version or revision, licenses=licence, direct=True, source=url or None)
    if component is None:
        return
    prefix = re.match(r"cpe:/a:([^:]+):([^:]+)", entry["cpe"])
    if prefix and version:
        component.cpe = f"cpe:2.3:a:{prefix[1]}:{prefix[2]}:{version}:*:*:*:*:*:*:*"
    component.cpe = component.cpe or known_cpe(name, version)
    yield component
