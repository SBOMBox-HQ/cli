"""The CPE names and repositories of well-known C and C++ libraries.

Vulnerabilities of C and C++ libraries are published under a CPE, not under a
package name, so without one they are never found. Only names that are certain
are here: a guess would report another product's vulnerabilities.
"""

from __future__ import annotations

import re

__all__ = ["cpe_product", "known_cpe", "known_product", "known_repositories"]

#: Library (vcpkg port, Conan recipe or repository name) -> CPE vendor and product.
_CPES = {
    "boost": "boost:boost", "botan": "botan_project:botan", "brotli": "google:brotli", "bzip2": "bzip:bzip2",
    "c-ares": "c-ares:c-ares", "cairo": "cairographics:cairo", "capnproto": "capnproto:capnproto", "curl": "haxx:curl",
    "expat": "libexpat_project:libexpat", "ffmpeg": "ffmpeg:ffmpeg", "flac": "flac_project:flac",
    "flatbuffers": "google:flatbuffers", "freetype": "freetype:freetype", "gdal": "osgeo:gdal",
    "giflib": "giflib_project:giflib", "glib": "gnome:glib", "gnutls": "gnu:gnutls", "grpc": "grpc:grpc",
    "harfbuzz": "harfbuzz_project:harfbuzz", "hdf5": "hdfgroup:hdf5", "hiredis": "redis:hiredis",
    "icu": "icu-project:international_components_for_unicode", "imagemagick": "imagemagick:imagemagick",
    "libarchive": "libarchive:libarchive", "libcurl": "haxx:curl", "libevent": "libevent_project:libevent",
    "libexpat": "libexpat_project:libexpat", "libgit2": "libgit2:libgit2", "libgnutls": "gnu:gnutls",
    "libjpeg-turbo": "libjpeg-turbo:libjpeg-turbo", "liblzma": "tukaani:xz", "libmicrohttpd": "gnu:libmicrohttpd",
    "libpng": "libpng:libpng", "libpq": "postgresql:postgresql", "libraw": "libraw:libraw",
    "libsndfile": "libsndfile_project:libsndfile", "libssh": "libssh:libssh", "libssh2": "libssh2:libssh2",
    "libtiff": "libtiff:libtiff", "libuv": "libuv:libuv", "libvpx": "webmproject:libvpx",
    "libwebp": "webmproject:libwebp", "libwebsockets": "libwebsockets:libwebsockets", "libxml2": "xmlsoft:libxml2",
    "libxslt": "xmlsoft:libxslt", "libyaml": "pyyaml:libyaml", "libzip": "libzip:libzip", "lua": "lua:lua",
    "lz4": "lz4_project:lz4", "mbedtls": "arm:mbed_tls", "mosquitto": "eclipse:mosquitto",
    "nghttp2": "nghttp2:nghttp2", "nss": "mozilla:nss", "opencv": "opencv:opencv", "opencv4": "opencv:opencv",
    "openexr": "openexr:openexr", "openjpeg": "uclouvain:openjpeg", "openssl": "openssl:openssl", "pcre": "pcre:pcre",
    "pcre2": "pcre:pcre2", "poco": "pocoproject:poco", "protobuf": "google:protobuf", "qtbase": "qt:qt",
    "rapidjson": "tencent:rapidjson", "sdl2": "libsdl:simple_directmedia_layer", "snappy": "google:snappy",
    "sqlite3": "sqlite:sqlite", "tiff": "libtiff:libtiff", "wolfssl": "wolfssl:wolfssl", "xz": "tukaani:xz",
    "yaml-cpp": "yaml-cpp_project:yaml-cpp", "zlib": "zlib:zlib", "zstd": "facebook:zstandard",
    "cjson": "davegamble:cjson", "civetweb": "civetweb_project:civetweb", "cpp-httplib": "yhirose:cpp-httplib", "fmt": "fmt:fmt",
    "jansson": "jansson_project:jansson", "libffi": "libffi_project:libffi", "libvorbis": "xiph.org:libvorbis",
    "libzmq": "zeromq:libzmq", "llhttp": "llhttp:llhttp", "lodepng": "lodev:lodepng", "luajit": "luajit:luajit",
    "lwip": "lwip_project:lwip", "miniupnpc": "miniupnp_project:miniupnpc", "miniz": "miniz_project:miniz", "mongoose": "cesanta:mongoose",
    "nanopb": "nanopb_project:nanopb", "sdl": "libsdl:simple_directmedia_layer", "sdl3": "libsdl:simple_directmedia_layer",
    "sqlite": "sqlite:sqlite", "stb_image": "nothings:stb_image.h", "stb_truetype": "nothings:stb_truetype.h",
    "stb_vorbis": "nothings:stb_vorbis.c", "tinyxml2": "tinyxml2_project:tinyxml2", "yyjson": "ibireme:yyjson", "zeromq": "zeromq:libzmq",
    "cyrus-sasl": "cyrusimap:cyrus-sasl", "dbus": "freedesktop:dbus", "elfutils": "elfutils_project:elfutils",
    "fontconfig": "fontconfig_project:fontconfig", "glib2": "gnome:glib", "gmp": "gmplib:gmp",
    "jasper": "jasper_project:jasper", "libcap": "libcap_project:libcap", "libde265": "struktur:libde265",
    "libgcrypt": "gnupg:libgcrypt", "libgd": "libgd:libgd", "libgmp": "gmplib:gmp", "libheif": "struktur:libheif",
    "libicu": "icu-project:international_components_for_unicode", "libidn2": "gnu:libidn2", "libksba": "gnupg:libksba",
    "libmad": "underbit:libmad", "libpcap": "tcpdump:libpcap", "libtasn1": "gnu:libtasn1", "libusb": "libusb:libusb",
    "libx11": "x.org:libx11", "mesa": "mesa3d:mesa", "nettle": "nettle_project:nettle",
    "oniguruma": "oniguruma_project:oniguruma", "openldap": "openldap:openldap", "p11-kit": "p11-kit_project:p11-kit",
    "pango": "gnome:pango", "poppler": "freedesktop:poppler", "tinyexr": "tinyexr_project:tinyexr",
    "wayland": "wayland:wayland",
}  # fmt: skip

#: Program, as distributions and version managers name it -> the same. Many are ordinary words, so they count
#: only where a file is known to name programs: see ``programs`` of :func:`known_cpe`.
_PROGRAMS = {
    "apache": "apache:http_server", "apache2": "apache:http_server", "asterisk": "digium:asterisk", "avahi": "avahi:avahi",
    "bash": "gnu:bash", "bind": "isc:bind", "binutils": "gnu:binutils", "bluez": "bluez:bluez", "busybox": "busybox:busybox",
    "chrony": "tuxfamily:chrony", "consul": "hashicorp:consul", "containerd": "linuxfoundation:containerd",
    "coreutils": "gnu:coreutils", "coturn": "coturn_project:coturn", "cups": "openprinting:cups", "deno": "deno:deno",
    "dnsmasq": "thekelleys:dnsmasq", "dovecot": "dovecot:dovecot", "dropbear": "dropbear_ssh_project:dropbear_ssh",
    "elasticsearch": "elastic:elasticsearch", "exiftool": "exiftool_project:exiftool", "freeradius": "freeradius:freeradius",
    "frr": "frrouting:frrouting", "gcc": "gnu:gcc", "ghostscript": "artifex:ghostscript", "git": "git-scm:git",
    "glibc": "gnu:glibc", "gnupg": "gnupg:gnupg", "gnupg2": "gnupg:gnupg", "go": "golang:go", "golang": "golang:go",
    "gradle": "gradle:gradle", "grafana": "grafana:grafana", "graphicsmagick": "graphicsmagick:graphicsmagick",
    "grub": "gnu:grub2", "grub2": "gnu:grub2", "gzip": "gnu:gzip", "haproxy": "haproxy:haproxy", "helm": "helm:helm",
    "hostapd": "w1.fi:hostapd", "httpd": "apache:http_server", "iptables": "netfilter:iptables",
    "kamailio": "kamailio:kamailio", "krb5": "mit:kerberos_5", "kubectl": "kubernetes:kubernetes",
    "libreswan": "libreswan:libreswan", "lighttpd": "lighttpd:lighttpd", "logrotate": "logrotate_project:logrotate",
    "mariadb": "mariadb:mariadb", "memcached": "memcached:memcached", "minidlna": "readymedia_project:readymedia",
    "musl": "musl-libc:musl", "mysql": "oracle:mysql", "net-snmp": "net-snmp:net-snmp", "nginx": "f5:nginx",
    "nmap": "nmap:nmap", "node": "nodejs:node.js", "nodejs": "nodejs:node.js", "ntp": "ntp:ntp", "openssh": "openbsd:openssh",
    "openvpn": "openvpn:openvpn", "perl": "perl:perl", "pgbouncer": "pgbouncer:pgbouncer", "php": "php:php", "php8": "php:php",
    "podman": "podman_project:podman", "postfix": "postfix:postfix", "postgres": "postgresql:postgresql",
    "postgresql": "postgresql:postgresql", "ppp": "point-to-point_protocol_project:point-to-point_protocol",
    "privoxy": "privoxy:privoxy", "prometheus": "prometheus:prometheus", "python": "python:python", "python3": "python:python",
    "qemu": "qemu:qemu", "rabbitmq": "vmware:rabbitmq", "rabbitmq-server": "vmware:rabbitmq", "redis": "redis:redis",
    "rsync": "samba:rsync", "ruby": "ruby-lang:ruby", "runc": "linuxfoundation:runc", "rust": "rust-lang:rust",
    "samba": "samba:samba", "socat": "dest-unreach:socat", "squid": "squid-cache:squid", "strongswan": "strongswan:strongswan",
    "stunnel": "stunnel:stunnel", "sudo": "sudo_project:sudo", "systemd": "systemd_project:systemd", "tar": "gnu:tar",
    "tcpdump": "tcpdump:tcpdump", "tmux": "tmux_project:tmux", "tor": "torproject:tor",
    "transmission": "transmissionbt:transmission", "u-boot": "denx:u-boot", "uboot": "denx:u-boot",
    "unbound": "nlnetlabs:unbound", "util-linux": "kernel:util-linux", "valkey": "lfprojects:valkey",
    "vault": "hashicorp:vault", "vim": "vim:vim", "wget": "gnu:wget", "wpa-supplicant": "w1.fi:wpa_supplicant",
    "wpa_supplicant": "w1.fi:wpa_supplicant", "xserver": "x.org:x_server", "zabbix": "zabbix:zabbix",
}  # fmt: skip

#: Library -> the repositories its advisories name, for the ones whose own address is not among them.
#: After ``#``: what its release tags start with, when the version alone does not find the tag.
_REPOSITORIES = {
    "botan": "github.com/randombit/botan", "cairo": "gitlab.freedesktop.org/cairo/cairo",
    "curl": "github.com/curl/curl", "dbus": "gitlab.freedesktop.org/dbus/dbus",
    "expat": "github.com/libexpat/libexpat", "ffmpeg": "github.com/ffmpeg/ffmpeg git.ffmpeg.org/ffmpeg.git",
    "fontconfig": "gitlab.freedesktop.org/fontconfig/fontconfig", "freetype": "github.com/freetype/freetype",
    "glib": "gitlab.gnome.org/gnome/glib github.com/gnome/glib", "gnutls": "gitlab.com/gnutls/gnutls",
    "harfbuzz": "github.com/harfbuzz/harfbuzz", "icu": "github.com/unicode-org/icu",
    "imagemagick": "github.com/imagemagick/imagemagick", "libarchive": "github.com/libarchive/libarchive",
    "libcurl": "github.com/curl/curl", "libexpat": "github.com/libexpat/libexpat",
    "libgnutls": "gitlab.com/gnutls/gnutls", "libjpeg-turbo": "github.com/libjpeg-turbo/libjpeg-turbo",
    "liblzma": "github.com/tukaani-project/xz", "libpng": "github.com/pnggroup/libpng",
    "libssh": "gitlab.com/libssh/libssh-mirror", "libtiff": "gitlab.com/libtiff/libtiff",
    "libuv": "github.com/libuv/libuv", "libvpx": "github.com/webmproject/libvpx",
    "libxkbcommon": "github.com/xkbcommon/libxkbcommon",
    "libxml2": "github.com/gnome/libxml2 gitlab.gnome.org/gnome/libxml2",
    "libxslt": "gitlab.gnome.org/gnome/libxslt", "lua": "github.com/lua/lua", "mbedtls": "github.com/mbed-tls/mbedtls github.com/Mbed-TLS/mbedtls",
    "mosquitto": "github.com/eclipse-mosquitto/mosquitto", "ncurses": "github.com/mirror/ncurses",
    "opencv": "github.com/opencv/opencv", "opencv4": "github.com/opencv/opencv", "openssl": "github.com/openssl/openssl",
    "pcre2": "github.com/pcre2project/pcre2#pcre2- github.com/PCRE2Project/pcre2#pcre2-", "sdl2": "github.com/libsdl-org/sdl",
    "sqlite3": "github.com/sqlite/sqlite", "tiff": "gitlab.com/libtiff/libtiff",
    "wayland": "gitlab.freedesktop.org/wayland/wayland", "xz": "github.com/tukaani-project/xz",
    "zlib": "github.com/madler/zlib", "zstd": "github.com/meta/zstd github.com/facebook/zstd",
    "brotli": "github.com/google/brotli", "boost": "github.com/boostorg/boost", "c-ares": "github.com/c-ares/c-ares",
    "capnproto": "github.com/capnproto/capnproto", "cjson": "github.com/davegamble/cjson", "civetweb": "github.com/civetweb/civetweb",
    "cpp-httplib": "github.com/yhirose/cpp-httplib", "fmt": "github.com/fmtlib/fmt", "freertos-kernel": "github.com/freertos/freertos-kernel",
    "hiredis": "github.com/redis/hiredis", "http-parser": "github.com/nodejs/http-parser", "imgui": "github.com/ocornut/imgui",
    "jansson": "github.com/akheron/jansson", "jsoncpp": "github.com/open-source-parsers/jsoncpp", "leveldb": "github.com/google/leveldb",
    "libffi": "github.com/libffi/libffi", "libraw": "github.com/libraw/libraw", "libsodium": "github.com/jedisct1/libsodium",
    "libssh2": "github.com/libssh2/libssh2", "llhttp": "github.com/nodejs/llhttp", "luajit": "github.com/luajit/luajit",
    "lvgl": "github.com/lvgl/lvgl", "lz4": "github.com/lz4/lz4", "miniupnpc": "github.com/miniupnp/miniupnp", "miniz": "github.com/richgel999/miniz",
    "mongoose": "github.com/cesanta/mongoose", "nanopb": "github.com/nanopb/nanopb", "nghttp2": "github.com/nghttp2/nghttp2",
    "nlohmann-json": "github.com/nlohmann/json", "pugixml": "github.com/zeux/pugixml", "rapidjson": "github.com/tencent/rapidjson",
    "rocksdb": "github.com/facebook/rocksdb", "sdl": "github.com/libsdl-org/sdl", "sdl3": "github.com/libsdl-org/sdl",
    "simdjson": "github.com/simdjson/simdjson", "spdlog": "github.com/gabime/spdlog", "sqlite": "github.com/sqlite/sqlite",
    "stb_image": "github.com/nothings/stb", "stb_truetype": "github.com/nothings/stb", "stb_vorbis": "github.com/nothings/stb",
    "tinyxml2": "github.com/leethomason/tinyxml2", "utf8proc": "github.com/juliastrings/utf8proc", "wolfssl": "github.com/wolfssl/wolfssl",
    "yyjson": "github.com/ibireme/yyjson", "zeromq": "github.com/zeromq/libzmq",
}  # fmt: skip


def known_repositories(name: str) -> list[tuple[str, str]]:
    """The repositories advisories about the library ``name`` are filed under, each with its tag prefix."""
    found = [entry.partition("#") for entry in _REPOSITORIES.get(name.lower(), "").split()]
    return [(f"https://{address}", prefix) for address, _, prefix in found]


def known_product(name: str) -> str:
    """The CPE vendor and product of the library ``name``, as in ``haxx:curl``; empty when it is not a well-known one."""
    return _CPES.get(name.lower(), "")


def cpe_product(cpe: str | None) -> str:
    """The vendor and product a CPE names, or an empty string."""
    parts = re.split(r"(?<!\\):", cpe or "")
    return ":".join(parts[3:5]).replace("\\", "").lower() if parts[:2] == ["cpe", "2.3"] and len(parts) > 4 else ""


def known_cpe(name: str, version: str | None, *, programs: bool = False) -> str | None:
    """The CPE of the library ``name``, or ``None`` when it is not a well-known one or has no version number.

    With ``programs``, also that of the program ``name``.
    """
    product = _CPES.get(name.lower()) or (_PROGRAMS.get(name.lower()) if programs else None)
    if product is None or not version or not re.fullmatch(r"\d[\w.-]*", version):
        return None
    product, escaped = (re.sub(r"([-+])", r"\\\1", part) for part in (product, version.lower()))
    return f"cpe:2.3:a:{product}:{escaped}:*:*:*:*:*:*:*"
