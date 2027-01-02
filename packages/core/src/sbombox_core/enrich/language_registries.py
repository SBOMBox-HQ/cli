"""Lookups in the registries of the smaller ecosystems, and in the Git repositories packages are taken from.

The same as the handlers in :mod:`sbombox_core.enrich.registries`, which calls
these: each fills a :class:`PackageFacts` for one release. Where a registry has
no licence, the licence file in the package's own repository is read, as it is
at that release. A repository is only ever asked about itself.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from sbombox_core.enrich import _seg
from sbombox_core.util.license_text import license_of_text
from sbombox_core.util.links import repository_url
from sbombox_core.util.supplier import SOURCE_HOMEPAGE

if TYPE_CHECKING:
    from sbombox_core.enrich.registries import PackageFacts, _Asker

__all__ = ["GENERIC_HOSTS", "HANDLERS", "repository_license"]


_MAX = 200
_RAW = "https://raw.githubusercontent.com"
#: By how often they are used.
_LICENSE_FILES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE", "License.txt", "license", "UNLICENSE",
                  "LICENSE-MIT", "LICENSE.rst", "LICENSE-APACHE")  # fmt: skip
_REF = re.compile(r"[\w./+-]{1,200}")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _words(value: Any) -> str | None:
    text = " ".join(str(value).split()) if isinstance(value, str | int | float) else ""
    return text[:_MAX] or None


def _person(value: Any) -> str | None:
    """``Ann Smith <ann@example.org>`` without the address."""
    text = _words(value)
    return (re.sub(r"\s*[<(\[][^>)\]]*[>)\]]|\s*\S+@\S+", "", text).strip(" ,;") or None) if text else None


def _digest(value: Any) -> tuple[str, str] | None:
    text = str(value or "").lower().removeprefix("sha256:").removeprefix("sha256=")
    return ("SHA-256", text) if re.fullmatch(r"[0-9a-f]{64}", text) else None


def _integrity(value: Any) -> tuple[str, str] | None:
    m = re.fullmatch(r"sha256-([A-Za-z0-9+/]{43}=)", str(value or ""))
    return ("SHA-256", base64.b64decode(m[1]).hex()) if m else None


def _text(http: _Asker, url: str) -> str:
    text = http.get(url, accept_json=False)
    return text if isinstance(text, str) else ""


# ------------------------------------------------------------------ repositories


def repository_license(repository: str | None, refs: list[str], http: _Asker) -> str | None:
    """The SPDX id of the licence file in ``repository`` at the first of ``refs`` that has one."""
    m = re.fullmatch(r"https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/([\w.-]+)/([\w.-]+?)(?:\.git)?/?", repository or "")
    if m is None:
        return None
    host, owner, name = m.groups()
    start = {
        "github.com": f"{_RAW}/{owner}/{name}/{{ref}}/",
        "gitlab.com": f"https://gitlab.com/{owner}/{name}/-/raw/{{ref}}/",
        "bitbucket.org": f"https://bitbucket.org/{owner}/{name}/raw/{{ref}}/",
        "codeberg.org": f"https://codeberg.org/{owner}/{name}/raw/{{ref}}/",
    }[host]
    known = list(dict.fromkeys(r for r in refs if r and _REF.fullmatch(r) and ".." not in r))
    # Most have one of the first names, so those are tried at every reference before the rare ones.
    for files, places in ((_LICENSE_FILES[:3], known), (_LICENSE_FILES[3:], known[-1:])):
        tried = [(start.format(ref=ref), file) for ref in places for file in files]
        for number, (base, file) in enumerate(tried):
            if number == (1 if files[0] == "LICENSE" else 0):  # each takes a while to say it has none
                with ThreadPoolExecutor(12) as pool:
                    list(pool.map(partial(_text, http), (b + f for b, f in tried[number:])))
            if text := _text(http, base + file):
                named = license_of_text(text)
                if named == "Apache-2.0" and file == "LICENSE-APACHE":
                    return "MIT OR Apache-2.0" if _text(http, base + "LICENSE-MIT") else named
                if named == "MIT" and file == "LICENSE-MIT":
                    return "MIT OR Apache-2.0" if _text(http, base + "LICENSE-APACHE") else named
                return named
    return None


def _from_repository(facts: PackageFacts, repository: str | None, refs: list[str], http: _Asker, needs: set[str]) -> None:
    facts.source_repo = facts.source_repo or repository_url(repository)
    if "license" in needs and not facts.licenses and (found := repository_license(facts.source_repo, refs, http)):
        facts.licenses = [found]
        facts.sources.append("source repository")


def _tags(version: str, name: str = "") -> list[str]:
    """How a release's tag may be written."""
    return [f"v{version}", version, *([f"{name}-{version}", f"{name}-v{version}"] if name else []), "HEAD"]


def _git(host: str) -> Callable[..., None]:
    def handler(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
        if not namespace:
            return
        refs = [version] if re.fullmatch(r"[0-9a-f]{40}", version) else [version, f"v{version}", "HEAD"]
        _from_repository(facts, f"https://{host}/{namespace}/{name}", refs, http, needs)

    return handler


# ------------------------------------------------------------------ registries


def _cran(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    from sbombox_core.generate.formats.languages import r_license

    data = _dict(http.get(f"https://crandb.r-pkg.org/{_seg(name)}/{_seg(version)}"))
    if not data:
        return
    facts.sources.append("CRAN")
    facts.licenses = facts.licenses or r_license(_words(data.get("License")))
    facts.supplier = _person(data.get("Maintainer"))
    links = re.findall(r"https?://[^\s,]+", f"{data.get('URL')} {data.get('BugReports')}")
    facts.source_repo = next((u for link in links if (u := repository_url(re.sub(r"/issues/?$", "", link))) and "github" in u), None)


def _composer(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    if not namespace:
        return
    full = f"{namespace}/{name}"
    data = _dict(_dict(http.get(f"https://repo.packagist.org/p2/{_seg(namespace)}/{_seg(name)}.json")).get("packages")).get(full)
    entry: dict[str, Any] = {}
    for release in data if isinstance(data, list) else []:  # each says only what differs from the one before
        entry = {k: v for k, v in {**entry, **_dict(release)}.items() if v != "__unset"}
        if str(entry.get("version")).removeprefix("v") == version.removeprefix("v"):
            break
    else:
        return
    facts.sources.append("Packagist")
    licenses = entry.get("license")
    if isinstance(licenses, list) and licenses:
        facts.licenses = [" OR ".join(str(x).strip("()") for x in licenses)] if len(licenses) > 1 else [str(licenses[0])]
    people = [p for a in entry.get("authors") or [] if (p := _person(_dict(a).get("name")))] if isinstance(entry.get("authors"), list) else []
    facts.supplier = people[0] if people else None
    facts.source_repo = _forge(str(_dict(entry.get("source")).get("url") or ""))
    digest = str(_dict(entry.get("dist")).get("shasum") or "")
    facts.hash = ("SHA-1", digest) if re.fullmatch(r"[0-9a-f]{40}", digest) else None


#: Part of Julia: they have no repository of their own in the registry.
_JULIA = "https://github.com/JuliaLang/julia"


def _julia(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    folder = "jll/" + name[0].upper() if name.endswith("_jll") else name[0].upper()
    text = _text(http, f"{_RAW}/JuliaRegistries/General/master/{folder}/{_seg(name)}/Package.toml")
    repository = re.search(r'^repo\s*=\s*"([^"]+)"', text, re.M)
    subfolder = re.search(r'^subdir\s*=\s*"([^"]+)"', text, re.M)
    if repository is None:
        if text == "" and http.final:
            facts.source_repo, facts.licenses = _JULIA, facts.licenses or ["MIT"]
        return
    facts.sources.append("Julia General registry")
    plain = version.partition("+")[0]
    refs = [f"{name}-v{version}", f"v{version}", f"v{plain}", "HEAD"] if name.endswith("_jll") or subfolder else [f"v{version}", "HEAD"]
    _from_repository(facts, repository[1], refs, http, needs)


_CPAN = {"perl_5": "Artistic-1.0-Perl OR GPL-1.0-or-later", "apache_2_0": "Apache-2.0", "artistic_2": "Artistic-2.0",
         "bsd": "BSD-3-Clause", "freebsd": "BSD-2-Clause", "gpl_1": "GPL-1.0-only", "gpl_2": "GPL-2.0-only",
         "gpl_3": "GPL-3.0-only", "lgpl_2_1": "LGPL-2.1-only", "lgpl_3_0": "LGPL-3.0-only", "mit": "MIT",
         "mozilla_1_1": "MPL-1.1", "agpl_3": "AGPL-3.0-only", "artistic_1": "Artistic-1.0", "openssl": "OpenSSL",
         "zlib": "Zlib", "sun": "SISSL", "mozilla_2_0": "MPL-2.0"}  # fmt: skip


def _cpan(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    if not namespace:
        return
    answer = http.get(f"https://fastapi.metacpan.org/v1/release/{_seg(namespace)}/{_seg(name)}-{_seg(version)}")
    data = _dict(_dict(answer).get("release"))
    if not data:
        return
    facts.sources.append("MetaCPAN")
    found = [_CPAN[x] for x in data.get("license") or [] if isinstance(x, str) and x in _CPAN]
    facts.licenses = facts.licenses or ([" OR ".join(f"({x})" if " " in x and len(found) > 1 else x for x in found)] if found else [])
    metadata = _dict(data.get("metadata"))
    authors = metadata.get("author") if isinstance(metadata.get("author"), list) else []
    facts.authors = [p for a in authors[:10] if (p := _person(a))]
    facts.supplier = facts.authors[0] if facts.authors else namespace
    facts.hash = facts.hash or _digest(data.get("checksum_sha256"))
    facts.source_repo = repository_url(_dict(_dict(data.get("resources")).get("repository")).get("url"))
    _from_repository(facts, facts.source_repo, _tags(version, name), http, needs)


_HACKAGE = {"BSD3": "BSD-3-Clause", "BSD2": "BSD-2-Clause", "BSD4": "BSD-4-Clause", "GPL-2": "GPL-2.0-only",
            "GPL-3": "GPL-3.0-only", "LGPL-2.1": "LGPL-2.1-only", "LGPL-3": "LGPL-3.0-only", "Apache-2.0": "Apache-2.0",
            "PublicDomain": "Public Domain", "AGPL-3": "AGPL-3.0-only"}  # fmt: skip


def _hackage(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    text = _text(http, f"https://hackage.haskell.org/package/{_seg(name)}-{_seg(version)}/{_seg(name)}.cabal")
    given = {k.lower(): v.strip() for k, v in re.findall(r"^([A-Za-z-]+):[ \t]*\n?[ \t]*(\S[^\n]*)", text, re.M)}
    if not given:
        return
    facts.sources.append("Hackage")
    stated = given.get("license", "")
    if not facts.licenses and stated and stated not in ("OtherLicense", "AllRightsReserved", "NONE"):
        facts.licenses = [_HACKAGE.get(stated, stated)]
    facts.supplier = _person(given.get("maintainer")) or _person(given.get("author"))
    location = re.search(r"^\s+location:\s*(\S+)", text, re.M)
    facts.source_repo = repository_url(location[1] if location else given.get("homepage"))


def _luarocks(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    owner = f"manifests/{_seg(namespace)}/" if namespace else ""
    text = _text(http, f"https://luarocks.org/{owner}{_seg(name)}-{_seg(version)}.rockspec")
    if "package" not in text:
        return
    facts.sources.append("LuaRocks")
    stated = re.search(r"\blicense\s*=\s*[\"']([^\"']+)", text)
    facts.licenses = facts.licenses or ([_loose(stated[1])] if stated else [])
    url = re.search(r"\burl\s*=\s*[\"']([^\"']+)", text)
    home = re.search(r"\bhomepage\s*=\s*[\"']([^\"']+)", text)
    maintainer = re.search(r"\bmaintainer\s*=\s*[\"']([^\"']+)", text)
    facts.supplier = _person(maintainer[1]) if maintainer else None
    links = [_forge(m[1]) for m in (url, home) if m]
    facts.source_repo = next((x for x in links if x), None)
    _from_repository(facts, facts.source_repo, _tags(version.rpartition("-")[0] or version, name), http, needs)


def _loose(text: str) -> str:
    """Common ways of writing a licence that are not its SPDX id."""
    text = " ".join(text.split())
    return {
        "mit": "MIT", "mit/x11": "MIT", "mit/x": "MIT", "mit license": "MIT", "mit <http://opensource.org/licenses/mit>": "MIT",
        "x11/mit": "MIT", "bsd": "BSD-3-Clause", "2-clause bsd": "BSD-2-Clause", "3-clause bsd": "BSD-3-Clause",
        "bsd-3": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause", "bsd 2-clause": "BSD-2-Clause", "apache 2": "Apache-2.0",
        "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0", "gplv3": "GPL-3.0-only",
        "apache license, version 2.0": "Apache-2.0", "apachev2": "Apache-2.0", "gplv2": "GPL-2.0-only", "isc license": "ISC",
        "apache2": "Apache-2.0", "lgplv3": "LGPL-3.0-only", "public domain": "Public Domain", "zlib/libpng": "Zlib",
        "gpl-3": "GPL-3.0-only", "gpl-2": "GPL-2.0-only", "mpl2": "MPL-2.0", "mpl 2.0": "MPL-2.0", "boost": "BSL-1.0",
    }.get(text.lower(), text)  # fmt: skip


def _forge(url: str) -> str | None:
    m = re.match(r"(?:git\+|git:|https?:|ssh:)*//(?:git@)?((?:www\.)?(?:github\.com|gitlab\.com|codeberg\.org|bitbucket\.org))/([\w.-]+)/([\w.-]+)", url)
    return f"https://{m[1].removeprefix('www.')}/{m[2]}/{m[3].removesuffix('.git')}" if m else None


def _conda(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    channel = http.qualifiers.get("channel") or "conda-forge"
    if channel in ("defaults", "main", "pkgs", "r"):
        channel = "anaconda" if channel != "main" else "main"
    if not re.fullmatch(r"[\w.-]+", channel):
        return
    if needs <= {"supplier", "hash"} and ("hash" not in needs or not http.qualifiers.get("build")):
        # The lockfile has the rest, or several builds, each with a digest of its own.
        facts.supplier, facts.supplier_url = channel, f"https://anaconda.org/{channel}"
        return
    answer = _dict(http.get(f"https://api.anaconda.org/release/{_seg(channel)}/{_seg(name)}/{_seg(version)}"))
    files = [_dict(d) for d in answer.get("distributions") or []]
    if not files:
        return
    facts.sources.append("anaconda.org")
    build, folder = http.qualifiers.get("build"), http.qualifiers.get("subdir")
    ours = [f for f in files if _dict(f.get("attrs")).get("build") == build and _dict(f.get("attrs")).get("subdir") == folder]
    stated = next((s for f in (*ours, *files) if (s := _words(_dict(f.get("attrs")).get("license")))), None)
    facts.licenses = facts.licenses or ([_loose(stated)] if stated else [])
    facts.supplier, facts.supplier_url = channel, f"https://anaconda.org/{channel}"
    if ours and build:
        packed = [f for f in ours if str(f.get("basename")).endswith(".conda")] or ours
        facts.hash = facts.hash or _digest(packed[0].get("sha256"))


def _opam(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    place = f"packages/{_seg(name)}/{_seg(name)}.{_seg(version)}/opam"
    text = _text(http, f"{_RAW}/ocaml/opam-repository/master/{place}") or _text(
        http, f"{_RAW}/ocaml/opam-repository-archive/master/{place}"
    )
    if not text:
        return
    facts.sources.append("opam repository")

    def values(field: str) -> list[str]:
        m = re.search(rf'^{field}:\s*(?:\[(.*?)\]|"([^"]*)")', text, re.S | re.M)
        return (re.findall(r'"([^"]*)"', m[1]) if m[1] is not None else [m[2]]) if m else []

    stated = [_loose(x) for x in values("license")]
    facts.licenses = facts.licenses or ([" AND ".join(f"({x})" if " OR " in x and len(stated) > 1 else x for x in stated)] if stated else [])
    facts.authors = [p for a in values("authors")[:10] if (p := _person(a))]
    facts.supplier = (facts.authors or [p for a in values("maintainer") if (p := _person(a))] or [None])[0]
    if m := re.search(r"sha(256|512)=([0-9a-f]{64,128})", text):
        facts.hash = facts.hash or (f"SHA-{m[1]}", m[2])
    facts.source_repo = repository_url((values("dev-repo") or [None])[0])
    _from_repository(facts, facts.source_repo, _tags(version, name), http, needs)


def _bazel(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    base = f"{_RAW}/bazelbuild/bazel-central-registry/main/modules/{_seg(name)}"
    data, source = _dict(http.get(f"{base}/metadata.json")), _dict(http.get(f"{base}/{_seg(version)}/source.json"))
    if not data:
        return
    facts.sources.append("Bazel Central Registry")
    facts.hash = facts.hash or _integrity(source.get("integrity"))
    url = str(source.get("url") or "")
    stated = next((str(r)[7:] for r in data.get("repository") or [] if str(r).startswith("github:")), None)
    repository = _forge(url) or (f"https://github.com/{stated}" if stated else repository_url(_words(data.get("homepage"))))
    tag = re.search(r"/(?:releases/download|archive/refs/tags|archive)/([^/]+?)(?:\.tar\.\w+|\.zip)?(?:/|$)", url)
    _from_repository(facts, repository, [*([tag[1]] if tag else []), *_tags(re.sub(r"\.bcr\.\d+$", "", version))], http, needs)
    people = [m for x in data.get("maintainers") or [] if (m := _words(_dict(x).get("name")))]
    if not facts.source_repo and people:
        facts.supplier = people[0]


def _terraform(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    parts = (namespace or "").split("/")
    host = parts[0] if parts and "." in parts[0] else ""
    if host not in ("registry.terraform.io", "registry.opentofu.org"):
        return
    path = "/".join(_seg(p) for p in (*parts[1:], name, version))
    kind = "modules" if len(parts) == 3 else "providers"
    # OpenTofu's registry answers in another form; the packages are the same.
    data = _dict(http.get(f"https://registry.terraform.io/v1/{kind}/{path}"))
    if not data:
        return
    facts.sources.append("Terraform Registry")
    _from_repository(facts, _words(data.get("source")), [str(data.get("tag") or ""), *_tags(version)], http, needs)
    facts.supplier = parts[1] if len(parts) > 1 else None
    facts.supplier_url = f"https://registry.terraform.io/namespaces/{parts[1]}" if len(parts) > 1 else None


def _jsr(facts: PackageFacts, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    scope, _, package = name.partition("__")
    data = _dict(http.get(f"https://api.jsr.io/scopes/{_seg(scope)}/packages/{_seg(package)}"))
    if not data:
        return
    facts.sources.append("jsr.io")
    release = _dict(http.get(f"https://api.jsr.io/scopes/{_seg(scope)}/packages/{_seg(package)}/versions/{_seg(version)}"))
    stated = _words(release.get("license"))
    facts.licenses = facts.licenses or ([stated] if stated else [])
    source = _dict(data.get("githubRepository"))
    if source.get("owner") and source.get("name"):
        repository = f"https://github.com/{source['owner']}/{source['name']}"
        _from_repository(facts, repository, [*_tags(version, package), "HEAD"], http, needs)
    facts.supplier, facts.supplier_url = f"@{scope}", f"https://jsr.io/@{_seg(scope)}"


def _docker(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    registry = http.qualifiers.get("repository_url") or ""
    if not registry:
        facts.supplier = namespace or "Docker Official Images"
        facts.supplier_url = f"https://hub.docker.com/{'u/' + _seg(namespace) if namespace else 'u/library'}"
    elif namespace:
        facts.supplier = namespace.split("/")[0]
        if registry == "ghcr.io":
            facts.supplier_url = f"https://github.com/{_seg(facts.supplier)}"
    else:
        facts.supplier = registry
    facts.sources.append("image address")


def _helm(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    host = urlparse(http.qualifiers.get("repository_url") or "")
    if host.hostname:
        owner = host.path.strip("/").split("/")[0]
        pages = host.hostname.removesuffix(".github.io")
        facts.supplier = pages if pages != host.hostname else owner or host.hostname
        facts.supplier_url = f"https://{host.hostname}"
        facts.sources.append("chart repository")


def _bower(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = _dict(http.get(f"https://registry.bower.io/packages/{_seg(name)}"))
    if url := _words(data.get("url")):
        facts.sources.append("bower.io")
        _from_repository(facts, url, [version, f"v{version}", "HEAD"], http, needs)


# ------------------------------------------------------------------ packages with an address of their own

Generic = Callable[["PackageFacts", str, str, str, "_Asker", "set[str]"], None]


def _dub(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = _dict(http.get(f"https://code.dlang.org/packages/{_seg(name)}/{_seg(version)}.json"))
    stated = _words(data.get("license"))
    if stated and stated != "proprietary":
        facts.licenses = facts.licenses or [stated]
    facts.authors = [p for a in data.get("authors") or [] if (p := _person(a))] if isinstance(data.get("authors"), list) else []
    facts.supplier = facts.authors[0] if facts.authors else None
    facts.source_repo = repository_url(_words(data.get("homepage")))


def _purescript(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = _dict(http.get(f"{_RAW}/purescript/registry/main/metadata/{_seg(name)}.json"))
    place, release = _dict(data.get("location")), _dict(_dict(data.get("published")).get(version))
    facts.hash = facts.hash or _integrity(release.get("hash"))
    if place.get("githubOwner") and place.get("githubRepo"):
        repository = f"https://github.com/{place['githubOwner']}/{place['githubRepo']}"
        _from_repository(facts, repository, [str(release.get("ref") or ""), *_tags(version)], http, needs)


def _unity(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    facts.supplier, facts.supplier_url = "Unity Technologies", "https://unity.com"
    if "license" in needs and not facts.licenses and (m := re.match(r"(\d+\.\d+)", version)):
        page = f"https://docs.unity3d.com/Packages/{_seg(name)}@{m[1]}/license/LICENSE.html"
        text = " ".join(re.sub(r"<[^>]*>", " ", _text(http, page)).split())
        if stated := re.search(r"\b(?:Licensed|License) under the (Unity [A-Z][A-Za-z ]{3,40}? License)\b", text, re.I):
            facts.licenses, facts.license_url = [stated[1]], page
        elif named := license_of_text(text):
            facts.licenses = [named]


def _puppet(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = _dict(http.get(f"https://forgeapi.puppet.com/v3/releases/{_seg(name)}-{_seg(version)}"))
    metadata = _dict(data.get("metadata"))
    stated = _words(metadata.get("license"))
    facts.licenses = facts.licenses or ([_loose(stated)] if stated else [])
    facts.supplier = _words(_dict(_dict(data.get("module")).get("owner")).get("username"))
    facts.hash = facts.hash or _digest(data.get("file_sha256"))
    facts.source_repo = repository_url(_words(metadata.get("source")))


def _chef(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    base = f"https://supermarket.chef.io/api/v1/cookbooks/{_seg(name)}"
    stated = _words(_dict(http.get(f"{base}/versions/{_seg(version.replace('.', '_'))}")).get("license"))
    if stated and stated.lower() not in ("all rights reserved", "none"):
        facts.licenses = facts.licenses or [_loose(stated)]
    data = _dict(http.get(base))
    facts.supplier = _words(data.get("maintainer"))
    facts.source_repo = repository_url(_words(data.get("source_url")))


def _galaxy(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    namespace, _, short = name.partition(".")
    data = _dict(http.get(f"https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/"
                          f"{_seg(namespace)}/{_seg(short)}/versions/{_seg(version)}/"))  # fmt: skip
    metadata = _dict(data.get("metadata"))
    stated = [x for x in metadata.get("license") or [] if isinstance(x, str)] if isinstance(metadata.get("license"), list) else []
    facts.licenses = facts.licenses or ([" AND ".join(_loose(x) for x in stated)] if stated else [])
    facts.hash = facts.hash or _digest(_dict(data.get("artifact")).get("sha256"))
    facts.supplier = namespace if data else None
    facts.source_repo = repository_url(_words(metadata.get("repository")))
    _from_repository(facts, facts.source_repo, [version, f"v{version}"], http, needs)


def _wally(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    import json

    place = re.search(r"/package-contents/([\w-]+)/([\w-]+)/", url)
    text = _text(http, f"{_RAW}/UpliftGames/wally-index/main/{place[1]}/{place[2]}") if place else ""
    for line in text.splitlines():
        try:
            package = _dict(_dict(json.loads(line)).get("package"))
        except ValueError:
            continue
        if package.get("version") == version:
            stated = _words(package.get("license"))
            facts.licenses = facts.licenses or ([stated] if stated else [])
    facts.supplier = place[1] if place else None


def _espressif(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    place = re.search(r"object_id=([\w-]+/[\w.-]+)", url)
    data = _dict(http.get(f"https://components.espressif.com/api/components/{place[1]}")) if place else {}
    release = next((_dict(v) for v in data.get("versions") or [] if _dict(v).get("version") == version), {})
    stated = _words(_dict(release.get("license")).get("name"))
    facts.licenses = facts.licenses or ([stated] if stated else [])
    facts.supplier = _words(data.get("namespace"))
    facts.source_repo = repository_url(_words(release.get("repository") or release.get("url")))


def _haxelib(facts: PackageFacts, url: str, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    page = _text(http, f"https://lib.haxe.org/p/{_seg(name)}/{_seg(version)}/")
    shown = re.search(r"License</strong>\s*<br\s*/?>\s*(?:<[^>]*>\s*)*([\w .+-]+)", page)
    stated = _words(shown[1]) if shown else None
    facts.licenses = facts.licenses or ([{"BSD": "BSD-3-Clause", "GPL": "GPL-2.0-or-later", "LGPL": "LGPL-2.1-or-later", "Public": "Public Domain", "Apache": "Apache-2.0"}.get(stated, stated)] if stated else [])  # noqa: E501
    people = re.search(r"Contributors</strong>.{0,300}?/u/([\w-]+)", page, re.S)
    facts.supplier = people[1] if people else None
    link = re.search(r"https?://(?:www\.)?(?:github|gitlab)\.com/(?!HaxeFoundation/haxelib)[\w.-]+/[\w.-]+", page)
    facts.source_repo = _forge(link[0]) if link else None


def homebrew(namespace: str | None, name: str, http: Callable[..., Any]) -> dict[str, Any]:
    """What Homebrew says about a formula, or about a cask, whose ``namespace`` is ``homebrew/cask``."""
    if namespace not in (None, "", "homebrew/core", "homebrew/cask") or not re.fullmatch(r"[\w.@+-]+", name):
        return {}
    if namespace == "homebrew/cask":
        return _dict(http(f"https://formulae.brew.sh/api/cask/{_seg(name)}.json"))
    if data := _dict(http(f"https://formulae.brew.sh/api/formula/{_seg(name)}.json")):
        return data
    link = http(f"https://raw.githubusercontent.com/Homebrew/homebrew-core/HEAD/Aliases/{_seg(name)}", accept_json=False)
    m = re.fullmatch(r"\.\./Formula/(?:\w/)?([\w.@+-]+)\.rb\s*", link if isinstance(link, str) else "")
    return _dict(http(f"https://formulae.brew.sh/api/formula/{_seg(m[1])}.json")) if m else {}


def _brew(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = homebrew(namespace, name, http.get)
    if not data:
        return
    facts.sources.append("Homebrew")
    if (stated := _words(data.get("license"))) and "cannot_represent" not in stated:
        facts.licenses = [re.sub(r"\b(and|or|with)\b", lambda m: m[1].upper(), stated)]
    source = _dict(_dict(data.get("urls")).get("stable"))
    facts.source_repo = _forge(str(data.get("homepage") or "")) or _forge(str(source.get("url") or ""))
    if version == (_dict(data.get("versions")).get("stable") or str(data.get("version") or "").split(",")[0]):
        facts.hash = _digest(source.get("checksum") or data.get("sha256"))
    host = (urlparse(str(data.get("homepage") or "")).hostname or "").removeprefix("www.")
    if facts.source_repo is None and host:
        facts.supplier, facts.supplier_url = host, f"https://{host}"
        facts.supplier_source = SOURCE_HOMEPAGE


#: Host in ``download_url`` -> who to ask.
GENERIC_HOSTS: dict[str, Generic] = {
    "code.dlang.org": _dub, "packages.registry.purescript.org": _purescript, "packages.unity.com": _unity,
    "forgeapi.puppet.com": _puppet, "supermarket.chef.io": _chef, "galaxy.ansible.com": _galaxy,
    "api.wally.run": _wally, "components.espressif.com": _espressif, "lib.haxe.org": _haxelib,
}  # fmt: skip


def _generic(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    address = http.qualifiers.get("download_url") or ""
    host = urlparse(address).hostname or ""
    if (ask := GENERIC_HOSTS.get(host)) is not None:
        ask(facts, address, name if host != "api.wally.run" else f"{namespace}/{name}", version, http, needs)
        facts.sources.append(host)
        return
    source = http.qualifiers.get("vcs_url", "").removeprefix("git+")
    url, _, ref = source.rpartition("@") if "@" in source.partition("://")[2] else (source, "", "")
    if url:
        _from_repository(facts, url, [ref, *_tags(version)], http, needs)


HANDLERS: dict[str, Any] = {
    "composer": _composer,
    "cran": _cran, "julia": _julia, "cpan": _cpan, "hackage": _hackage, "luarocks": _luarocks, "conda": _conda,
    "opam": _opam, "bazel": _bazel, "terraform": _terraform, "docker": _docker, "helm": _helm, "bower": _bower, "brew": _brew,
    "github": _git("github.com"), "bitbucket": _git("bitbucket.org"), "generic": _generic,
}  # fmt: skip


def jsr_name(namespace: str | None, name: str) -> bool:
    return (namespace or "").lower() == "@jsr" and "__" in name
