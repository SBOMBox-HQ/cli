"""Look up a package's licence, supplier and archive digest in public registries.

Used by :mod:`sbombox_core.generate.complete` to fill what a lockfile does not
record. One lookup per package, in this order, stopping when nothing is missing:

* deps.dev (``api.deps.dev``) for licences, and the source repository that
  names a supplier: npm, Go, Maven, Cargo, NuGet, RubyGems, PyPI.
  :func:`prefetch` asks it about up to 100 packages per request, so a project
  with thousands of packages needs a few dozen requests. npm's registry is
  asked first when the archive digest is missing too, as it has everything in
  one answer.
* The ecosystem's own registry for authors, publishers and archive digests:
  RubyGems, NuGet (nuspec), Maven Central and Google's Maven repository (POM
  and archive digest), Hex,
  pub.dev, the CocoaPods spec CDN, ConanCenter's recipes (Conan's default
  remote), and those in :mod:`sbombox_core.enrich.language_registries`. A Swift
  package is a repository, whose licence file is read.

When no registry names a supplier, the owner of the package's source
repository on a public forge (``github.com/serde-rs`` for serde) is used, or
for Go and Swift the host of the module path. ``PackageFacts.supplier_source``
says which it was (see :mod:`sbombox_core.util.supplier`).

Every URL is built from escaped path segments. Requests go through
:class:`sbombox_core.enrich.client.RegistryClient`, which limits, retries and
stops them. Complete answers can be kept in a
:class:`sbombox_core.enrich.cache.LookupCache`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, fields
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlparse

from sbombox_core.enrich import _seg
from sbombox_core.enrich.cache import GAP_AGE, MAX_AGE
from sbombox_core.enrich.client import Answer
from sbombox_core.enrich.language_registries import HANDLERS, _jsr, jsr_name, repository_license
from sbombox_core.util.license_text import LICENSE_FILE, license_of_text
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression
from sbombox_core.util.links import repository_url
from sbombox_core.util.supplier import (
    SOURCE_HOMEPAGE,
    SOURCE_MODULE_PATH,
    SOURCE_REGISTRY,
    SOURCE_REGISTRY_MAINTAINERS,
    SOURCE_REPOSITORY_OWNER,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.enrich.client import RegistryClient

__all__ = ["PackageFacts", "REGISTRY_TYPES", "facts_from_address", "first_host", "lookup", "prefetch"]

#: purl types this module can look up.
REGISTRY_TYPES = frozenset(
    {"npm", "golang", "maven", "cargo", "nuget", "gem", "hex", "pub", "cocoapods", "swift", "conan", *HANDLERS}
)
_DEPS_DEV_SYSTEMS = {
    "npm": "npm",
    "golang": "go",
    "maven": "maven",
    "cargo": "cargo",
    "nuget": "nuget",
    "gem": "rubygems",
    "pypi": "pypi",
}
_MAX_LICENSE_BYTES = 200_000
#: A licence file on GitHub, as older NuGet packages link to it.
_GITHUB_LICENSE = re.compile(
    r"(?i)https?://(?:github\.com/([\w.-]+/[\w.-]+)/(?:blob|raw)|raw\.github(?:usercontent)?\.com/([\w.-]+/[\w.-]+))"
    r"/([\w.-]+/(?:[\w.-]+/)?(?:licen[cs]e|copying)[\w.-]*)"
)
_GITHUB_REPOSITORY = re.compile(r"(?i)(?:https?|git)://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?=/|$|\.git)")
_LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "License.txt", "license.txt")
_REPOSITORY_PAGE = re.compile(r"https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.-]+/[\w.-]+")
_NUGET_CATALOGUE = re.compile(r"https://api\.nuget\.org/v3/catalog0/data/[\w.]+/[\w.+-]+\.json")
#: Up to 5,000 fit in one request, but large answers come in pages.
_BATCH_URL = "https://api.deps.dev/v3alpha/versionbatch"
_BATCH_SIZE = 100
_BATCHES = 8
#: Fewer packages than this are asked about one by one.
_BATCH_FROM = 10
#: Groups Google publishes in its own Maven repository, though some of their packages are only in Maven Central.
_GOOGLE_GROUPS = re.compile(
    r"(androidx|android\.arch|com\.android|com\.google\.(android|firebase|gms|mlkit|ar|ai\.edge))(\..+)?"
)
#: Hosts whose path starts with an owner (user or organisation).
_FORGES = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}
_MAX_TEXT = 200
_MAX_PARENTS = 10
#: The host asked first for each purl type, where it is not deps.dev.
_FIRST_HOSTS = {
    "npm": "registry.npmjs.org",
    "maven": "repo1.maven.org",
    "gem": "index.rubygems.org",
    "hex": "hex.pm",
    "pub": "pub.dev",
    "cocoapods": "cdn.jsdelivr.net",
    "swift": "raw.githubusercontent.com",
    "conan": "raw.githubusercontent.com",
    "cran": "crandb.r-pkg.org",
    "cpan": "fastapi.metacpan.org",
    "hackage": "hackage.haskell.org",
    "luarocks": "luarocks.org",
    "conda": "api.anaconda.org",
    "terraform": "registry.terraform.io",
    "brew": "formulae.brew.sh",
    "composer": "repo.packagist.org",
    **dict.fromkeys(("julia", "opam", "bazel", "github", "generic", "bower"), "raw.githubusercontent.com"),
}
_HASH_LENGTHS = {"SHA-1": 40, "SHA-256": 64, "SHA-512": 128}
_SUPPLIER_SOURCES = {
    SOURCE_REGISTRY,
    SOURCE_REGISTRY_MAINTAINERS,
    SOURCE_REPOSITORY_OWNER,
    SOURCE_MODULE_PATH,
    SOURCE_HOMEPAGE,
}


def first_host(purl_type: str) -> str:
    """The host a lookup of ``purl_type`` asks first."""
    return _FIRST_HOSTS.get(purl_type, "api.deps.dev")


@dataclass
class PackageFacts:
    """What the registries say about one release."""

    licenses: list[str] = field(default_factory=list)
    #: Where to read terms that SPDX has no id for.
    license_url: str | None = None
    supplier: str | None = None
    supplier_url: str | None = None
    #: How ``supplier`` was obtained: a ``SOURCE_*`` value of :mod:`sbombox_core.util.supplier`.
    supplier_source: str = SOURCE_REGISTRY
    authors: list[str] = field(default_factory=list)
    publisher: str | None = None
    #: ``(algorithm, hex digest)`` of the published archive.
    hash: tuple[str, str] | None = None
    #: The source repository deps.dev or the registry links to.
    source_repo: str | None = None
    #: Where each fact came from, e.g. ``["deps.dev", "rubygems.org"]``.
    sources: list[str] = field(default_factory=list)
    #: Whether the answer came from the local cache.
    cached: bool = field(default=False, compare=False)


class _Asker:
    """One lookup's view of the client: bodies only, remembering whether every answer was final."""

    def __init__(
        self, client: RegistryClient, feeds: Sequence[str] = (), qualifiers: Mapping[str, str] | None = None
    ) -> None:
        self.client = client
        #: Other public NuGet feeds or Maven repositories the package may be in.
        self.feeds = feeds
        #: Of the package's purl: a channel, or an address.
        self.qualifiers = qualifiers or {}
        self.final = True
        self._answers: dict[str, Any] = {}

    def get(self, url: str, *, accept_json: bool = True) -> Any:
        if url not in self._answers:
            answer = self.client.fetch(url, accept_json=accept_json)
            self.final = self.final and answer.final
            self._answers[url] = answer.value
        return self._answers[url]

    def headers(self, url: str) -> dict[str, str] | None:
        """What the server says about a file, without the file."""
        answer = self.client.fetch(url, head=True)
        self.final = self.final and answer.final
        return answer.value if isinstance(answer.value, dict) else None

    def file_in(self, archive: str, path: str) -> str | None:
        """The text file ``path`` in the zip file at ``archive``, downloading little else."""
        wanted = path.replace("\\", "/").removeprefix("./").lower()
        return next(iter(self._read(archive, lambda name: name.lower() == wanted)), None)

    def licenses_in(self, archive: str) -> list[str]:
        """The licence files at the top of the zip file at ``archive``."""
        return self._read(archive, is_license_file)

    def _read(self, archive: str, wanted: Callable[[str], bool]) -> list[str]:
        try:
            with zipfile.ZipFile(_RemoteFile(self, archive)) as packed:
                found = [e for e in packed.infolist() if wanted(unquote(e.filename))]
                return [
                    packed.open(e).read(_MAX_LICENSE_BYTES).decode("utf-8-sig", errors="replace") for e in found[:5]
                ]
        except (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile, zlib.error):
            return []

    def page(self, url: str) -> str | None:
        """A text file the package links to."""
        text = self.get(url, accept_json=False)
        return text if isinstance(text, str) else None


class _RemoteFile(io.RawIOBase):
    """A file on a server, of which only the parts that are read are downloaded."""

    #: Enough for the list of files at the end of most packages.
    _TAIL = 64 * 1024
    _MOST = 8 * 1024 * 1024

    def __init__(self, asker: _Asker, url: str) -> None:
        self._asker, self._url, self._at = asker, url, 0
        self._parts: list[tuple[int, bytes]] = []
        self._size = 0
        self._size = self._download(f"-{self._TAIL}")

    def _download(self, span: str) -> int:
        answer = self._asker.client.fetch(self._url, span=span)
        self._asker.final = self._asker.final and answer.final
        if answer.value is None:
            raise OSError("no such part")
        content, start, size = answer.value
        self._parts.append((start, content))
        return int(size)

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = 0) -> int:
        self._at = max(0, offset + {0: 0, 1: self._at, 2: self._size}[whence])
        return self._at

    def read(self, count: int = -1) -> bytes:
        end = self._size if count is None or count < 0 else min(self._size, self._at + count)
        if end <= self._at:
            return b""
        if end - self._at > self._MOST:
            raise OSError("too large a part")
        for start, content in self._parts:
            if start <= self._at and end <= start + len(content):
                break
        else:
            self._download(f"{self._at}-{min(self._size, max(end, self._at + self._TAIL)) - 1}")
            start, content = self._parts[-1]
        read = content[self._at - start : end - start]
        self._at = end
        return read


def is_license_file(name: str) -> bool:
    """Whether a file at the top of a package has its licence. Older .NET packages have ``dotnet_library_license.txt``."""
    return LICENSE_FILE.fullmatch(name.lower().removeprefix("dotnet_library_")) is not None


def lookup(
    purl_type: str,
    namespace: str | None,
    name: str,
    version: str,
    client: RegistryClient,
    needs: set[str],
    cache: LookupCache | None = None,
    *,
    central_first: bool = False,
    feeds: Sequence[str] = (),
    qualifiers: Mapping[str, str] | None = None,
) -> PackageFacts:
    """Facts about ``name@version``. ``needs`` is a subset of ``{"license", "supplier", "hash"}``.

    With ``central_first``, no other host is asked about a Maven package that
    is not in Maven Central (or, for Google's own groups, Google's repository).
    ``feeds`` are asked about a NuGet package that nuget.org does not have, or a
    Maven one that is not in Maven Central. ``qualifiers`` are those of its purl.

    A ``cache`` answers when it holds a lookup for at least these needs, and is
    given the result when every registry answered.
    """
    key = _cache_key(purl_type, namespace, name, version, qualifiers)
    stored = _cached(cache, key)
    if stored is not None:
        facts, asked = stored
        if needs <= asked:
            facts.cached = True
            return facts
        needs = needs | asked
    http = _Asker(client, feeds, qualifiers)
    if central_first and purl_type == "maven":
        if all(http.get(f"{b}.pom", accept_json=False) is None for b in maven_addresses(namespace, name, version)):
            return PackageFacts()
    facts = _ask(purl_type, namespace, name, version, http, needs)
    if cache is not None and http.final and (facts.licenses or facts.supplier or facts.hash):
        value = asdict(facts)
        del value["cached"]
        if _facts_from_dict(value) == facts:  # what would not be read back is not written
            max_age = GAP_AGE if _still_needed(facts, needs) else MAX_AGE
            cache.put(key, {"asked": sorted(needs), "facts": value}, max_age=max_age)
    return facts


def _cache_key(
    purl_type: str, namespace: str | None, name: str, version: str, qualifiers: Mapping[str, str] | None = None
) -> str:
    # Those that decide which package it is.
    place = "".join(f"?{q}={v}" for q in ("channel", "download_url", "vcs_url", "build") if (v := (qualifiers or {}).get(q)))
    return f"{purl_type}/{namespace or ''}/{name}@{version}{place[:500] if purl_type in ('conda', 'generic') else ''}"


def _cached(cache: LookupCache | None, key: str) -> tuple[PackageFacts, set[str]] | None:
    """The stored facts and what was asked for them."""
    stored = cache.get(key) if cache is not None else None
    if stored is None:
        return None
    listed = stored.get("asked")
    asked = {n for n in ("license", "supplier", "hash") if isinstance(listed, list) and n in listed}
    facts = _facts_from_dict(stored.get("facts"))
    return None if facts is None else (facts, asked)


def _asks_deps_dev(purl_type: str, needs: set[str]) -> bool:
    """Whether a lookup starts at deps.dev, which answers for many packages at once.

    It has no digests. npm's registry gives everything in one answer, so for a
    digest that is asked instead.
    """
    if purl_type == "npm":
        return "hash" not in needs
    return purl_type in _DEPS_DEV_SYSTEMS and bool(
        "license" in needs or ("supplier" in needs and purl_type in ("cargo", "golang", "maven", "gem", "pypi"))
    )


def prefetch(
    wanted: list[tuple[str, str | None, str, str, set[str]]], client: RegistryClient, cache: LookupCache | None = None
) -> None:
    """Ask deps.dev about many packages per request, so that each :func:`lookup` finds its answer there.

    ``wanted`` holds ``(purl type, namespace, name, version, needs)``. Only what
    a lookup would have asked deps.dev itself is sent. A request that fails
    costs nothing but time: its packages are then asked about one by one.
    """
    todo: dict[tuple[str, str, str], str] = {}
    for purl_type, namespace, name, version, needs in wanted:
        if not _asks_deps_dev(purl_type, needs) or purl_type == "npm" and jsr_name(namespace, name):
            continue
        stored = _cached(cache, _cache_key(purl_type, namespace, name, version))
        if stored is not None and needs <= stored[1]:
            continue
        system, full = _DEPS_DEV_SYSTEMS[purl_type], _deps_dev_name(purl_type, namespace, name)
        todo[(system.upper(), full, version)] = _deps_dev_url(system, full, version)
    if len(todo) < _BATCH_FROM:
        return
    keys = list(todo)

    def ask(start: int) -> None:
        requests = [
            {"versionKey": {"system": s, "name": n, "version": v}} for s, n, v in keys[start : start + _BATCH_SIZE]
        ]
        answer = client.fetch(_BATCH_URL, body={"requests": requests}).value
        for response in _dict(answer).get("responses") or []:
            asked = _dict(_dict(_dict(response).get("request")).get("versionKey"))
            url = todo.get((asked.get("system"), asked.get("name"), asked.get("version")))  # type: ignore[arg-type]
            if url is not None:
                client.known[url] = Answer(response.get("version"))

    with ThreadPoolExecutor(max_workers=_BATCHES) as pool:
        list(pool.map(ask, range(0, len(keys), _BATCH_SIZE)))


def _ask(purl_type: str, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> PackageFacts:
    facts = PackageFacts()
    if purl_type == "npm" and jsr_name(namespace, name):
        _jsr(facts, name, version, http, needs)
    elif purl_type == "npm":
        first = _asks_deps_dev(purl_type, needs)
        if first:
            _deps_dev(facts, "npm", purl_type, namespace, name, version, http)
            _supplier_from_url(facts, facts.source_repo or "")
        if _still_needed(facts, needs):
            stated = _npm(facts, namespace, name, version, http)
            _supplier_from_url(facts, facts.source_repo or "")  # the same supplier, whichever was asked
            if not first and _still_needed(facts, needs - {"hash"}):
                _deps_dev(facts, "npm", purl_type, namespace, name, version, http)
            facts.licenses = facts.licenses or stated
    else:
        system = _DEPS_DEV_SYSTEMS.get(purl_type)
        if system and _asks_deps_dev(purl_type, needs):
            _deps_dev(facts, system, purl_type, namespace, name, version, http)
            if purl_type in ("gem", "pypi"):  # their registries take one request for each package
                _supplier_from_url(facts, facts.source_repo or "")
        handler = _REGISTRIES.get(purl_type)
        if handler is not None and _still_needed(facts, needs):
            handler(facts, namespace, name, version, http, needs)
    if facts.supplier is None and facts.source_repo:
        _supplier_from_url(facts, facts.source_repo)
    if facts.supplier is None and purl_type in ("golang", "swift"):
        _supplier_from_path(facts, f"{namespace}/{name}" if namespace else name)
    facts.sources = list(dict.fromkeys(facts.sources))
    return facts


def _facts_from_dict(value: Any) -> PackageFacts | None:
    """Facts read back from the cache, or ``None`` if any field is not what a lookup could have written."""
    if not isinstance(value, dict) or value.keys() != {f.name for f in fields(PackageFacts)} - {"cached"}:
        return None
    texts = [value[k] for k in ("supplier", "supplier_url", "supplier_source", "publisher", "source_repo", "license_url")]
    for many in (value["licenses"], value["authors"], value["sources"]):
        if not isinstance(many, list) or len(many) > 100 or not all(isinstance(x, str) for x in many):
            return None
        texts += many
    if any(x is not None and (not isinstance(x, str) or len(x) > 2000) for x in texts):
        return None
    if value["supplier_source"] not in _SUPPLIER_SOURCES:
        return None
    if any(value[k] is not None and not value[k].startswith("https://") for k in ("supplier_url", "license_url")):
        return None
    digest = value["hash"]
    if digest is not None:
        if not isinstance(digest, list | tuple) or len(digest) != 2 or not all(isinstance(x, str) for x in digest):
            return None
        if not re.fullmatch(r"[0-9a-f]+", digest[1]) or len(digest[1]) != _HASH_LENGTHS.get(digest[0]):
            return None
        value = {**value, "hash": tuple(digest)}
    return PackageFacts(**value)


def _still_needed(facts: PackageFacts, needs: set[str]) -> bool:
    return bool(
        ("license" in needs and not facts.licenses)
        or ("supplier" in needs and not facts.supplier)
        or ("hash" in needs and not facts.hash)
    )


# ------------------------------------------------------------------ deps.dev


def _deps_dev_name(purl_type: str, namespace: str | None, name: str) -> str:
    if not namespace:
        return name
    return f"{namespace}:{name}" if purl_type == "maven" else f"{namespace}/{name}"


def _deps_dev_url(system: str, full: str, version: str) -> str:
    return f"https://api.deps.dev/v3/systems/{system}/packages/{_seg(full)}/versions/{_seg(version)}"


def _deps_dev(
    facts: PackageFacts, system: str, purl_type: str, namespace: str | None, name: str, version: str, http: _Asker
) -> None:
    data = http.get(_deps_dev_url(system, _deps_dev_name(purl_type, namespace, name), version))
    if not isinstance(data, dict):
        return
    licenses = [x for x in data.get("licenses") or [] if isinstance(x, str) and x != "non-standard"]
    if licenses and not facts.licenses:
        facts.licenses = licenses
        facts.sources.append("deps.dev")
    links = [link for link in data.get("links") or [] if isinstance(link, dict) and isinstance(link.get("url"), str)]
    for link in links:
        if link.get("label") == "SOURCE_REPO":
            facts.source_repo = facts.source_repo or repository_url(link["url"])
            break
    if facts.source_repo is None and purl_type == "gem":  # most gems give their repository as the home page
        pages = [link["url"].removesuffix("/") for link in links if link.get("label") == "HOMEPAGE"]
        facts.source_repo = next((repository_url(p) for p in pages if _REPOSITORY_PAGE.fullmatch(p)), None)


def facts_from_address(purl_type: str, namespace: str | None, name: str, repository: str | None) -> PackageFacts:
    """The supplier as far as a package's own address tells, for one that must not be looked up. Asks nobody."""
    facts = PackageFacts()
    if repository:
        _supplier_from_url(facts, repository)
    elif purl_type in ("golang", "swift"):
        _supplier_from_path(facts, f"{namespace}/{name}" if namespace else name)
    return facts


def _supplier_from_url(facts: PackageFacts, url: str) -> None:
    """The owner of a forge repository (``https://github.com/serde-rs/serde`` -> ``serde-rs``)."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower()
    owner = parsed.path.strip("/").split("/")[0] if parsed.path.strip("/") else ""
    owner = re.sub(r"\.git$", "", owner)
    if host in _FORGES and owner and re.fullmatch(r"[\w.-]+", owner):
        facts.supplier, facts.supplier_url = owner[:_MAX_TEXT], f"https://{host}/{owner}"
        facts.supplier_source = SOURCE_REPOSITORY_OWNER
        facts.sources.append("source repository")


def _supplier_from_path(facts: PackageFacts, path: str) -> None:
    """A Go module or Swift package path's owner: ``github.com/google/uuid`` -> ``google``, else the host."""
    parts = path.split("/")
    if len(parts) >= 3 and parts[0].lower() in _FORGES:
        _supplier_from_url(facts, "/".join(parts[:3]))
    elif parts and "." in parts[0]:
        facts.supplier, facts.supplier_url = parts[0][:_MAX_TEXT], f"https://{parts[0]}"
        facts.supplier_source = SOURCE_MODULE_PATH
        facts.sources.append("module path")


# ------------------------------------------------------------------ registries


def _rubygems(
    facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]
) -> None:
    if "hash" in needs and not facts.hash:
        # The list Bundler reads: small, and served from a cache.
        listed = http.get(f"https://index.rubygems.org/info/{_seg(name)}", accept_json=False)
        line = re.search(rf"^{re.escape(version)} [^\n]*\bchecksum:([0-9a-f]{{64}})", listed, re.M) if isinstance(listed, str) else None
        if line:
            facts.hash = ("SHA-256", line[1])
            facts.sources.append("rubygems.org")
        if not _still_needed(facts, needs):
            return
    data = http.get(f"https://rubygems.org/api/v2/rubygems/{_seg(name)}/versions/{_seg(version)}.json")
    if not isinstance(data, dict):
        return
    facts.sources.append("rubygems.org")
    if not facts.licenses:
        facts.licenses = [x for x in data.get("licenses") or [] if isinstance(x, str)]
    authors = data.get("authors")
    if isinstance(authors, str) and authors.strip():
        facts.authors = [a.strip() for a in authors.split(",") if a.strip()]
        facts.supplier = facts.supplier or ", ".join(facts.authors)[:_MAX_TEXT]
    sha = data.get("sha")
    if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
        facts.hash = ("SHA-256", sha)


def _nuget(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    lower, version = name.lower(), version.lower()
    if "hash" in needs and not facts.hash and (digest := _nuget_hash(lower, version, http)):
        facts.hash = digest
        facts.sources.append("nuget.org")
        if not _still_needed(facts, needs):
            return
    root = None
    for base in _nuget_bases(http):
        package = f"{base}/{_seg(lower)}/{_seg(version)}"
        text = http.get(f"{package}/{_seg(lower)}.nuspec", accept_json=False)
        root = _xml(text) if isinstance(text, str) else None
        if root is not None:
            break
    if root is None:
        return
    here = base == _NUGET
    facts.sources.append("nuget.org" if here else urlparse(base).hostname or "")  # listed once in the end
    metadata = root.find("{*}metadata")
    if metadata is None:
        return
    license_node = metadata.find("{*}license")
    if (
        not facts.licenses
        and license_node is not None
        and license_node.get("type") == "expression"
        and license_node.text
    ):
        facts.licenses = [license_node.text.strip()]
    if not facts.licenses and "license" in needs:
        archive = f"{package}/{_seg(lower)}.{_seg(version)}.nupkg"
        if found := _nuget_license(metadata, archive, version, http, lower if here else None):
            facts.licenses = [found]
            link = _text(metadata, "licenseUrl") or ""
            if re.fullmatch(r"https?://\S{4,500}", link) and link != "https://aka.ms/deprecateLicenseUrl":
                facts.license_url = re.sub(r"^http:", "https:", link)
            elif here:  # nuget.org shows the file in the package
                facts.license_url = f"https://www.nuget.org/packages/{_seg(name)}/{_seg(version)}/License"
    authors = _text(metadata, "authors")
    owners = _text(metadata, "owners")
    if authors:
        facts.authors = [authors]
    if owners or authors:
        facts.supplier = (authors or owners or "")[:_MAX_TEXT]


def _nuget_bases(http: _Asker) -> Iterator[str]:
    """Where packages are: nuget.org, then the project's other public feeds, whose index says where."""
    yield _NUGET
    yield from (base for _, base in nuget_bases(http.get, http.feeds))


def nuget_bases(get: Callable[[str], Any], feeds: Sequence[str]) -> Iterator[tuple[str, str]]:
    """Where these feeds keep their packages: the feed, and the address."""
    for feed in feeds[:_MAX_FEEDS]:
        for resource in _dict(get(feed)).get("resources") or []:
            kind, address = _dict(resource).get("@type"), _dict(resource).get("@id")
            if str(kind).startswith("PackageBaseAddress/") and str(address).startswith("https://"):
                yield feed, str(address).rstrip("/")
                break


def _nuget_license(metadata: Any, archive: str, version: str, http: _Asker, name: str | None = None) -> str | None:
    """The licence of a package that does not give its SPDX id.

    The nearest evidence decides: the file it names, the page it links to, a
    licence file it holds, and last the one in its repository, as it was at
    that release. A licence we do not recognise is not overruled by the next.
    When that release has no tag, a later one of ``name`` on nuget.org that has
    the same link and a known commit tells what the link led to.
    """
    stated = metadata.find("{*}license")
    if stated is not None and stated.get("type") == "file" and stated.text:
        return _license_named(http.file_in(archive, stated.text.strip()))
    link = _text(metadata, "licenseUrl") or ""
    if _MICROSOFT_TERMS.match(link):
        return _MICROSOFT
    linked = _GITHUB_LICENSE.fullmatch(link)
    if linked and (text := http.page(f"https://raw.githubusercontent.com/{linked[1] or linked[2]}/{linked[3]}")):
        return _license_named(text)
    if texts := http.licenses_in(archive):
        names = {_license_named(t) for t in texts}
        return names.pop() if len(names) == 1 else None
    # Terms on a page of its own may not be those of the repository.
    if link and not linked and not _GITHUB_REPOSITORY.match(link):
        return None
    node = metadata.find("{*}repository")
    source = node.get("url") if node is not None else None
    commit = node.get("commit") if node is not None else None
    repository = next(
        (m for url in (source, link, _text(metadata, "projectUrl")) if (m := _GITHUB_REPOSITORY.match(url or ""))), None
    )
    if repository is None:
        return None
    path = f"https://raw.githubusercontent.com/{repository[1]}/{repository[2].removesuffix('.git')}"
    exact = commit if source and commit and re.fullmatch(r"[0-9a-f]{40}", commit) else None
    names_ = dict.fromkeys([*([linked[3].rpartition("/")[2]] if linked else []), *_LICENSE_NAMES])
    places = [f"{path}/{ref}/{file}" for ref in ([exact] if exact else [f"v{_seg(version)}", _seg(version)]) for file in names_]
    for number, place in enumerate(places):
        if number == 1:  # each takes a while to say it has none
            with ThreadPoolExecutor(len(places)) as pool:
                list(pool.map(http.page, places[1:]))
        if text := http.page(place):
            return _license_named(text)
    for later in _later_releases(name, version, http) if name and linked else ():
        node = later.find("{*}repository")
        at = node.get("commit") if node is not None else None
        if _text(later, "licenseUrl") != link:
            break
        if at and re.fullmatch(r"[0-9a-f]{40}", at):
            return next((_license_named(t) for f in names_ if (t := http.page(f"{path}/{at}/{f}"))), None)
    return None


def _later_releases(name: str, version: str, http: _Asker) -> Iterator[Any]:
    """The descriptions of the next few releases of a package."""
    listed = _dict(http.get(f"{_NUGET}/{_seg(name)}/index.json")).get("versions") or []
    versions = [v for v in listed if isinstance(v, str)]
    following = versions[versions.index(version) + 1 :] if version in versions else []
    for later in [v for v in following if "-" not in v][:_MAX_LATER]:
        text = http.get(f"{_NUGET}/{_seg(name)}/{_seg(later)}/{_seg(name)}.nuspec", accept_json=False)
        root = _xml(text) if isinstance(text, str) else None
        if root is not None and (metadata := root.find("{*}metadata")) is not None:
            yield metadata


_NUGET = "https://api.nuget.org/v3-flatcontainer"
_MAX_FEEDS = 24
_MAX_LATER = 5
_MICROSOFT = "Microsoft Software License Terms"
#: Pages with those terms, each under its own title. The links outlived some of the pages.
_MICROSOFT_TERMS = re.compile(
    r"(?i)https?://(?:(?:www\.)?visualstudio\.com/(?:[\w-]+/)?(?:support/legal|license-terms)/mt\d+"
    r"|visualstudio\.microsoft\.com/license-terms/|(?:www\.)?microsoft\.com/web/webpi/eula/net_library_eula_"
    r"|dotnet\.microsoft\.com/(?:[\w-]+/)?dotnet_library_license\.htm"
    r"|go\.microsoft\.com/fwlink/\?linkid=(?:529443|831109)$|aka\.ms/AA43ofb$)"
)
#: Terms with no SPDX id, by how they begin.
_OTHER_TERMS = (
    (re.compile(r"microsoft software license terms"), _MICROSOFT),
    (re.compile(r"by accessing the duende products code here"), "Duende Software License"),
    (re.compile(r"by accessing code under the \[?lucky penny software github organization.*\(rpl1\.5\) license"),
     "Reciprocal Public License 1.5 or Lucky Penny Software License"),
    (re.compile(r"[\w.-]+ is (?:in the )?public domain\.?(?: https?://\S+)?$"), "Public Domain"),
)  # fmt: skip


def _license_named(text: str | None) -> str | None:
    """The SPDX id of the licence ``text`` is, or the name of terms that have none."""
    if not text:
        return None
    start = " ".join(text[:2000].lstrip("\ufeff").split()).lower()
    return license_of_text(text) or next((name for wording, name in _OTHER_TERMS if wording.match(start)), None)


def _nuget_hash(name: str, version: str, http: _Asker) -> tuple[str, str] | None:
    """The digest of the package file, as nuget.org sends it along with the file, or else from its catalogue."""
    headers = http.headers(f"{_NUGET}/{_seg(name)}/{_seg(version)}/{_seg(name)}.{_seg(version)}.nupkg")
    if headers is None:  # not a package of nuget.org
        return None
    if digest := _sha512(headers.get("x-ms-meta-sha512")):
        return digest
    listing = http.get(f"https://api.nuget.org/v3/registration5-gz-semver2/{_seg(name)}/{_seg(version)}.json")
    address = listing.get("catalogEntry") if isinstance(listing, dict) else None
    if not isinstance(address, str) or not _NUGET_CATALOGUE.fullmatch(address):
        return None
    entry = _dict(http.get(address))
    return _sha512(entry.get("packageHash")) if entry.get("packageHashAlgorithm") == "SHA512" else None


def _sha512(text: Any) -> tuple[str, str] | None:
    """A digest written in base64."""
    try:
        raw = base64.b64decode(str(text), validate=True)
    except ValueError:
        return None
    return ("SHA-512", raw.hex()) if len(raw) == 64 else None


def maven_addresses(namespace: str | None, name: str, version: str) -> list[str]:
    """Where a release's files can be, without the ending, in the order to ask. A ``-SNAPSHOT`` is nowhere."""
    if not namespace or version.endswith("-SNAPSHOT"):
        return []
    path = f"{'/'.join(_seg(p) for p in namespace.split('.'))}/{_seg(name)}/{_seg(version)}/{_seg(name)}-{_seg(version)}"
    google = _GOOGLE_GROUPS.fullmatch(namespace) is not None
    return [*([f"https://dl.google.com/android/maven2/{path}"] if google else []), f"https://repo1.maven.org/maven2/{path}"]


def _inherited_license(root: Any, http: _Asker) -> list[str]:
    """The licence of the nearest parent that states one, as Maven gives it to a package that states none."""
    for _ in range(_MAX_PARENTS):
        parent = root.find("{*}parent")
        group, name, version = (_text(parent, tag) for tag in ("groupId", "artifactId", "version"))
        if not group or not name or not version or not re.fullmatch(r"[\w.+-]+", f"{group}{name}{version}"):
            return []
        for base in maven_addresses(group, name, version):
            text = http.get(f"{base}.pom", accept_json=False)
            if (root := _xml(text) if isinstance(text, str) else None) is not None:
                break
        if root is None:
            return []
        if found := _pom_licenses(root):
            return found
    return []


def _pom_licenses(root: Any) -> list[str]:
    return [n for lic in root.iterfind("{*}licenses/{*}license") if (n := _text(lic, "name"))]


def _maven(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    bases = maven_addresses(namespace, name, version)
    if not bases:
        return
    base, root = bases[0], None
    if len(bases) > 1 or "supplier" in needs or ("license" in needs and not facts.licenses):
        path = base.split("/maven2/", 1)[1]
        for base in (*bases, *(f"{feed.rstrip('/')}/{path}" for feed in http.feeds)):
            text = http.get(f"{base}.pom", accept_json=False)
            root = _xml(text) if isinstance(text, str) else None
            if root is not None:
                break
    google = base.startswith("https://dl.google.com/")
    if root is not None:
        host = urlparse(base).hostname or ""
        facts.sources.append({"dl.google.com": "Google Maven", "repo1.maven.org": "Maven Central"}.get(host, host))
        facts.source_repo = facts.source_repo or repository_url(_text(root.find("{*}scm"), "url"))
        organization = _text(root.find("{*}organization"), "name")
        developers = [
            n
            for d in root.iterfind("{*}developers/{*}developer")
            if (n := _text(d, "name") or _text(d, "organization"))
        ]
        facts.authors = developers[:20]
        facts.supplier = (organization or ", ".join(developers[:5]) or ("Google" if google else ""))[:_MAX_TEXT] or None
        if not facts.licenses:
            facts.licenses = (_pom_licenses(root) or _inherited_license(root, http))[:1]
    if "hash" in needs:
        packaging = _text(root, "packaging") if root is not None else None
        archive = "aar" if packaging == "aar" else "jar"
        for ending, algorithm in ((".sha256", "SHA-256"), (".sha1", "SHA-1")) if google else ((".sha1", "SHA-1"),):
            digest = http.get(f"{base}.{archive}{ending}", accept_json=False)
            size = _HASH_LENGTHS[algorithm]
            if isinstance(digest, str) and (m := re.match(rf"\s*([0-9a-fA-F]{{{size}}})\b", digest)):
                facts.hash = (algorithm, m.group(1).lower())
                break


def _npm(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker) -> list[str]:
    """Fill ``facts``; a licence that is not SPDX is returned instead, for when deps.dev knows no better."""
    package = f"{namespace}/{name}" if namespace else name
    data = http.get(f"https://registry.npmjs.org/{_seg(package)}/{_seg(version)}")
    if not isinstance(data, dict):
        return []
    facts.sources.append("npmjs.org")
    stated = _npm_licenses(data)
    # Anything that is not SPDX is left to deps.dev, which may know the id.
    if not facts.licenses and len(stated) == 1 and stated[0].upper() not in ("NONE", "NOASSERTION") and is_valid_spdx_license(stated[0]):
        facts.licenses = stated
    repository = data.get("repository")
    facts.source_repo = facts.source_repo or repository_url(repository.get("url") if isinstance(repository, dict) else repository)
    author = data.get("author")
    author_name = author.get("name") if isinstance(author, dict) else author if isinstance(author, str) else None
    maintainers = [
        m["name"] for m in data.get("maintainers") or [] if isinstance(m, dict) and isinstance(m.get("name"), str)
    ]
    if isinstance(author_name, str) and author_name.strip():
        facts.authors = [re.sub(r"\s*[<(].*$", "", author_name).strip()[:_MAX_TEXT]]
    if facts.supplier is None:
        facts.supplier = (facts.authors[0] if facts.authors else ", ".join(maintainers[:5])) or None
        if not facts.authors:
            facts.supplier_source = SOURCE_REGISTRY_MAINTAINERS
    integrity = (data.get("dist") or {}).get("integrity") if isinstance(data.get("dist"), dict) else None
    if isinstance(integrity, str) and integrity.startswith("sha512-"):
        import binascii

        try:
            raw = base64.b64decode(integrity[7:], validate=True)
        except (binascii.Error, ValueError):
            raw = b""
        if len(raw) == 64:
            facts.hash = ("SHA-512", raw.hex())
    return stated


def _npm_licenses(data: dict[str, Any]) -> list[str]:
    """``license``, or the older ``license`` object and ``licenses`` list, as their names."""
    value = data.get("license") or data.get("licenses")
    types = [v.get("type") if isinstance(v, dict) else v for v in (value if isinstance(value, list) else [value])]
    names = [n for n in types if isinstance(n, str) and n.strip()]
    if len(names) > 1 and all(is_valid_spdx_license(n) for n in names):
        return [" OR ".join(f"({n})" if " " in n else n for n in names)]  # npm documents the list as a choice
    return names


def _hex(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    data = http.get(f"https://hex.pm/api/packages/{_seg(name)}")
    if not isinstance(data, dict):
        return
    facts.sources.append("hex.pm")
    meta = _dict(data.get("meta"))
    facts.licenses = facts.licenses or [x for x in meta.get("licenses") or [] if isinstance(x, str)]
    owners = [
        o["username"] for o in data.get("owners") or [] if isinstance(o, dict) and isinstance(o.get("username"), str)
    ]
    maintainers = [m for m in meta.get("maintainers") or [] if isinstance(m, str)]
    facts.authors = maintainers[:20]
    facts.supplier = ", ".join(owners[:5] or maintainers[:5])[:_MAX_TEXT] or None
    if owners:
        facts.supplier_source = SOURCE_REGISTRY_MAINTAINERS
    if "hash" in needs:
        release = http.get(f"https://hex.pm/api/packages/{_seg(name)}/releases/{_seg(version)}")
        checksum = release.get("checksum") if isinstance(release, dict) else None
        if isinstance(checksum, str) and re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
            facts.hash = ("SHA-256", checksum.lower())


def _pub(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    # pub.dev reports licence and publisher for the package (its latest version), not per version.
    data = http.get(f"https://pub.dev/api/packages/{_seg(name)}/score")
    tags = data.get("tags") if isinstance(data, dict) else None
    if not isinstance(tags, list):
        return
    facts.sources.append("pub.dev")
    for tag in tags:
        if not isinstance(tag, str):
            continue
        if tag.startswith("publisher:") and not facts.supplier:
            facts.supplier = facts.publisher = tag.split(":", 1)[1][:_MAX_TEXT]
            facts.supplier_url = f"https://pub.dev/publishers/{facts.supplier}"
        elif tag.startswith("license:") and not facts.licenses:
            spdx = _spdx_case(tag.split(":", 1)[1])
            if spdx:
                facts.licenses = [spdx]


def _cocoapods(
    facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]
) -> None:
    shard = "/".join(hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()[:3])
    data = http.get(
        f"https://cdn.jsdelivr.net/cocoa/Specs/{shard}/{_seg(name)}/{_seg(version)}/{_seg(name)}.podspec.json"
    )
    if not isinstance(data, dict):
        return
    facts.sources.append("CocoaPods Specs")
    license_value = data.get("license")
    license_type = license_value.get("type") if isinstance(license_value, dict) else license_value
    if isinstance(license_type, str) and not facts.licenses:
        facts.licenses = [license_type]
    authors = data.get("authors")
    names = list(authors) if isinstance(authors, dict) else [authors] if isinstance(authors, str) else []
    names = [n for n in names if isinstance(n, str) and n.strip()]
    facts.authors = names[:20]
    facts.supplier = ", ".join(names[:5])[:_MAX_TEXT] or None


def _swift(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    if "license" in needs and namespace:
        exact = re.fullmatch(r"[0-9a-f]{40}", version) is not None
        refs = [version] if exact else [version, f"v{version}", "HEAD"]
        if found := repository_license(f"https://{namespace.lower()}/{name}", refs, http):
            facts.licenses = [found]
            facts.sources.append("source repository")


_CONAN_INDEX = "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/"


def _conan(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Asker, needs: set[str]) -> None:
    """Licence and home page from the ConanCenter recipe that builds ``version``."""
    text = http.get(f"{_CONAN_INDEX}{_seg(name)}/config.yml", accept_json=False)
    if not isinstance(text, str):
        return
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    try:
        config = YAML(typ="safe", pure=True).load(text[:1_000_000])
    except YAMLError:
        return
    versions = config.get("versions") if isinstance(config, dict) else None
    if not isinstance(versions, dict):
        return
    entry = versions.get(version)
    folders = {e.get("folder") for e in versions.values() if isinstance(e, dict)}
    # A version ConanCenter has since dropped: its recipe was the one folder all versions share.
    folder = entry.get("folder") if isinstance(entry, dict) else (folders.pop() if len(folders) == 1 else None)
    if not isinstance(folder, str) or not re.fullmatch(r"[\w.-]+", folder):
        return
    recipe = http.get(f"{_CONAN_INDEX}{_seg(name)}/{_seg(folder)}/conanfile.py", accept_json=False)
    if not isinstance(recipe, str):
        return
    facts.sources.append("ConanCenter")
    m = re.search(r"^\s*license\s*=\s*(\([^)]*\)|[\"'][^\"']+[\"'])", recipe, re.M)
    if m and not facts.licenses:
        facts.licenses = re.findall(r"[\"']([^\"']+)[\"']", m.group(1))[:5]
    homepage = re.search(r"^\s*homepage\s*=\s*[\"']([^\"']+)[\"']", recipe, re.M)
    if homepage:
        facts.source_repo = homepage.group(1)
        host = (urlparse(homepage.group(1)).hostname or "").lower()
        if host and host not in _FORGES:
            facts.supplier, facts.supplier_url = host[:_MAX_TEXT], f"https://{host}"
            facts.supplier_source = SOURCE_HOMEPAGE


_REGISTRIES: dict[str, Any] = {
    "conan": _conan,
    "gem": _rubygems,
    "nuget": _nuget,
    "maven": _maven,
    "hex": _hex,
    "pub": _pub,
    "cocoapods": _cocoapods,
    "swift": _swift,
    **HANDLERS,
}


# ------------------------------------------------------------------ helpers


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _spdx_case(value: str) -> str | None:
    """A case-folded SPDX id (``bsd-3-clause``) in its canonical spelling, if it is one."""
    if not is_valid_spdx_license(value):
        return None
    return normalize_license_expression(value) or None


def _xml(text: str) -> Any:
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        return etree.fromstring(text.encode(), parser)
    except (etree.XMLSyntaxError, ValueError):
        return None


def _text(node: Any, tag: str) -> str | None:
    found = node.find(f"{{*}}{tag}") if node is not None else None
    return found.text.strip()[:_MAX_TEXT] if found is not None and found.text and found.text.strip() else None
