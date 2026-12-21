"""Look up a package's licence, supplier and archive digest in public registries.

Used by :mod:`sbombox_core.generate.complete` to fill what a lockfile does not
record. One lookup per package, in this order, stopping when nothing is missing:

* deps.dev (``api.deps.dev/v3``) for licences, and the source repository that
  names a supplier when the registry does not: npm, Go, Maven, Cargo, NuGet,
  RubyGems.
* The ecosystem's own registry for authors, publishers and archive digests:
  RubyGems, NuGet (nuspec), Maven Central (POM and ``.jar.sha1``), npm,
  Hex, pub.dev, the CocoaPods spec CDN, ConanCenter's recipes (Conan's
  default remote), and GitHub's licence API for Swift packages on GitHub.

When no registry names a supplier, the owner of the package's source
repository on a public forge (``github.com/serde-rs`` for serde) is used, or
for Go and Swift the host of the module path.

Every URL is built from escaped path segments, every request has a timeout
and redirects are not followed. A network failure raises
:class:`RegistryUnreachableError` so the caller can stop; a host that rate-limits
raises :class:`HostThrottledError` so the caller can stop asking that host only.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from sbombox_core.enrich import _seg
from sbombox_core.util.licenses import is_valid_spdx_license, normalize_license_expression

if TYPE_CHECKING:
    import threading

__all__ = ["HostThrottledError", "PackageFacts", "RegistryUnreachableError", "lookup", "REGISTRY_TYPES", "USER_AGENT"]

USER_AGENT = "sbombox (+https://sbombox.com)"
#: purl types this module can look up.
REGISTRY_TYPES = frozenset(
    {"npm", "golang", "maven", "cargo", "nuget", "gem", "hex", "pub", "cocoapods", "swift", "conan"}
)
_DEPS_DEV_SYSTEMS = {
    "npm": "npm",
    "golang": "go",
    "maven": "maven",
    "cargo": "cargo",
    "nuget": "nuget",
    "gem": "rubygems",
}
#: Hosts whose path starts with an owner (user or organisation).
_FORGES = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}
_MAX_TEXT = 200


class RegistryUnreachableError(Exception):
    """The network failed: stop all lookups."""


class HostThrottledError(Exception):
    """A host refused with a rate limit: stop asking it."""

    def __init__(self, host: str) -> None:
        super().__init__(host)
        self.host = host


@dataclass
class PackageFacts:
    """What the registries say about one release."""

    licenses: list[str] = field(default_factory=list)
    supplier: str | None = None
    supplier_url: str | None = None
    authors: list[str] = field(default_factory=list)
    publisher: str | None = None
    #: ``(algorithm, hex digest)`` of the published archive.
    hash: tuple[str, str] | None = None
    #: The source repository deps.dev or the registry links to.
    source_repo: str | None = None
    #: Where each fact came from, e.g. ``["deps.dev", "rubygems.org"]``.
    sources: list[str] = field(default_factory=list)


class _Http:
    """A client wrapper that turns transport errors and rate limits into stops."""

    def __init__(self, client: Any, throttled: set[str], lock: threading.Lock) -> None:
        self.client = client
        self.throttled = throttled
        self.lock = lock

    def get(self, url: str, *, accept_json: bool = True) -> Any:
        import httpx

        host = urlparse(url).hostname or ""
        with self.lock:
            if host in self.throttled:
                return None
        try:
            resp = self.client.get(url)
        except httpx.TransportError as exc:
            raise RegistryUnreachableError(f"{host}: {exc}") from exc
        if resp.status_code == 429 or (resp.status_code == 403 and host == "api.github.com"):
            with self.lock:
                self.throttled.add(host)
            raise HostThrottledError(host)
        if resp.status_code != 200:
            return None
        if not accept_json:
            return resp.text
        try:
            return resp.json()
        except ValueError:
            return None


def lookup(
    purl_type: str, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]
) -> PackageFacts:
    """Facts about ``name@version``. ``needs`` is a subset of ``{"license", "supplier", "hash"}``."""
    facts = PackageFacts()
    system = _DEPS_DEV_SYSTEMS.get(purl_type)
    # deps.dev for licences; for a supplier only where the registry names none (via the source repository).
    if system and ("license" in needs or ("supplier" in needs and purl_type in ("cargo", "golang", "maven"))):
        _deps_dev(facts, system, purl_type, namespace, name, version, http)
    handler = _REGISTRIES.get(purl_type)
    if handler is not None and _still_needed(facts, needs):
        handler(facts, namespace, name, version, http, needs)
    if facts.supplier is None and facts.source_repo:
        _supplier_from_url(facts, facts.source_repo)
    if facts.supplier is None and purl_type in ("golang", "swift"):
        _supplier_from_path(facts, f"{namespace}/{name}" if namespace else name)
    return facts


def _still_needed(facts: PackageFacts, needs: set[str]) -> bool:
    return bool(
        ("license" in needs and not facts.licenses)
        or ("supplier" in needs and not facts.supplier)
        or ("hash" in needs and not facts.hash)
    )


# ------------------------------------------------------------------ deps.dev


def _deps_dev(
    facts: PackageFacts, system: str, purl_type: str, namespace: str | None, name: str, version: str, http: _Http
) -> None:
    full = name
    if namespace:
        full = f"{namespace}:{name}" if purl_type == "maven" else f"{namespace}/{name}"
    data = http.get(f"https://api.deps.dev/v3/systems/{system}/packages/{_seg(full)}/versions/{_seg(version)}")
    if not isinstance(data, dict):
        return
    licenses = [x for x in data.get("licenses") or [] if isinstance(x, str) and x != "non-standard"]
    if licenses:
        facts.licenses = licenses
        facts.sources.append("deps.dev")
    for link in data.get("links") or []:
        if isinstance(link, dict) and link.get("label") == "SOURCE_REPO" and isinstance(link.get("url"), str):
            facts.source_repo = link["url"]
            break


def _supplier_from_url(facts: PackageFacts, url: str) -> None:
    """The owner of a forge repository (``https://github.com/serde-rs/serde`` -> ``serde-rs``)."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower()
    owner = parsed.path.strip("/").split("/")[0] if parsed.path.strip("/") else ""
    owner = re.sub(r"\.git$", "", owner)
    if host in _FORGES and owner and re.fullmatch(r"[\w.-]+", owner):
        facts.supplier, facts.supplier_url = owner[:_MAX_TEXT], f"https://{host}/{owner}"
        facts.sources.append("source repository")


def _supplier_from_path(facts: PackageFacts, path: str) -> None:
    """A Go module or Swift package path's owner: ``github.com/google/uuid`` -> ``google``, else the host."""
    parts = path.split("/")
    if len(parts) >= 3 and parts[0].lower() in _FORGES:
        _supplier_from_url(facts, "/".join(parts[:3]))
    elif parts and "." in parts[0]:
        facts.supplier, facts.supplier_url = parts[0][:_MAX_TEXT], f"https://{parts[0]}"
        facts.sources.append("module path")


# ------------------------------------------------------------------ registries


def _rubygems(
    facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]
) -> None:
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


def _nuget(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
    lower = name.lower()
    text = http.get(
        f"https://api.nuget.org/v3-flatcontainer/{_seg(lower)}/{_seg(version.lower())}/{_seg(lower)}.nuspec",
        accept_json=False,
    )
    if not isinstance(text, str):
        return
    root = _xml(text)
    if root is None:
        return
    facts.sources.append("nuget.org")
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
    authors = _text(metadata, "authors")
    owners = _text(metadata, "owners")
    if authors:
        facts.authors = [authors]
    if owners or authors:
        facts.supplier = (owners or authors or "")[:_MAX_TEXT]


def _maven(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
    if not namespace:
        return
    base = (
        "https://repo1.maven.org/maven2/"
        + "/".join(_seg(p) for p in namespace.split("."))
        + f"/{_seg(name)}/{_seg(version)}/"
    )
    stem = f"{_seg(name)}-{_seg(version)}"
    if "supplier" in needs or ("license" in needs and not facts.licenses):
        text = http.get(base + f"{stem}.pom", accept_json=False)
        root = _xml(text) if isinstance(text, str) else None
        if root is not None:
            facts.sources.append("Maven Central")
            organization = _text(root.find("{*}organization"), "name")
            developers = [
                n
                for d in root.iterfind("{*}developers/{*}developer")
                if (n := _text(d, "name") or _text(d, "organization"))
            ]
            facts.authors = developers[:20]
            facts.supplier = organization or ", ".join(developers[:5]) or None
            if facts.supplier:
                facts.supplier = facts.supplier[:_MAX_TEXT]
            if not facts.licenses:
                names = [n for lic in root.iterfind("{*}licenses/{*}license") if (n := _text(lic, "name"))]
                facts.licenses = names[:1]
    if "hash" in needs:
        sha1 = http.get(base + f"{stem}.jar.sha1", accept_json=False)
        if isinstance(sha1, str) and (m := re.match(r"\s*([0-9a-fA-F]{40})\b", sha1)):
            facts.hash = ("SHA-1", m.group(1).lower())


def _npm(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
    package = f"{namespace}/{name}" if namespace else name
    data = http.get(f"https://registry.npmjs.org/{_seg(package)}/{_seg(version)}")
    if not isinstance(data, dict):
        return
    facts.sources.append("npmjs.org")
    license_value = data.get("license")
    if not facts.licenses and isinstance(license_value, str):
        facts.licenses = [license_value]
    author = data.get("author")
    author_name = author.get("name") if isinstance(author, dict) else author if isinstance(author, str) else None
    maintainers = [
        m["name"] for m in data.get("maintainers") or [] if isinstance(m, dict) and isinstance(m.get("name"), str)
    ]
    if isinstance(author_name, str) and author_name.strip():
        facts.authors = [re.sub(r"\s*[<(].*$", "", author_name).strip()[:_MAX_TEXT]]
    facts.supplier = (facts.authors[0] if facts.authors else ", ".join(maintainers[:5])) or None
    integrity = (data.get("dist") or {}).get("integrity") if isinstance(data.get("dist"), dict) else None
    if isinstance(integrity, str) and integrity.startswith("sha512-"):
        import base64
        import binascii

        try:
            raw = base64.b64decode(integrity[7:], validate=True)
        except (binascii.Error, ValueError):
            raw = b""
        if len(raw) == 64:
            facts.hash = ("SHA-512", raw.hex())


def _hex(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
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
    if "hash" in needs:
        release = http.get(f"https://hex.pm/api/packages/{_seg(name)}/releases/{_seg(version)}")
        checksum = release.get("checksum") if isinstance(release, dict) else None
        if isinstance(checksum, str) and re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
            facts.hash = ("SHA-256", checksum.lower())


def _pub(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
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
    facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]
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


def _swift(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
    if "license" not in needs or not namespace or not namespace.lower().startswith("github.com/"):
        return
    owner = namespace.split("/", 1)[1]
    data = http.get(f"https://api.github.com/repos/{_seg(owner)}/{_seg(name)}/license")
    spdx = (data.get("license") or {}).get("spdx_id") if isinstance(data, dict) else None
    if isinstance(spdx, str) and spdx != "NOASSERTION":
        facts.licenses = [spdx]
        facts.sources.append("GitHub")


_CONAN_INDEX = "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/"


def _conan(facts: PackageFacts, namespace: str | None, name: str, version: str, http: _Http, needs: set[str]) -> None:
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


_REGISTRIES: dict[str, Any] = {
    "conan": _conan,
    "gem": _rubygems,
    "nuget": _nuget,
    "maven": _maven,
    "npm": _npm,
    "hex": _hex,
    "pub": _pub,
    "cocoapods": _cocoapods,
    "swift": _swift,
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
