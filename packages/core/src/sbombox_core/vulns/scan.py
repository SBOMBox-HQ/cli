"""Find the known vulnerabilities and the end of support of an SBOM's packages, on this machine.

The SBOM itself goes nowhere. Three public sources are asked:

* **OSV** (``api.osv.dev``) is sent the names and versions of packages, except
  those the caller withholds.
* **CISA's list of exploited vulnerabilities** and **endoflife.date** are
  downloaded whole, so they learn nothing about the SBOM.
"""

from __future__ import annotations

import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from sbombox_core.enrich.client import RegistryClient, RegistryUnreachableError
from sbombox_core.model.component import ComponentType
from sbombox_core.util.cpes import cpe_product, known_product, known_repositories
from sbombox_core.util.links import repository_url
from sbombox_core.util.purl import parse_purl
from sbombox_core.vulns import severity, versions
from sbombox_core.vulns.packages import (
    NAMED_TYPES,
    action_of,
    advisory_names,
    bounded_ranges,
    covers_release,
    distro_package,
    fixed_version,
    last_known_affected,
    osv_queries,
    runtime_of,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from sbombox_core.enrich.cache import LookupCache
    from sbombox_core.model.component import Component
    from sbombox_core.model.sbom import Sbom

__all__ = ["Finding", "LEVELS", "ScanResult", "SupportNotice", "scan"]

_OSV = "https://api.osv.dev/v1"
_KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
_SUPPORT = "https://endoflife.date/api/v1/products/full"
#: OSV answers a few hundred questions about Linux packages in one request only after several seconds.
_BATCH = 100
_MAX_PAGES = 20
_READERS = 24
_DAY = 24 * 3600
_COMMIT = re.compile(r"[0-9a-f]{40}")
_RELEASE = re.compile(r"[a-zA-Z]*[-_]?\d+(?:\.\d+)+[\w.+-]*(?:#\d+)?")
#: Where the version numbers in a record made from a CVE come from, if they are ones to compare with.
_NUMBERED = {"CPE_RANGE", "CPE_STRING", "AFFECTED_FIELD"}
#: From worst to least; ``UNKNOWN`` is one nobody has rated.
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
#: Bower packages that are the npm package of the same name.
_BOWER = {
    "jquery", "jquery-ui", "bootstrap", "angular", "handlebars", "lodash", "underscore", "backbone", "moment", "marked", "d3",
    "select2", "datatables", "ckeditor", "tinymce", "highlightjs", "knockout", "vue", "react", "dompurify", "mustache",
}  # fmt: skip
#: Languages whose repository is the package.
_BY_REPOSITORY = {"github", "bitbucket", "generic", "vcpkg", "conan", "conda"}
#: Conda packages built from a Python one of another name.
_CONDA_PYTHON = {"pytorch": "torch", "msgpack-python": "msgpack", "matplotlib-base": "matplotlib", "pytorch-lightning": "pytorch-lightning"}
#: Maven packages that are most of Tomcat. Its advisories reach their own names weeks later, or not at all.
_TOMCAT = {"org.apache.tomcat.embed/tomcat-embed-core", "org.apache.tomcat/tomcat-catalina", "org.apache.tomcat/tomcat"}
#: What Tomcat's advisories call the parts that ``tomcat-embed-core`` does not have.
_NOT_EMBEDDED = re.compile(r"\bexamples?\b|EncryptInterceptor|\bJasper\b|\bJSTL\b", re.I)
#: A distribution's record of a CVE, and its advisories about several.
_DISTRO_CVE = re.compile(r"(?:DEBIAN|ALPINE|UBUNTU|ECHO|MINIMOS)-(CVE-\d+-\d+)")
_SYSTEMS = {"alpine": "alpine-linux", "rhel": "rhel", "redhat": "rhel", "rocky": "rocky-linux", "amzn": "amazon-linux",
            "ol": "oracle-linux", "sles": "sles", "opensuse-leap": "opensuse"}  # fmt: skip


@dataclass
class Finding:
    """One vulnerability of one package."""

    id: str
    package: str
    version: str
    purl: str
    level: str = "UNKNOWN"
    score: float | None = None
    summary: str = ""
    #: The lowest version without it, when there is one.
    fixed: str = ""
    aliases: list[str] = field(default_factory=list)
    #: The CVEs a distribution's advisory about several fixes.
    covers: list[str] = field(default_factory=list)
    #: On CISA's list of vulnerabilities known to be exploited.
    exploited: bool = False
    #: The software works without the package, or whoever runs it brings it.
    optional: bool = False

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"


@dataclass
class SupportNotice:
    """A product whose version no longer gets security fixes, or soon will not."""

    product: str
    package: str
    version: str
    purl: str
    ended: bool
    #: When support ends or ended, if a date is known.
    on: date | None = None
    latest: str = ""
    url: str = ""


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    support: list[SupportNotice] = field(default_factory=list)
    #: Packages looked up.
    checked: int = 0
    #: Packages not looked up, by reason.
    unchecked: dict[str, int] = field(default_factory=dict)
    #: What could not be downloaded, for the user.
    problems: list[str] = field(default_factory=list)

    def count(self) -> dict[str, int]:
        found = Counter(f.level for f in self.findings)
        return {level: found[level] for level in LEVELS if found[level]}


def scan(
    sbom: Sbom,
    *,
    client: Any = None,
    cache: LookupCache | None = None,
    withheld: Callable[[Component], str | None] = lambda _: None,
    support: bool = True,
    support_days: int = 180,
    today: date | None = None,
) -> ScanResult:
    """The known vulnerabilities of ``sbom``'s packages, and those out of support.

    ``withheld`` gives the reason a package must not be asked about, or
    ``None``. Support that ends within ``support_days`` is reported as well.
    Raises :class:`RegistryUnreachableError` when OSV cannot be reached.
    """
    result = ScanResult()
    today = today or date.today()
    components = _unique(sbom)
    with RegistryClient(client) as http, ThreadPoolExecutor(_READERS) as pool:
        asked: list[tuple[Component, list[dict[str, Any]]]] = []
        unchecked: Counter[str] = Counter()
        for component in components:
            if reason := withheld(component):
                unchecked[f"private ({reason})"] += 1
            elif queries := _queries(component):
                asked.append((component, queries))
            else:
                unchecked[_why_not(component)] += 1
        answers = iter(_vulnerabilities([q for _, queries in asked for q in queries], http, pool))
        known: list[tuple[Component, dict[str, bool]]] = []
        for component, queries in asked:
            ids: dict[str, bool] = {}
            found = [next(answers) for _ in queries]
            if all(advisories is None for advisories in found):
                unchecked["not a package URL OSV can read"] += 1
                continue
            for query, advisories in zip(queries, found, strict=True):
                for advisory in advisories or ():
                    ids[advisory] = ids.get(advisory, False) or "version" in query or "commit" in query
            known.append((component, ids))
        result.checked, result.unchecked = len(known), dict(unchecked.most_common())
        records = _records({i for _, ids in known for i in ids}, http, cache, pool)
        for component, ids in known:
            about = [records.get(i) or _slim({"id": i}) for i in ids]
            if (action := action_of(component)) is not None:
                about = [r for r in about if any(versions.in_ranges(action[1], a["ranges"]) for a in r["affected"])]
            elif product := _library(component):
                about = [
                    r for r, sure in zip(about, ids.values(), strict=True) if _affects(r, component, product, sure)
                ]
            else:
                about = [r for r in about if not _is_past(r, component) and _is_for_release(r, component)]
                if (component.purl or "").startswith("pkg:maven/") and component.name.startswith("tomcat-"):
                    about = [r for r in about if not (r["id"].startswith("BIT-") and _NOT_EMBEDDED.search(r["summary"]))]
            abandoned = [r for r in about if r["unmaintained"]]
            if abandoned and support:
                result.support.append(_abandoned(component, abandoned[0]))
            result.findings += _findings(component, [r for r in about if not r["unmaintained"]])
        if unread := {i for _, ids in known for i in ids} - set(records):
            result.problems.append(f"{len(unread)} advisories could not be read, so their severity is not known")
        _rate_from_cve(result.findings, http, cache, pool)
        _mark_exploited(result, http, cache, today)
        if support:
            _check_support(result, sbom, components, http, cache, today, support_days)
        if http.skipped_hosts:
            result.problems.append(f"{', '.join(http.skipped_hosts)} limited or blocked our requests, so some answers are missing")
        if http.unreachable_hosts:
            result.problems.append(
                f"{', '.join(http.unreachable_hosts)} did not answer every request, so something may be missing"
            )
    result.findings.sort(key=lambda f: (LEVELS.index(f.level), not f.exploited, -(f.score or 0), f.package, f.id))
    result.support.sort(key=lambda s: (not s.ended, s.on or date.min, s.product))
    return result


def _unique(sbom: Sbom) -> list[Component]:
    found: dict[str, Component] = {}
    for component in sbom.walk_components():
        if component.purl:
            found.setdefault(component.purl, component)
    return list(found.values())


# ------------------------------------------------------------------ OSV


def _queries(component: Component) -> list[dict[str, Any]]:
    """What to ask OSV about a component; nothing when there is nothing to go by."""
    parsed = parse_purl(component.purl) if component.purl else None
    version = (parsed.version if parsed is not None else None) or component.version or ""
    if parsed is None or _unversioned(version):
        return []
    qualifiers = parsed.qualifiers if isinstance(parsed.qualifiers, dict) else {}
    if parsed.type in NAMED_TYPES:
        plain = (component.purl or "").split("?")[0].split("#")[0]
        queries = [{"package": {"purl": plain if parsed.version else f"{plain}@{version}"}}]
        if parsed.type == "maven" and f"{parsed.namespace}/{parsed.name}" in _TOMCAT:
            queries.append(_named("Bitnami", "tomcat", version))
        return queries
    if parsed.type == "julia":
        return [_named("Julia", parsed.name, version)]
    if parsed.type == "bower" and parsed.name.lower() in _BOWER:
        return [_named("npm", parsed.name.lower(), version)]
    if parsed.type == "conda" and re.match(r"(?:.*_)?py(?:h|\d)", str(qualifiers.get("build") or "")):
        return [_named("PyPI", _CONDA_PYTHON.get(parsed.name, parsed.name), version)]
    if parsed.type in ("deb", "apk", "rpm"):
        return [query for query in osv_queries(component.purl or "") if "ecosystem" in query["package"]]
    if parsed.type == "swift":
        return [_named("SwiftURL", f"{parsed.namespace}/{parsed.name}", version)]
    if (action := action_of(component)) is not None:
        # OSV does not compare the versions of actions, so all its advisories are asked for.
        return [_named("GitHub Actions", action[0], "")] if action[1] else []
    if parsed.type not in _BY_REPOSITORY:
        return []
    if _COMMIT.fullmatch(version):
        return [{"commit": version}]
    version = re.sub(r"#\d+$", "", component.version or version)  # vcpkg's own revision
    runtime = runtime_of(parsed, version)
    if runtime is not None and runtime[1]:
        return [_named("Bitnami", *runtime)]
    link = next((r.url for r in component.external_references if r.type == "vcs"), None)
    if link is None and parsed.type == "github":
        link = f"https://github.com/{parsed.namespace}/{parsed.name}"
    addresses = dict(known_repositories(component.name))
    if address := repository_url(link):
        addresses.setdefault(address.lower(), "")
    # OSV has these addresses in lower case, but for a few of which it has some advisories under each spelling.
    queries = [_named("GIT", address, f"{prefix}{version}") for address, prefix in addresses.items()]
    if _library(component):  # see :func:`_affects`
        queries += [_named("GIT", address, "") for address in addresses]
    return queries


def _library(component: Component) -> str:
    """The CPE product of a C or C++ library that has a release number; empty for anything else."""
    parsed = parse_purl(component.purl) if component.purl else None
    version = component.version or (parsed.version if parsed is not None else None) or ""
    if parsed is None or parsed.type not in _BY_REPOSITORY or not _RELEASE.fullmatch(version):
        return ""
    return known_product(component.name) or cpe_product(component.cpe)


def _affects(record: dict[str, Any], component: Component, product: str, sure: bool) -> bool:
    """Whether ``record``, about the library's repository, is about its version too.

    OSV answers by commit, and so misses what was fixed on a release branch
    the version is not on, as with every FFmpeg release. Its records carry the
    version numbers NVD gives as well: those decide where there are any, and
    ``sure``, OSV's own answer, where there are none.
    """
    version = re.sub(r"#\d+$", "", component.version or "") or parse_purl(component.purl or "").version  # type: ignore[union-attr]
    version = re.sub(r"^\D+", "", version or "")
    # By name alone: NVD files newer advisories of some under another vendor, as with ``arm:mbed_tls``.
    name = product.rpartition(":")[2]
    releases = [r for r in record["releases"] if r["product"].rpartition(":")[2] in ("", name)]
    rated = [r for r in releases if r["product"]] or releases
    return versions.in_ranges(version, rated) if rated else sure and not record["releases"]


def _is_past(record: dict[str, Any], component: Component) -> bool:
    """Whether the component is newer than every version ``record`` was last known to affect.

    GitHub can say so beside the ranges only, where OSV does not look.
    """
    parsed = parse_purl(component.purl or "")
    if parsed is None or parsed.type not in NAMED_TYPES:
        return False
    version = parsed.version or component.version or ""
    names = {n.lower() for n in advisory_names(component.name, parsed)}
    entries = [a for a in record["affected"] if a["name"].lower() in names]

    def past(until: list[str]) -> bool:
        order = versions.compare(version, until[1], parsed.type) if until else None
        return order is not None and (order > 0 or (order == 0 and until[0] == "<"))

    return bool(entries) and all(past(a["until"]) for a in entries)


def _is_for_release(record: dict[str, Any], component: Component) -> bool:
    """Whether ``record`` is about the component's release and build of an rpm; true for any other package.

    OSV was asked about all of Red Hat, so its answer has what other releases,
    extended support and other products fixed in a later version. It also
    takes a fix in a module for one of the package outside it, see
    :func:`versions.other_build`.
    """
    parsed = parse_purl(component.purl or "")
    package = distro_package(parsed)
    if package is None or parsed is None or parsed.type != "rpm":
        return True
    names = advisory_names(component.name, parsed)
    return any(
        a["name"] in names and covers_release(package, a["ecosystem"])
        and versions.in_ranges(package.version, a["ranges"], "rpm")
        for a in record["affected"]
    )  # fmt: skip


def _unversioned(version: str) -> bool:
    """No version, or what tools write in its place; Go has ``v0.0.0`` for modules taken from the project's own tree."""
    return version in ("", "unknown", "v0.0.0", "UNKNOWN")


def _named(ecosystem: str, name: str, version: str) -> dict[str, Any]:
    package = {"ecosystem": ecosystem, "name": name}
    return {"package": package, "version": version} if version else {"package": package}


def _why_not(component: Component) -> str:
    parsed = parse_purl(component.purl) if component.purl else None
    if parsed is None:
        return "no package URL"
    if _unversioned(parsed.version or component.version or ""):
        return "no version"
    if action_of(component) is not None:
        return "GitHub Action pinned to a commit or branch"
    if parsed.type in ("deb", "apk", "rpm"):
        return f"{parsed.type} package of a distribution or release that `scan` does not cover"
    return "no source repository" if parsed.type in _BY_REPOSITORY else f"no advisories for {parsed.type} packages"


def _vulnerabilities(
    queries: list[dict[str, Any]], http: RegistryClient, pool: ThreadPoolExecutor
) -> list[list[str] | None]:
    """The advisory ids for each query, ``None`` for one that OSV cannot read."""
    found: list[list[str] | None] = [[] for _ in queries]

    def ask(indexes: list[int]) -> None:
        pages = {i: "" for i in indexes}
        for _ in range(_MAX_PAGES):
            if not pages:
                return
            order = list(pages)
            body = {"queries": [{**queries[i], **({"page_token": pages[i]} if pages[i] else {})} for i in order]}
            reply = http.fetch(f"{_OSV}/querybatch", body=body)
            if reply.malformed:  # it refuses all of them for one malformed package URL
                if len(order) == 1:
                    found[order[0]] = None
                    return
                for index in order:
                    found[index] = []
                ask(order[: len(order) // 2])
                ask(order[len(order) // 2 :])
                return
            results = reply.value.get("results") if isinstance(reply.value, dict) else None
            if not isinstance(results, list) or len(results) != len(order):
                raise RegistryUnreachableError("OSV gave no usable answer")
            pages = {}
            for index, entry in zip(order, results, strict=True):
                entry = entry if isinstance(entry, dict) else {}
                found[index] = [
                    *(found[index] or []), *(v["id"] for v in entry.get("vulns") or [] if isinstance(v.get("id"), str))
                ]  # fmt: skip
                if entry.get("next_page_token"):
                    pages[index] = str(entry["next_page_token"])

    list(pool.map(ask, [list(range(s, min(s + _BATCH, len(queries)))) for s in range(0, len(queries), _BATCH)]))
    return found


def _records(
    ids: Iterable[str], http: RegistryClient, cache: LookupCache | None, pool: ThreadPoolExecutor
) -> dict[str, dict[str, Any]]:
    def read(advisory: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[\w.:-]{1,100}", advisory):
            return None
        key = f"osv-4//{advisory}"
        kept = cache.get(key) if cache is not None else None
        if kept is not None:
            return kept
        answer = http.fetch(f"{_OSV}/vulns/{advisory}").value
        if not isinstance(answer, dict) or not isinstance(answer.get("id"), str):
            return None
        record = _slim(answer)
        if cache is not None:
            cache.put(key, record, max_age=_DAY)
        return record

    wanted = sorted(set(ids))
    return {i: r for i, r in zip(wanted, pool.map(read, wanted), strict=True) if r is not None}


#: Ecosystems whose answers are checked again here, see :func:`_is_past` and :func:`_is_for_release`.
_WITH_RANGES = ("GitHub Actions", "Red Hat:", "Rocky Linux", "AlmaLinux")


def _slim(record: dict[str, Any]) -> dict[str, Any]:
    """The parts of an OSV record used here; some list every version ever published."""
    specific = record.get("database_specific")
    text = str(record.get("summary") or record.get("details") or "")
    affected = []
    releases = []
    for entry in record.get("affected") or []:
        package = entry.get("package") or {}
        ecosystem = package.get("ecosystem") or ""
        if ecosystem.startswith("Red Hat:") and not ecosystem.startswith("Red Hat:enterprise_linux:"):
            continue  # extended support and other products, up to hundreds in one advisory
        ranges = entry.get("ranges") or []
        events = [e for r in ranges for e in r.get("events") or []]
        # A record made from a CVE has commits, and the release each belongs to beside them.
        for released in ranges:
            for event in (released.get("database_specific") or {}).get("extracted_events") or []:
                span = event.get("range") or [{}]
                last = span[-1]
                if event.get("source") in _NUMBERED and not any(
                    _COMMIT.fullmatch(str(v)) for e in span for v in e.values()
                ):
                    release = {"product": cpe_product(event.get("cpe")), "events": span}
                    if release not in releases:
                        releases.append(release)
                events.append({"fixed": event.get("original_tag") if last.get("fixed") else ""})
                events.append(last)
        fixes = [str(e["fixed"]) for e in events if e.get("fixed") and not _COMMIT.fullmatch(str(e["fixed"]))]
        affected.append(
            {
                "name": package.get("name") or "",
                "ecosystem": ecosystem,
                "fixed": list(dict.fromkeys(re.sub(r"^\D+", "", f) or f for f in fixes))[:50],
                "severity": entry.get("severity") or [],
                "ranges": bounded_ranges(entry)[:50] if ecosystem.startswith(_WITH_RANGES) else [],
                "until": last_known_affected(entry),
            }
        )
    return {
        "id": record["id"], "aliases": record.get("aliases") or [], "upstream": record.get("upstream") or [],
        "summary": re.sub(r"\s+", " ", text)[:300], "severity": record.get("severity") or [],
        "label": str((specific if isinstance(specific, dict) else {}).get("severity") or ""),
        "withdrawn": bool(record.get("withdrawn")), "unmaintained": bool(affected) and all(
            (e.get("database_specific") or {}).get("informational") == "unmaintained" for e in record["affected"]
        ), "affected": affected[:1000], "releases": releases[:200],
    }  # fmt: skip


def _findings(component: Component, records: list[dict[str, Any]]) -> list[Finding]:
    """The component's vulnerabilities, each once however many databases describe it."""
    groups: list[tuple[set[str], list[dict[str, Any]]]] = []
    advisories = []
    for record in records:
        if record["withdrawn"]:
            continue
        own = _DISTRO_CVE.fullmatch(record["id"])
        if own is None and record["upstream"] and not record["aliases"]:
            advisories.append(record)  # a distribution's advisory, about CVEs that have records of their own
            continue
        names = {record["id"], *record["aliases"], *([own[1]] if own else [])}
        joined = [g for g in groups if g[0] & names]
        for group in joined:
            groups.remove(group)
            names |= group[0]
        groups.append((names, [r for g in joined for r in g[1]] + [record]))
    covered = {n for names, _ in groups for n in names}
    groups += [({r["id"]}, [r]) for r in advisories if not covered & set(r["upstream"])]
    return [_finding(component, names, members) for names, members in groups]


def _finding(component: Component, names: set[str], records: list[dict[str, Any]]) -> Finding:
    cve = sorted(n for n in names if n.startswith("CVE-"))
    name = cve[0] if cve else sorted(names, key=lambda n: (not n.startswith("GHSA-"), n))[0]
    parsed = parse_purl(component.purl or "")
    # GitHub's reviewed rating first, as other databases often have none or repeat the vendor's.
    reviewed = [r for r in records if r["id"].startswith("GHSA-")] or records
    scores = [
        severity.osv_score([*r["severity"], *(s for a in r["affected"] for s in a["severity"])]) for r in reviewed
    ]
    score = max((s for s in scores if s is not None), default=None)
    level = _worst(r["label"] for r in reviewed)
    if level == "UNKNOWN" and score is not None:
        level = severity.label(score)
    if any(n.startswith("MAL-") for n in names):  # the package itself is the attack
        level, score = "CRITICAL", None
    occurrence = SimpleNamespace(
        purl=component.purl, inferred_purl="", name=component.name, version=component.version or "",
        type=parsed.type if parsed else "",
    )  # fmt: skip
    rows = [
        SimpleNamespace(package_name=a["name"], ecosystem=a["ecosystem"], purl_namespace="", fixed_versions=a["fixed"])
        for r in records for a in r["affected"]
    ]  # fmt: skip
    if parsed is not None and parsed.type in _BY_REPOSITORY:  # these records are about a repository, not a name
        for row in rows:
            row.package_name = component.name
        if not _COMMIT.fullmatch(occurrence.version):
            occurrence.version = re.sub(r"^\D+", "", occurrence.version)
    group = parsed.namespace if parsed is not None and parsed.type in ("npm", "maven", "composer", "golang") else None
    separator = ":" if parsed is not None and parsed.type == "maven" else "/"
    return Finding(
        id=name,
        package=f"{group}{separator}{parsed.name}" if group and parsed else component.name,
        version=component.version or (parsed.version if parsed else "") or "",
        purl=component.purl or "",
        level=level,
        score=score,
        summary=next((r["summary"] for r in records if r["summary"]), ""),
        fixed=_fix(rows, occurrence),
        aliases=sorted(names - {name}),
        covers=sorted({c for r in records for c in r["upstream"] if c.startswith("CVE-")} - names),
        optional=component.scope in ("optional", "excluded"),
    )


def _fix(rows: list[SimpleNamespace], occurrence: SimpleNamespace) -> str:
    if not _COMMIT.fullmatch(occurrence.version):
        return fixed_version(rows, occurrence)
    # Which release line a commit is on is not known, so only a fix there is one of is certain.
    fixes = {f for row in rows for f in row.fixed_versions}
    return fixes.pop() if len(fixes) == 1 else ""


def _worst(labels: Iterable[str]) -> str:
    names = {{"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(v.upper(), v.upper()) for v in labels}
    return next((level for level in LEVELS if level in names), "UNKNOWN")


def _rate_from_cve(
    findings: list[Finding], http: RegistryClient, cache: LookupCache | None, pool: ThreadPoolExecutor
) -> None:
    """Rate what a distribution has not rated from the record of the CVE itself."""
    unrated = [f for f in findings if f.level == "UNKNOWN" and f.id.startswith("CVE-")]
    records = _records({f.id for f in unrated}, http, cache, pool)
    for finding in unrated:
        record = records.get(finding.id)
        if record is None:
            continue
        finding.score = severity.osv_score(record["severity"])
        if finding.score is not None:
            finding.level = severity.label(finding.score)
        finding.summary = finding.summary or record["summary"]


# ------------------------------------------------------------------ exploited


def _downloaded(
    url: str, key: str, shape: Callable[[Any], dict[str, Any]], http: RegistryClient, cache: LookupCache | None
) -> dict[str, Any]:
    """``shape`` of the document at ``url``, kept for a day; empty when it cannot be had."""
    kept = cache.get(key) if cache is not None else None
    if kept is not None:
        return kept
    try:
        answer = http.fetch(url)
    except RegistryUnreachableError:
        return {}
    found = shape(answer.value) if isinstance(answer.value, dict) else {}
    if found and cache is not None:
        cache.put(key, found, max_age=_DAY)
    return found


def _mark_exploited(result: ScanResult, http: RegistryClient, cache: LookupCache | None, today: date) -> None:
    if not result.findings:
        return

    def shape(document: dict[str, Any]) -> dict[str, Any]:
        ids = [v.get("cveID") for v in document.get("vulnerabilities") or [] if isinstance(v, dict)]
        return {"ids": ids} if ids else {}

    exploited = set(_downloaded(_KEV, "cisa-kev//", shape, http, cache).get("ids") or [])
    if not exploited:
        result.problems.append("CISA's list of exploited vulnerabilities could not be read")
    for finding in result.findings:
        finding.exploited = bool(exploited & {finding.id, *finding.aliases, *finding.covers})


# ------------------------------------------------------------------ support


def _support_table(document: dict[str, Any]) -> dict[str, Any]:
    """endoflife.date's products that are packages or operating systems."""
    found: dict[str, Any] = {}
    for product in document.get("result") or []:
        purls = [
            i["id"].lower() for i in product.get("identifiers") or []
            if i.get("type") == "purl" and i["id"][4:].split("/")[0] in {*NAMED_TYPES, *_BY_REPOSITORY}
        ]  # fmt: skip
        if not purls and product.get("category") != "os":
            continue
        releases = [
            [r["name"], bool(r.get("isEol")), r.get("eolFrom"), (r.get("latest") or {}).get("name") or ""]
            for r in product.get("releases") or [] if isinstance(r.get("name"), str)
        ]  # fmt: skip
        links = product.get("links") or {}
        found[product["name"]] = [product.get("label") or product["name"], links.get("html") or "", purls, releases]
    return found


def _check_support(
    result: ScanResult, sbom: Sbom, components: list[Component], http: RegistryClient, cache: LookupCache | None,
    today: date, days: int,
) -> None:  # fmt: skip
    products = _downloaded(_SUPPORT, "endoflife//", _support_table, http, cache)
    if not products:
        result.problems.append("endoflife.date could not be read, so end of support was not checked")
        return
    by_purl = {purl: name for name, entry in products.items() for purl in entry[2]}
    seen: set[tuple[str, str]] = set()

    def note(product: str, release: str, component: Component, package: str, version: str) -> None:
        label, url, _, releases = products[product]
        entry = _release(releases, release)
        if entry is None or (product, entry[0]) in seen:
            return
        ends = _date(entry[2])
        ended = entry[1] or (ends is not None and ends <= today)
        if not ended and (ends is None or (ends - today).days > days):
            return
        seen.add((product, entry[0]))
        newest = next((r[3] or r[0] for r in releases if not r[1]), "")
        result.support.append(
            SupportNotice(f"{label} {entry[0]}", package, version, component.purl or "", ended, ends, newest, url)
        )

    root = [sbom.metadata.component] if sbom.metadata.component is not None else []
    for component in [*root, *components]:
        parsed = parse_purl(component.purl) if component.purl else None
        if parsed is not None and parsed.type in ("deb", "apk", "rpm"):
            package = distro_package(parsed) if parsed.type != "rpm" else None
            system, _, release = (parsed.qualifiers or {}).get("distro", "").rpartition("-")
            if package is not None and package.release:
                system, release = package.distro, package.release.lstrip("v")
            product = _SYSTEMS.get(system, system)
            if product in products and release:
                note(product, release, component, system, release)
        elif component.type == ComponentType.OPERATING_SYSTEM and component.version:
            product = _SYSTEMS.get(component.name.lower(), component.name.lower())
            if product in products:
                note(product, component.version, component, component.name, component.version)
        elif parsed is not None and component.version:
            plain = "/".join(p for p in (f"pkg:{parsed.type}", parsed.namespace, parsed.name) if p).lower()
            if plain in by_purl:
                note(by_purl[plain], component.version.lstrip("v"), component, component.name, component.version)


def _abandoned(component: Component, record: dict[str, Any]) -> SupportNotice:
    """RustSec's notice that nobody maintains a package any more."""
    url = f"https://osv.dev/vulnerability/{record['id']}"
    name, version = component.name, component.version or ""
    return SupportNotice(f"{name} (unmaintained)", name, version, component.purl or "", ended=True, url=url)


def _release(releases: list[list[Any]], version: str) -> list[Any] | None:
    """The release line ``version`` belongs to: the longest that it starts with."""
    fitting = [r for r in releases if version == r[0] or version.startswith((f"{r[0]}.", f"{r[0]}-"))]
    return max(fitting, key=lambda r: len(r[0]), default=None)


def _date(value: Any) -> date | None:
    try:
        return date.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
