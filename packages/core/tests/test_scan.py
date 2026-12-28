"""A local scan asks OSV about the public packages only, and reports each vulnerability once."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.cache import LookupCache
from sbombox_core.enrich.client import RegistryUnreachableError
from sbombox_core.model.common import ExternalReference
from sbombox_core.vulns.packages import bounded_ranges
from sbombox_core.vulns.scan import ScanResult, scan

from .test_package_sources import _sbom

COMMIT = "b" * 40
V3_CRITICAL = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}


def _record(name: str, package: str = "", *, fixed: str = "", eco: str = "npm", **more: Any) -> dict[str, Any]:
    events = [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]
    affected = {"package": {"name": package, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
    return {"id": name, "affected": [affected], **more}


class Osv:
    """OSV, CISA's list and endoflife.date. ``known`` is what a package name, address or commit is affected by."""

    def __init__(self, known: dict[str, list[dict[str, Any]]] | None = None, *extra: dict[str, Any]) -> None:
        self.known = known or {}
        self.records = {r["id"]: r for found in self.known.values() for r in found} | {r["id"]: r for r in extra}
        self.queries: list[dict[str, Any]] = []
        self.fetched: list[str] = []
        self.exploited: list[str] = ["CVE-0000-0000"]
        self.products: list[dict[str, Any]] = [{"name": "none", "category": "os", "releases": []}]
        self.down: set[str] = set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        self.fetched.append(f"{host}{path}")
        if host in self.down:
            raise httpx.ConnectError("no network")
        if host == "endoflife.date":
            return httpx.Response(200, json={"result": self.products})
        if host == "raw.githubusercontent.com":
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": i} for i in self.exploited]})
        if path == "/v1/querybatch":
            return httpx.Response(
                200, json={"results": [self._answer(q) for q in json.loads(request.content)["queries"]]}
            )
        record = self.records.get(path.removeprefix("/v1/vulns/"))
        return httpx.Response(200, json=record) if record else httpx.Response(404)

    def _answer(self, query: dict[str, Any]) -> dict[str, Any]:
        self.queries.append(query)
        package = query.get("package", {})
        found = self.known.get(query.get("commit") or package.get("purl") or package["name"], [])
        start = int(query.get("page_token") or 0)
        more = {"next_page_token": str(start + 2)} if len(found) > start + 2 else {}
        return {"vulns": [{"id": r["id"]} for r in found[start : start + 2]], **more} if found else {}

    def scan(self, purls: list[str], **options: Any) -> ScanResult:
        sbom = options.pop("sbom", None) or _sbom(purls)
        with httpx.Client(transport=httpx.MockTransport(self)) as client:
            return scan(sbom, client=client, today=date(2026, 12, 27), **options)


def test_a_vulnerability_in_several_databases_is_reported_once() -> None:
    osv = Osv({"pkg:pypi/x@1.0": [
        _record("GHSA-aaaa", "x", fixed="1.2", eco="PyPI", aliases=["CVE-2026-1"], severity=[V3_CRITICAL],
                summary="Bad\n thing", database_specific={"severity": "CRITICAL"}),
        _record("PYSEC-2026-9", "x", eco="PyPI", aliases=["CVE-2026-1", "GHSA-aaaa"]),
        _record("PYSEC-2026-8", "x", eco="PyPI", aliases=["CVE-2026-2"], withdrawn="2026-01-01T00:00:00Z"),
    ]})  # fmt: skip
    osv.exploited = ["CVE-2026-1"]
    [found] = osv.scan(["pkg:pypi/x@1.0"]).findings
    assert (found.id, found.level, found.score, found.fixed) == ("CVE-2026-1", "CRITICAL", 9.8, "1.2")
    assert found.aliases == ["GHSA-aaaa", "PYSEC-2026-9"]
    assert found.exploited
    assert found.summary == "Bad thing"


def test_every_page_of_an_answer_is_read() -> None:
    osv = Osv({"pkg:npm/x@1": [_record(f"GHSA-{i}", "x") for i in range(5)]})
    assert len(osv.scan(["pkg:npm/x@1"]).findings) == 5


def test_private_packages_are_never_sent() -> None:
    osv = Osv()
    result = osv.scan(
        ["pkg:npm/%40acme/secret@1.0", "pkg:npm/lodash@4.17.20"],
        withheld=lambda c: "your private list" if "acme" in (c.purl or "") else None,
    )
    assert "acme" not in json.dumps(osv.queries)
    assert result.checked == 1
    assert result.unchecked == {"private (your private list)": 1}


def test_what_goes_to_osv_is_a_name_and_a_version_only() -> None:
    osv = Osv()
    osv.scan(["pkg:npm/x@1?vcs_url=git%2Bhttps://git.acme.test/x&file_name=C:/Users/me"])
    assert osv.queries == [{"package": {"purl": "pkg:npm/x@1"}}]


@pytest.mark.parametrize(
    ("purl", "query"),
    [
        ("pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12&upstream=openssl",
         {"package": {"name": "openssl", "ecosystem": "Debian:12"}, "version": "3.0.11-1~deb12u2"}),
        ("pkg:rpm/almalinux/openssl-libs@3.0.7-6.el9_2?epoch=1&distro=almalinux-9.2",
         {"package": {"name": "openssl-libs", "ecosystem": "AlmaLinux:9"}, "version": "1:3.0.7-6.el9_2"}),
        (f"pkg:github/curl/curl@{COMMIT}", {"commit": COMMIT}),
        ("pkg:github/ImageMagick/ImageMagick@7.1.0-20",
         {"package": {"name": "https://github.com/imagemagick/imagemagick", "ecosystem": "GIT"}, "version": "7.1.0-20"}),
        ("pkg:vcpkg/openssl@3.0.1",
         {"package": {"name": "https://github.com/openssl/openssl", "ecosystem": "GIT"}, "version": "3.0.1"}),
        ("pkg:vcpkg/pcre2@10.39",
         {"package": {"name": "https://github.com/pcre2project/pcre2", "ecosystem": "GIT"}, "version": "pcre2-10.39"}),
        ("pkg:generic/python@3.12", {"package": {"name": "python", "ecosystem": "Bitnami"}, "version": "3.12.0"}),
        ("pkg:swift/github.com/apple/swift-nio@2.0.0",
         {"package": {"name": "github.com/apple/swift-nio", "ecosystem": "SwiftURL"}, "version": "2.0.0"}),
    ],
)  # fmt: skip
def test_each_kind_of_package_is_asked_about_as_its_advisories_name_it(purl: str, query: dict[str, Any]) -> None:
    osv = Osv()
    assert osv.scan([purl]).checked == 1
    everything = {"package": query.get("package")}  # all about a well-known C or C++ library, for its release branches
    assert [q for q in osv.queries if q != everything] == [query]


@pytest.mark.parametrize(
    ("purl", "reason"),
    [
        ("pkg:deb/ubuntu/asciidoctor@unknown", "no version"),
        ("pkg:golang/k8s.io/client-go@v0.0.0", "no version"),
        ("pkg:cocoapods/Alamofire@5.0.0", "no advisories for cocoapods packages"),
        ("pkg:vcpkg/obscure@1.0", "no source repository"),
        ("pkg:rpm/fedora/bash@5.2?distro=fedora-40", "rpm package of a distribution or release OSV does not cover"),
    ],
)
def test_what_cannot_be_checked_is_said(purl: str, reason: str) -> None:
    osv = Osv()
    assert osv.scan([purl]).unchecked == {reason: 1}
    assert osv.queries == []


def test_debians_notice_and_record_of_one_cve_are_one_finding_rated_by_the_cve() -> None:
    purl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12&upstream=openssl"
    known = [
        _record("DEBIAN-CVE-2026-7", "openssl", fixed="3.0.14-1~deb12u2", eco="Debian:12", upstream=["CVE-2026-7"]),
        _record("DSA-1", "openssl", fixed="3.0.14-1~deb12u2", eco="Debian:12", upstream=["CVE-2026-7"]),
        _record("DSA-2", "openssl", fixed="3.0.14-1~deb12u2", eco="Debian:12", upstream=["CVE-2026-8"]),
    ]
    osv = Osv({"openssl": known}, {"id": "CVE-2026-7", "severity": [V3_CRITICAL], "summary": "Crash"})
    found = {f.id: f for f in osv.scan([purl]).findings}
    assert set(found) == {"CVE-2026-7", "DSA-2"}
    assert (found["CVE-2026-7"].level, found["CVE-2026-7"].summary) == ("CRITICAL", "Crash")
    assert found["CVE-2026-7"].fixed == "3.0.14-1~deb12u2"


def _of_a_library(name: str, *spans: tuple[str, str, str]) -> dict[str, Any]:
    """A record made from a CVE: commits, and the version numbers NVD gives as ``(CPE product, from, before)``."""
    events = [
        {"source": "CPE_RANGE" if product else "AFFECTED_FIELD", "range": [{"introduced": start}, {"fixed": end}],
         **({"cpe": f"cpe:2.3:a:{product}:*:*:*:*:*:*:*:*"} if product else {})}
        for product, start, end in spans
    ]  # fmt: skip
    ranges = [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": COMMIT}],
               "database_specific": {"extracted_events": events}}]  # fmt: skip
    return {"id": name, "affected": [{"ranges": ranges}]}


@pytest.mark.parametrize("purl", ["pkg:vcpkg/ffmpeg@7.1.1", "pkg:conan/ffmpeg@7.1.1", "pkg:generic/ffmpeg@n7.1.1"])
def test_a_library_is_matched_by_nvds_version_numbers_where_a_record_has_them(purl: str) -> None:
    osv = Osv({"https://github.com/ffmpeg/ffmpeg": [
        _of_a_library("CVE-2026-1", ("ffmpeg:ffmpeg", "0", "6.1.7"), ("ffmpeg:ffmpeg", "7.0", "7.1.6")),
        _of_a_library("CVE-2026-2", ("ffmpeg:ffmpeg", "0", "7.1.1")),
        _of_a_library("CVE-2026-3", ("", "7.0", "8.0")),
        _of_a_library("CVE-2026-4", ("acme:player", "0", "9.0")),
        _of_a_library("CVE-2026-5", ("ffmpeg:ffmpeg", "8.0", "8.1"), ("", "0", "8.1")),
        _of_a_library("CVE-2026-6"),
    ]})  # fmt: skip
    found = {f.id: f.fixed for f in osv.scan([purl]).findings}
    # The last has no version numbers, so OSV's own answer stands.
    assert found == {"CVE-2026-1": "7.1.6", "CVE-2026-3": "8.0", "CVE-2026-6": ""}


def test_an_advisory_osv_does_not_give_for_the_version_needs_a_version_number() -> None:
    class ByCommit(Osv):
        def _answer(self, query: dict[str, Any]) -> dict[str, Any]:
            return {} if "version" in query else super()._answer(query)

    osv = ByCommit({"https://github.com/ffmpeg/ffmpeg": [
        _of_a_library("CVE-2026-1", ("ffmpeg:ffmpeg", "7.0", "7.1.6")), _of_a_library("CVE-2026-6"),
    ]})  # fmt: skip
    assert [f.id for f in osv.scan(["pkg:vcpkg/ffmpeg@7.1.1"]).findings] == ["CVE-2026-1"]


def test_a_malicious_package_is_critical() -> None:
    osv = Osv({"pkg:npm/evil@1": [_record("MAL-2026-1", "evil")]})
    assert osv.scan(["pkg:npm/evil@1"]).findings[0].level == "CRITICAL"


def _action(version: str, *ranges: dict[str, Any]) -> list[Any]:
    record = _record("GHSA-act", "acme/deploy", eco="GitHub Actions")
    record["affected"] = [{"package": {"name": "acme/deploy", "ecosystem": "GitHub Actions"}, **r} for r in ranges]
    sbom = _sbom([f"pkg:github/acme/deploy@{version}"])
    sbom.components[0].properties = {"syft:location:0:path": "/.github/workflows/ci.yml"}
    return Osv({"acme/deploy": [record]}).scan([], sbom=sbom).findings


def test_a_github_actions_moving_tag_is_its_newest_release() -> None:
    fixed = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "4.0.0"}, {"fixed": "4.1.3"}]}]}
    assert _action("v4.1.2", fixed)
    assert not _action("v4", fixed)
    assert not _action("v4.1.3", fixed)
    assert not _action(COMMIT, fixed)


def test_a_range_ends_at_the_last_affected_version_github_gives() -> None:
    open_ended = {
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.26.11"}]}],
        "database_specific": {"last_known_affected_version_range": "< 3.0.0"},
    }
    assert _action("v2.27.0", open_ended)
    assert not _action("v4", open_ended)
    closed = {**open_ended, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}
    assert bounded_ranges(closed) == closed["ranges"]


def test_fixes_of_repositories_are_release_numbers() -> None:
    record = {"id": "CVE-2026-5", "affected": [{"ranges": [{
        "type": "GIT", "repo": "https://github.com/google/brotli", "events": [{"introduced": "0"}, {"fixed": COMMIT}],
        "database_specific": {"extracted_events": [{"original_tag": "v1.2.1", "range": [{"fixed": COMMIT}]}]},
    }]}]}  # fmt: skip
    sbom = _sbom(["pkg:vcpkg/brotli@1.2.0"])
    sbom.components[0].external_references = [ExternalReference(type="vcs", url="https://github.com/Google/Brotli.git")]
    [found] = Osv({"https://github.com/google/brotli": [record]}).scan([], sbom=sbom).findings
    assert found.fixed == "1.2.1"


# ------------------------------------------------------------------ support


def _product(
    name: str, purl: str | None, *releases: tuple[str, bool, str | None], category: str = "framework"
) -> dict[str, Any]:
    return {
        "name": name, "label": name.title(), "category": category, "links": {"html": f"https://endoflife.date/{name}"},
        "identifiers": [{"type": "purl", "id": purl}] if purl else [],
        "releases": [{"name": r, "isEol": e, "eolFrom": d, "latest": {"name": f"{r}.9"}} for r, e, d in releases],
    }  # fmt: skip


def test_versions_out_of_support_or_soon_to_be_are_listed_once() -> None:
    osv = Osv()
    osv.products = [
        _product("django", "pkg:pypi/django", ("5.2", False, "2028-04-30"), ("4.2", True, "2026-04-30"),
                 ("4", True, "2020-01-01")),
        _product("spring", "pkg:maven/org.spring/boot", ("3.5", False, "2027-02-01")),
        _product("react", "pkg:npm/react", ("18", False, None)),
        _product("debian", None, ("12", True, "2026-06-10"), category="os"),
    ]  # fmt: skip
    result = osv.scan([
        "pkg:pypi/django@4.2.1", "pkg:maven/org.spring/boot@3.5.1", "pkg:npm/react@18.2.0", "pkg:pypi/django@5.2",
        "pkg:deb/debian/a@1?distro=debian-12", "pkg:deb/debian/b@1?distro=debian-12",
    ])  # fmt: skip
    assert [(s.product, s.ended, str(s.on), s.latest) for s in result.support] == [
        ("Django 4.2", True, "2026-04-30", "5.2.9"),
        ("Debian 12", True, "2026-06-10", ""),
        ("Spring 3.5", False, "2027-02-01", "3.5.9"),
    ]


def test_an_unmaintained_crate_is_a_support_notice_not_a_vulnerability() -> None:
    record = _record("RUSTSEC-2024-0384", "instant", eco="crates.io")
    record["affected"][0]["database_specific"] = {"informational": "unmaintained"}
    osv = Osv({"pkg:cargo/instant@0.1.13": [record]})
    result = osv.scan(["pkg:cargo/instant@0.1.13"])
    assert result.findings == []
    assert [s.product for s in result.support] == ["instant (unmaintained)"]
    assert osv.scan(["pkg:cargo/instant@0.1.13"], support=False).support == []


# ------------------------------------------------------------------ network


def test_without_osv_nothing_is_reported_as_safe() -> None:
    osv = Osv()
    osv.down = {"api.osv.dev"}
    with pytest.raises(RegistryUnreachableError):
        osv.scan(["pkg:npm/x@1"])


@pytest.mark.parametrize("answer", [{}, {"results": []}, []])
def test_an_unusable_answer_is_not_no_vulnerabilities(answer: Any) -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=answer)))
    with pytest.raises(RegistryUnreachableError):
        scan(_sbom(["pkg:npm/x@1"]), client=client)


def test_a_missing_list_is_a_problem_the_user_sees() -> None:
    osv = Osv({"pkg:npm/x@1": [_record("GHSA-1", "x")]})
    osv.down = {"endoflife.date"}
    assert any("endoflife.date" in p for p in osv.scan(["pkg:npm/x@1"]).problems)
    osv.exploited, osv.down = [], set()
    assert any("CISA" in p for p in osv.scan(["pkg:npm/x@1"]).problems)


def test_a_record_that_cannot_be_read_is_a_problem_the_user_sees() -> None:
    osv = Osv({"pkg:npm/x@1": [_record("GHSA-1", "x")]})
    osv.records = {}
    result = osv.scan(["pkg:npm/x@1"])
    assert [(f.id, f.level) for f in result.findings] == [("GHSA-1", "UNKNOWN")]


def test_records_and_lists_come_from_the_cache_the_second_time(tmp_path: Path) -> None:
    osv = Osv({"pkg:npm/x@1": [_record("GHSA-1", "x")]})
    cache = LookupCache(tmp_path / "cache")
    first = osv.scan(["pkg:npm/x@1"], cache=cache)
    osv.fetched.clear()
    assert osv.scan(["pkg:npm/x@1"], cache=cache).findings == first.findings
    assert osv.fetched == ["api.osv.dev/v1/querybatch"]
