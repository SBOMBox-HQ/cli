"""What keeps a run short: nothing is asked twice, and the quickest source is asked first."""

import base64
import threading
import time
from pathlib import Path

import httpx
import pytest

from sbombox_core.enrich.client import RegistryClient
from sbombox_core.enrich.registries import lookup
from sbombox_core.generate.followed import Node, follow
from sbombox_core.generate.poms import PomReader


class _Web:
    """Answers by address, and what was asked."""

    def __init__(self, answers: dict[str, httpx.Response], delay: float = 0) -> None:
        self.answers, self.delay = answers, delay
        self.asked: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.asked.append(str(request.url))
        time.sleep(self.delay)
        kept = self.answers.get(str(request.url))
        return httpx.Response(kept.status_code, headers=kept.headers, content=kept.content) if kept else httpx.Response(404)


def _client(web: _Web) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(web))


def test_the_same_address_is_asked_once_by_steps_that_share_a_client() -> None:
    web = _Web({"https://pypi.org/a": httpx.Response(200, json={"a": 1})}, delay=0.05)
    with _client(web) as client, RegistryClient(client) as shared:
        found = []
        threads = [threading.Thread(target=lambda: found.append(RegistryClient(shared).fetch("https://pypi.org/a").value)) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert RegistryClient(shared).fetch("https://pypi.org/none").value is None
        assert RegistryClient(shared).fetch("https://pypi.org/none").value is None
    assert found == [{"a": 1}] * 5
    assert web.asked == ["https://pypi.org/a", "https://pypi.org/none"]


def test_an_error_of_the_server_is_not_kept() -> None:
    web = _Web({"https://pypi.org/a": httpx.Response(500)})
    with _client(web) as client, RegistryClient(client) as http:
        assert http.fetch("https://pypi.org/a").value is None
        web.answers["https://pypi.org/a"] = httpx.Response(200, json=[1])
        assert http.fetch("https://pypi.org/a").value == [1]


def test_a_step_counts_failures_by_itself() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no")

    with httpx.Client(transport=httpx.MockTransport(refuse)) as client, RegistryClient(client) as shared:
        first = RegistryClient(shared)
        with pytest.raises(Exception, match="pypi.org"):
            first.fetch("https://pypi.org/a")
        assert first.unreachable_hosts == ["pypi.org"]
        assert RegistryClient(shared).unreachable_hosts == []


def test_a_gems_home_page_is_its_repository_when_it_is_one() -> None:
    page = "https://api.deps.dev/v3/systems/rubygems/packages/{}/versions/1.0.0"
    web = _Web({
        page.format("a"): httpx.Response(200, json={"licenses": ["MIT"], "links": [{"label": "HOMEPAGE", "url": "http://github.com/owner/a"}]}),
        page.format("b"): httpx.Response(200, json={"licenses": ["MIT"], "links": [{"label": "HOMEPAGE", "url": "https://github.com/owner"}]}),
        "https://rubygems.org/api/v2/rubygems/b/versions/1.0.0.json": httpx.Response(200, json={"authors": "Bo", "licenses": ["MIT"]}),
    })  # fmt: skip
    with _client(web) as client, RegistryClient(client) as http:
        assert lookup("gem", None, "a", "1.0.0", http, {"license", "supplier"}).supplier == "owner"
        assert not any("rubygems.org/api" in u for u in web.asked)
        assert lookup("gem", None, "b", "1.0.0", http, {"license", "supplier"}).supplier == "Bo"


def test_the_checksum_of_a_gem_comes_from_the_list_bundler_reads() -> None:
    listed = "---\n1.0.0 |checksum:" + "a" * 64 + "\n1.0.0-java |checksum:" + "b" * 64 + "\n"
    web = _Web({"https://index.rubygems.org/info/a": httpx.Response(200, text=listed)})
    with _client(web) as client, RegistryClient(client) as http:
        assert lookup("gem", None, "a", "1.0.0", http, {"hash"}).hash == ("SHA-256", "a" * 64)
    assert web.asked == ["https://index.rubygems.org/info/a"]


def test_a_conda_release_with_several_builds_is_not_asked_about_for_a_digest() -> None:
    web = _Web({})
    with _client(web) as client, RegistryClient(client) as http:
        facts = lookup("conda", None, "zlib", "1.3", http, {"hash", "supplier"}, qualifiers={"channel": "conda-forge"})
    assert facts.supplier == "conda-forge"
    assert facts.hash is None
    assert web.asked == []


def test_an_npm_package_has_the_same_supplier_whichever_source_answers() -> None:
    package = {
        "name": "a", "version": "1.0.0", "license": "MIT", "author": {"name": "An Author"},
        "repository": {"url": "git+https://github.com/owner/a.git"}, "dist": {"integrity": "sha512-" + base64.b64encode(b"1" * 64).decode()},
    }  # fmt: skip
    batch = {"licenses": ["MIT"], "links": [{"label": "SOURCE_REPO", "url": "git+https://github.com/owner/a.git"}]}
    web = _Web({
        "https://registry.npmjs.org/a/1.0.0": httpx.Response(200, json=package),
        "https://api.deps.dev/v3/systems/npm/packages/a/versions/1.0.0": httpx.Response(200, json=batch),
    })  # fmt: skip
    with _client(web) as client, RegistryClient(client) as http:
        with_hash = lookup("npm", None, "a", "1.0.0", http, {"license", "supplier", "hash"})
        without = lookup("npm", None, "a", "1.0.0", http, {"license", "supplier"})
    assert with_hash.supplier == without.supplier == "owner"
    assert with_hash.authors == ["An Author"]


def _pom(name: str, managed: str = "", parent: str = "") -> str:
    return (
        f"<project><modelVersion>4.0.0</modelVersion>{parent}<groupId>org.acme</groupId><artifactId>{name}</artifactId>"
        f"<version>1</version><dependencyManagement><dependencies>{managed}</dependencies></dependencyManagement></project>"
    )


def test_lists_of_versions_are_fetched_together() -> None:
    imported = "".join(
        f"<dependency><groupId>org.acme</groupId><artifactId>bom{i}</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>"
        for i in range(12)
    )
    entry = "<dependency><groupId>org.acme</groupId><artifactId>lib</artifactId><version>{}</version></dependency>"
    base = "https://repo1.maven.org/maven2/org/acme/{0}/1/{0}-1.pom"
    web = _Web({base.format("all"): httpx.Response(200, text=_pom("all", imported))}, delay=0.05)
    web.answers |= {base.format(f"bom{i}"): httpx.Response(200, text=_pom(f"bom{i}", entry.format(i + 1))) for i in range(12)}
    with _client(web) as client, RegistryClient(client) as http:
        started = time.monotonic()
        pom = PomReader(client=http).pom("org.acme", "all", "1")
        assert time.monotonic() - started < 0.45  # one after another they take 0.65
    assert pom is not None
    assert [d.version for d in pom.managed.values()] == ["1"]  # the first list wins, whichever was there first
    assert len(web.asked) == len(set(web.asked)) == 13


def test_what_packages_bring_is_asked_ahead_but_never_about_a_private_one(tmp_path: Path) -> None:
    chain = [f"p{i}" for i in range(5)]
    web = _Web({})
    for name, after in zip(chain, [*chain[1:], "secret"], strict=True):
        web.answers[f"https://registry.npmjs.org/{name}/1.0.0"] = httpx.Response(200, json={"version": "1.0.0", "dependencies": {after: "^1.0.0"}})
        web.answers[f"https://api.deps.dev/v3alpha/systems/npm/packages/{name}"] = httpx.Response(
            200, json={"versions": [{"versionKey": {"version": "1.0.0"}, "isDefault": True}]}
        )
    with _client(web) as client, RegistryClient(client) as http:
        found = follow("npm", [Node("p0", "1.0.0")], http, may_ask=lambda name: name != "secret")
    assert sorted(n.name for n in found) == chain
    assert not any("secret" in u for u in web.asked)


def test_a_document_that_moved_is_followed_on_its_own_host_only() -> None:
    web = _Web({
        "https://repo.test/old/a.pom": httpx.Response(302, headers={"Location": "/new/a.pom"}),
        "https://repo.test/new/a.pom": httpx.Response(200, text="here"),
        "https://repo.test/old/b.pom": httpx.Response(302, headers={"Location": "https://elsewhere.test/b.pom"}),
        "https://elsewhere.test/b.pom": httpx.Response(200, text="there"),
        "https://repo.test/old/c.pom": httpx.Response(302, headers={"Location": "/old/c.pom"}),
    })  # fmt: skip
    with _client(web) as client, RegistryClient(client) as http:
        assert http.fetch("https://repo.test/old/a.pom", accept_json=False).value == "here"
        assert http.fetch("https://repo.test/old/b.pom", accept_json=False).value is None
        assert http.fetch("https://repo.test/old/c.pom", accept_json=False).value is None
    assert not any("elsewhere" in u for u in web.asked)


def test_a_copy_goes_on_where_maven_central_refuses() -> None:
    central, copy = "https://repo1.maven.org/maven2", "https://maven-central.storage-download.googleapis.com/maven2"
    web = _Web({f"{central}/a.pom": httpx.Response(429), f"{copy}/a.pom": httpx.Response(200, text="a"), f"{copy}/b.pom": httpx.Response(200, text="b")})
    with _client(web) as client, RegistryClient(client) as shared:
        started = time.monotonic()
        http = RegistryClient(shared)
        assert [http.fetch(f"{central}/{n}.pom", accept_json=False).value for n in "ab"] == ["a", "b"]
        assert RegistryClient(shared).fetch(f"{central}/c.pom", accept_json=False).value is None
        assert time.monotonic() - started < 0.5  # it is not waited for
        assert http.skipped_hosts == []
    assert web.asked == [f"{central}/a.pom", f"{copy}/a.pom", f"{copy}/b.pom", f"{copy}/c.pom"]


def test_a_copy_goes_on_once_maven_central_has_blocked_the_address() -> None:
    central, copy = "https://repo1.maven.org/maven2", "https://maven-central.storage-download.googleapis.com/maven2"
    web = _Web({f"{copy}/{n}.pom": httpx.Response(200, text=n) for n in "ab"})
    web.answers[f"{central}/a.pom"] = httpx.Response(403, text="This IP has been blocked")
    with _client(web) as client, RegistryClient(client) as shared:
        http, later = RegistryClient(shared), RegistryClient(shared)
        assert http.copied_hosts == []
        assert http.fetch(f"{central}/a.pom", accept_json=False).value == "a"
        assert later.fetch(f"{central}/b.pom", accept_json=False).value == "b"
        assert http.skipped_hosts == later.skipped_hosts == []  # nothing is missing
        assert http.copied_hosts == later.copied_hosts == ["repo1.maven.org"]
        assert RegistryClient(shared).copied_hosts == ["repo1.maven.org"]  # a later step that reuses the answers says so too
    assert web.asked == [f"{central}/a.pom", f"{copy}/a.pom", f"{copy}/b.pom"]


def test_a_copy_that_blocks_the_address_too_is_reported_and_left_alone() -> None:
    central, copy = "https://repo1.maven.org/maven2", "https://maven-central.storage-download.googleapis.com/maven2"
    web = _Web({f"{h}/a.pom": httpx.Response(403) for h in (central, copy)})
    with _client(web) as client, RegistryClient(client) as http:
        first = http.fetch(f"{central}/a.pom", accept_json=False)
        assert first.value is None and not first.final  # so it is not kept as "not found"
        assert not http.fetch(f"{central}/b.pom", accept_json=False).final
        assert http.skipped_hosts == ["maven-central.storage-download.googleapis.com"]
    assert web.asked == [f"{central}/a.pom", f"{copy}/a.pom"]


@pytest.mark.parametrize(("headers", "day"), [
    ({"x-goog-meta-last-modified": "Tue, 25 Feb 2025 16:43:14 GMT"}, "2025-02-25"),
    ({"x-goog-meta-mtime": "2017-10-20T06:32:39.000000000Z"}, "2017-10-20"),
    ({"x-goog-meta-mtime": "unknown"}, "2026-01-02"),
    ({}, "2026-01-02"),
])  # fmt: skip
def test_the_copy_gives_the_day_a_file_was_published_not_when_it_was_copied(headers: dict[str, str], day: str) -> None:
    url = "https://maven-central.storage-download.googleapis.com/maven2/a.pom"
    copied = {"Last-Modified": "Fri, 02 Jan 2026 10:00:00 GMT"}
    web = _Web({url: httpx.Response(200, text="a", headers=copied | headers)})
    with _client(web) as client, RegistryClient(client) as http:
        modified = http.fetch(url, accept_json=False).modified
    assert modified is not None and modified.tzinfo is not None
    assert modified.date().isoformat() == day


def test_a_copy_that_refuses_too_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.BACKOFF", 0.0)
    central, copy = "https://repo1.maven.org/maven2", "https://maven-central.storage-download.googleapis.com/maven2"
    web = _Web({f"{h}/a.pom": httpx.Response(429) for h in (central, copy)})
    with _client(web) as client, RegistryClient(client) as http:
        assert not http.fetch(f"{central}/a.pom", accept_json=False).final
        assert http.skipped_hosts == ["maven-central.storage-download.googleapis.com"]
