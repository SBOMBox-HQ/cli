"""Yarn and Bun projects are complete, Gradle repositories are told apart, and lookups go out in bulk."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.client import RegistryClient
from sbombox_core.enrich.registries import lookup, prefetch
from sbombox_core.generate import detect_ecosystem, missing_lockfiles
from sbombox_core.generate.complete import SOURCE_PROPERTY, complete_sbom
from sbombox_core.generate.gradle import gradle_repositories
from sbombox_core.generate.lockfiles import read_lockfile

from .test_package_sources import _sbom, _write

SHA512 = "sha512-" + base64.b64encode(b"\1" * 64).decode()
ROOT = json.dumps({
    "name": "demo", "private": True, "workspaces": ["packages/*", "!packages/fixture"],
    "dependencies": {"a": "^1.0.0"}, "devDependencies": {"tool": "^1.0.0"}, "resolutions": {"**/forced": "2.0.0"},
})  # fmt: skip
MEMBERS = {
    "package.json": ROOT,
    "packages/x/package.json": json.dumps({"name": "@demo/x", "dependencies": {"b": "^1.0.0", "@demo/y": "^1.0.0"}}),
    "packages/y/package.json": json.dumps({"name": "@demo/y", "optionalDependencies": {"@s/c": "^1.0.0"}}),
    "packages/fixture/package.json": json.dumps({"name": "fixture", "dependencies": {"tool": "^1.0.0"}}),
}
YARN_1 = f"""# yarn lockfile v1


a@^1.0.0:
  version "1.0.1"
  resolved "https://registry.yarnpkg.com/a/-/a-1.0.1.tgz#abc"
  integrity {SHA512}
  dependencies:
    b "^2.0.0"
    forced "^1.0.0"

b@^1.0.0:
  version "1.0.0"

b@^2.0.0:
  version "2.0.0"

"@s/c@^1.0.0":
  version "1.0.0"

forced@2.0.0:
  version "2.0.0"

forced@^3.0.0:
  version "3.0.0"

tool@^1.0.0:
  version "1.0.0"
  dependencies:
    b "^1.0.0"
    forced "^3.0.0"
"""
YARN_4 = """__metadata:
  version: 8

"@demo/x@workspace:packages/x":
  version: 0.0.0-use.local
  resolution: "@demo/x@workspace:packages/x"
  dependencies:
    "@demo/y": "npm:^1.0.0"
    b: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"@demo/y@npm:^1.0.0, @demo/y@workspace:packages/y":
  version: 0.0.0-use.local
  resolution: "@demo/y@workspace:packages/y"
  dependencies:
    "@s/c": "npm:^1.0.0"

"a@npm:^1.0.0":
  version: 1.0.1
  resolution: "a@npm:1.0.1"
  dependencies:
    b: "npm:^2.0.0"
    forced: "npm:^1.0.0"
    not-installed: "npm:^9.0.0"
  dependenciesMeta:
    not-installed:
      optional: true

"b@npm:^1.0.0":
  version: 1.0.0
  resolution: "b@npm:1.0.0"

"b@npm:^2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0"

"@s/c@npm:^1.0.0":
  version: 1.0.0
  resolution: "@s/c@npm:1.0.0"

"forced@npm:2.0.0":
  version: 2.0.0
  resolution: "forced@npm:2.0.0"

"forced@npm:^3.0.0":
  version: 3.0.0
  resolution: "forced@npm:3.0.0"

"tool@npm:^1.0.0":
  version: 1.0.0
  resolution: "tool@npm:1.0.0"
  dependencies:
    forced: "npm:^3.0.0"
"""
BUN = """{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "demo", "dependencies": { "a": "^1.0.0", }, "devDependencies": { "tool": "^1.0.0", }, },
    "packages/x": { "name": "@demo/x", "dependencies": { "b": "^1.0.0", "@demo/y": "workspace:*", }, },
    "packages/y": { "name": "@demo/y", "optionalDependencies": { "@s/c": "^1.0.0", }, },
  },
  "packages": {
    "@demo/x": ["@demo/x@workspace:packages/x"],
    "@demo/y": ["@demo/y@workspace:packages/y"],
    "@s/c": ["@s/c@1.0.0", "", { "cpu": ["x64", ], "os": ["linux", ], }, "sha512-x=="],
    "a": ["a@1.0.1", "", { "dependencies": { "b": "^2.0.0", "forced": "^1.0.0", "z,": "1", } }, "%s"],
    "a/b": ["b@2.0.0", "", {}, "sha512-, ]"],
    "b": ["b@1.0.0", "", {}, ""],
    "forced": ["forced@2.0.0", "", {}, ""],
    "tool": ["tool@1.0.0", "", { "dependencies": { "forced": "^3.0.0" } }, ""],
    "tool/forced": ["forced@3.0.0", "", {}, ""],
    "z,": ["z@1.0.0", "", {}, ""],
  },
}
""" % SHA512
SHIPPED = {"a@1.0.1", "b@1.0.0", "b@2.0.0", "@s/c@1.0.0", "forced@2.0.0"}


def _name(package: Any) -> str:
    return f"{package.namespace}/{package.name}" if package.namespace else package.name


@pytest.mark.parametrize(
    ("name", "text"), [("yarn.lock", YARN_1), ("yarn.lock", YARN_4), ("bun.lock", BUN)], ids=["yarn 1", "yarn 4", "bun"]
)
class TestWorkspaces:
    def _lock(self, root: Path, name: str, text: str) -> Any:
        [lock] = read_lockfile(_write(root, {**MEMBERS, name: text}) / name)
        return lock

    def test_what_every_member_ships_is_known(self, tmp_path: Path, name: str, text: str) -> None:
        lock = self._lock(tmp_path, name, text)
        assert lock.graph_problem is None
        extra = {"z@1.0.0"} if name == "bun.lock" else set()
        assert {f"{_name(p)}@{p.version}" for p in lock.shipped if not p.local} == SHIPPED | extra
        [a] = [p for p in lock.packages if p.name == "a"]
        assert {("b", "2.0.0"), ("forced", "2.0.0")} <= set(a.requires)
        assert ("a", "1.0.1") in lock.direct and ("b", "1.0.0") in lock.direct and ("tool", "1.0.0") in lock.direct
        if text is not YARN_4:
            assert [(h.alg, h.content) for h in a.hashes] == [("SHA-512", "01" * 64)]

    def test_packages_the_generator_left_out_are_added(self, tmp_path: Path, name: str, text: str) -> None:
        self._lock(tmp_path, name, text)
        a = "pkg:npm/a@1.0.1"
        sbom = _sbom([a, "pkg:npm/tool@1.0.0"], found_in={a: f"/{name}"})
        details = complete_sbom(sbom, tmp_path, detect_ecosystem(tmp_path))
        found = {c.purl: c for c in sbom.components}
        assert {"pkg:npm/b@1.0.0", "pkg:npm/b@2.0.0", "pkg:npm/%40s/c@1.0.0", "pkg:npm/forced@2.0.0"} <= set(found)
        assert "pkg:npm/forced@3.0.0" not in found  # only a development tool needs it
        assert not any("demo" in purl for purl in found)
        assert found["pkg:npm/%40s/c@1.0.0"].properties[SOURCE_PROPERTY] == name
        assert "pkg:npm/tool@1.0.0" not in found  # for development, though the generator does not say where it is from
        assert details.added == len(found) - 1
        graph = {d.ref: set(d.depends_on) for d in sbom.dependencies}
        assert {"pkg:npm/b@2.0.0", "pkg:npm/forced@2.0.0"} <= graph[a]
        assert {a, "pkg:npm/b@1.0.0", "pkg:npm/%40s/c@1.0.0"} <= graph["root"]


def test_a_yarn_project_in_a_folder_no_generator_read_is_left_alone(tmp_path: Path) -> None:
    _write(tmp_path, {f"docs/{name}": text for name, text in {**MEMBERS, "yarn.lock": YARN_1}.items()})
    sbom = _sbom(["pkg:pypi/flask@3.0.0"])
    assert complete_sbom(sbom, tmp_path, ["pypi"]).added == 0


def test_a_workspace_outside_the_project_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path / "other", {"package.json": json.dumps({"dependencies": {"tool": "^1.0.0"}})})
    root = _write(tmp_path / "p", {"package.json": json.dumps({"workspaces": ["../other", "link"]}), "yarn.lock": YARN_1})
    (root / "link").symlink_to(tmp_path / "other")
    assert read_lockfile(root / "yarn.lock")[0].shipped == []


def test_a_bun_lockfile_counts_as_one(tmp_path: Path) -> None:
    _write(tmp_path, {"bun.lock": BUN})
    assert detect_ecosystem(tmp_path) == ["npm"]
    assert missing_lockfiles(tmp_path, ["npm"]) == []


def test_digests_come_from_lockfiles_below_the_root(tmp_path: Path) -> None:
    _write(tmp_path, {"web/yarn.lock": YARN_1, "web/package.json": ROOT})
    a = "pkg:npm/a@1.0.1"
    sbom = _sbom([a], found_in={a: "/web/yarn.lock"})
    complete_sbom(sbom, tmp_path, ["pypi"])
    assert next(c for c in sbom.components if c.purl == a).hashes[0].content == "01" * 64


# ------------------------------------------------------------------ Gradle


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ('repositories { mavenCentral()\n maven("https://p") }', [("https://p", True, True)]),
        ('repositories { maven { url = uri("https://p") }\n mavenCentral() }', [("https://p", False, True)]),
        ("repositories { maven { url 'https://p' } }", [("https://p", False, True)]),
        ("repositories { maven { url privateUrl } }", [("privateUrl", False, True)]),
        ("repositories { maven { setUrl(\"https://p\") } }", [("https://p", False, True)]),
        ('repositories.maven("https://p")', [("https://p", False, True)]),
        ('repositories { mavenCentral { content { excludeGroup("a") } }\n maven("https://p") }', [("https://p", False, True)]),
        ('repositories { if (ci) { mavenCentral() }\n maven("https://p") }', [("https://p", False, True)]),
        ('repositories { // mavenCentral()\n maven("https://p") }', [("https://p", False, True)]),
        ('repositories { maven { url = "https://p"; content { includeGroup("com.other") } } }', [("https://p", False, False)]),
        ('repositories { maven("https://p") { content { includeGroupByRegex("com\\\\.ac.*") } } }', [("https://p", False, True)]),
        ('repositories { maven("https://p") { content { includeGroupByRegex("(a+)+") } } }', [("https://p", False, True)]),
        ('repositories { maven("https://p") { content { includeGroupAndSubgroups("com") } } }', [("https://p", False, True)]),
        ('repositories { maven("https://p") { content { includeModule("com.acme", "other") } } }', [("https://p", False, False)]),
        ('repositories { mavenCentral()\n exclusiveContent { forRepository { maven("https://p") }\n filter { includeGroup("com.acme") } } }', [("https://p", False, True)]),
        ('publishing { publications { maven(MavenPublication) { } }\n repositories { maven { url = "https://p" } } }', []),
    ],
)  # fmt: skip
def test_gradle_repositories(script: str, expected: list[tuple[str, bool, bool]]) -> None:
    """``expected``: the address, whether Maven Central is asked before it, whether it may hold com.acme:lib."""
    found = [(r.url, r.after_central, r.may_hold("com.acme", "lib")) for r in gradle_repositories(script)]
    assert found == expected


def test_an_endless_gradle_script_is_read_quickly() -> None:
    started = time.monotonic()
    for text in ("maven { " * 200_000, "repositories { maven { " * 100_000, "maven(" * 200_000, "/*" * 400_000):
        gradle_repositories(text)
    assert time.monotonic() - started < 5


def test_only_maven_central_hears_of_a_package_that_may_be_private(tmp_path: Path) -> None:
    _write(tmp_path, {"settings.gradle.kts": 'repositories { mavenCentral()\n maven("https://nexus.acme.test/r") }'})
    purls = [f"pkg:maven/com.acme/{n}@1.0.0" for n in ("open", "secret")] + ["pkg:maven/androidx.core/core@1.0.0"]
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        pom = request.url.path.endswith("/open-1.0.0.pom") or "androidx" in request.url.path
        return httpx.Response(200, text="<project><packaging>aar</packaging></project>") if pom else httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    complete_sbom(_sbom(purls), tmp_path, ["maven"], registry=True, client=client)
    assert [u for u in asked if "secret" in u] == ["https://repo1.maven.org/maven2/com/acme/secret/1.0.0/secret-1.0.0.pom"]
    assert any("deps.dev" in u for u in asked if "open" in u)
    assert "https://dl.google.com/android/maven2/androidx/core/core/1.0.0/core-1.0.0.aar.sha256" in asked


# ------------------------------------------------------------------ bulk lookups


@pytest.mark.parametrize("works", [True, False])
def test_licences_are_asked_for_in_bulk(works: bool) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "POST" and works:
            keys = [r["versionKey"] for r in json.loads(request.content)["requests"]]
            return httpx.Response(200, json={"responses": [
                {"request": {"versionKey": k}, **({} if k["name"] == "crate0" else {"version": {"licenses": ["MIT"]}})}
                for k in keys
            ]})  # fmt: skip
        if request.method == "GET" and not works:
            return httpx.Response(200, json={"licenses": ["MIT"]})
        return httpx.Response(500)

    wanted = [("cargo", None, f"crate{n}", "1.0.0", {"license"}) for n in range(150)]
    with RegistryClient(httpx.Client(transport=httpx.MockTransport(handler))) as client:
        prefetch([*wanted, ("npm", None, "left-pad", "1.0.0", {"license", "hash"})], client)
        found = [lookup(*w[:4], client, set(w[4])).licenses for w in wanted]
    assert len(requests) == (2 if works else 152)
    assert found == [[] if works and n == 0 else ["MIT"] for n in range(150)]
    assert not any(b"left-pad" in r.content for r in requests)


def test_npm_asks_the_registry_only_for_what_the_batch_does_not_say() -> None:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        if request.method == "POST":
            known = {"licenses": ["MIT"], "links": [{"label": "SOURCE_REPO", "url": "git+https://github.com/acme/tools.git"}]}
            keys = [r["versionKey"] for r in json.loads(request.content)["requests"]]
            return httpx.Response(200, json={"responses": [
                {"request": {"versionKey": k}, "version": {} if k["name"] == "p3" else known} for k in keys
            ]})  # fmt: skip
        return httpx.Response(200, json={"license": "ISC", "author": {"name": "Ada"}, "dist": {"integrity": "sha512-" + "A" * 86 + "=="}})

    needs = {"license", "supplier"}
    with RegistryClient(httpx.Client(transport=httpx.MockTransport(handler))) as client:
        prefetch([("npm", None, f"p{n}", "1.0.0", needs) for n in range(60)], client)
        found = [lookup("npm", None, f"p{n}", "1.0.0", client, set(needs)) for n in range(60)]
        assert asked[1:] == ["https://registry.npmjs.org/p3/1.0.0"]
        assert {(f.licenses[0], f.supplier) for f in found} == {("MIT", "acme"), ("ISC", "Ada")}
        # A digest only the registry has, and its one answer has the rest.
        fact = lookup("npm", None, "other", "1.0.0", client, {*needs, "hash"})
        assert fact.hash and (fact.licenses, fact.supplier) == (["ISC"], "Ada") and len(asked) == 3


def test_a_pattern_with_stars_is_not_a_comment() -> None:
    text = """
        spotless { target "src/**/*.java" }
        repositories { maven { url "https://nexus.acme.test/" } } // "quoted
        tasks.jar { exclude '**/x/*' }  /* repositories { maven { url "https://commented.test/" } } */
    """
    assert [r.url for r in gradle_repositories(text)] == ["https://nexus.acme.test/"]
