"""Private packages are never looked up in public registries, and syft's links are corrected from lockfiles."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.lockfiles import read_lockfile
from sbombox_core.generate.python import complete_python_sbom

PRIVATE = "npm.acme.test"


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _sbom(purls: list[str], *, found_in: dict[str, str] | None = None, links: dict[str, list[str]] | None = None) -> Any:
    components = []
    for purl in purls:
        name, _, version = purl.split("?")[0].rpartition("@")
        component: dict[str, Any] = {"type": "library", "name": name.split("/")[-1], "version": version,
                                     "purl": purl, "bom-ref": purl}  # fmt: skip
        if found_in and purl in found_in:
            component["properties"] = [{"name": "syft:location:0:path", "value": found_in[purl]}]
        components.append(component)
    return load(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
        "metadata": {"component": {"type": "application", "name": "demo", "bom-ref": "root"}},
        "dependencies": [{"ref": r, "dependsOn": t} for r, t in (links or {}).items()],
    }))  # fmt: skip


def _asked(root: Path, purls: list[str], **sbom: Any) -> tuple[set[str], dict[str, int]]:
    """The packages whose name went out, and what was withheld."""
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url).lower())
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    document = _sbom(purls, **sbom)
    if purls[0].startswith("pkg:pypi/"):
        withheld = complete_python_sbom(document, root, registry=True, client=client).withheld
    else:
        withheld = complete_sbom(document, root, ["generic"], registry=True, client=client).withheld
    names = {p: p.split("?")[0].rpartition("@")[0].split("/")[-1].lower() for p in purls}
    return {p for p, n in names.items() if any(n in r for r in requests)}, withheld


PNPM = "lockfileVersion: '9.0'\npackages:\n  '@acme/secret@1.0.0':\n    resolution: {integrity: x}\n  open@1.0.0:\n    resolution: {integrity: x}\nsnapshots:\n  '@acme/secret@1.0.0': {}\n  open@1.0.0: {}\n"
SECRET, OPEN = "pkg:npm/%40acme/secret@1.0.0", "pkg:npm/open@1.0.0"
NPM = [SECRET, OPEN]


def _npm_lock(url: str) -> str:
    return json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "demo"},
        "node_modules/@acme/secret": {"version": "1.0.0", "resolved": url},
        "node_modules/open": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/open/-/open-1.0.0.tgz"},
    }})  # fmt: skip


@pytest.mark.parametrize(
    "files",
    [
        {"package-lock.json": _npm_lock(f"https://{PRIVATE}/secret.tgz")},
        {"package-lock.json": _npm_lock("git+ssh://git@github.com/acme/secret.git#abc")},
        {"package-lock.json": _npm_lock("file:../secret")},
        {"pnpm-lock.yaml": PNPM, ".npmrc": f"@acme:registry=https://{PRIVATE}/\n"},
        {"pnpm-lock.yaml": PNPM, ".npmrc": "@acme:registry = ${ACME_REGISTRY}\n"},
        {"pnpm-lock.yaml": PNPM, "pnpm-workspace.yaml": f"registries:\n  '@acme': https://{PRIVATE}/\n"},
        {"pnpm-lock.yaml": PNPM.replace("secret@1.0.0':\n    resolution: {", f"secret@1.0.0':\n    resolution: {{tarball: 'https://{PRIVATE}/s.tgz', ")},
        {"yarn.lock": f'"@acme/secret@^1":\n  version "1.0.0"\n  resolved "https://{PRIVATE}/s.tgz#1"\n\nopen@^1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/open/-/open-1.0.0.tgz#1"\n'},
        {"yarn.lock": '"@acme/secret@npm:^1":\n  version: 1.0.0\n  resolution: "@acme/secret@npm:1.0.0"\n', ".yarnrc.yml": f"npmScopes:\n  acme:\n    npmRegistryServer: https://{PRIVATE}\n"},
        {"yarn.lock": f'"@acme/secret@npm:^1":\n  version: 1.0.0\n  resolution: "@acme/secret@npm:1.0.0::__archiveUrl=https%3A%2F%2F{PRIVATE}%2Fs.tgz"\n'},
        {"bun.lock": f'{{\n  "packages": {{\n    "@acme/secret": ["@acme/secret@1.0.0", "https://{PRIVATE}/s.tgz", {{}}, "x"],\n    "open": ["open@1.0.0", "", {{}}, "x"],\n  }},\n}}\n'},
        {"bun.lock": '{"packages": {}}', "bunfig.toml": f'[install.scopes]\nacme = {{ url = "https://{PRIVATE}/", token = "$T" }}\n'},
        # The project's own workspace member.
        {"pnpm-lock.yaml": PNPM, "libs/secret/package.json": '{"name": "@acme/secret", "version": "1.0.0"}'},
    ],
)  # fmt: skip
def test_npm_packages_from_elsewhere_are_not_looked_up(tmp_path: Path, files: dict[str, str]) -> None:
    asked, withheld = _asked(_write(tmp_path, files), NPM)
    assert asked == {OPEN}
    assert sum(withheld.values()) == 1


def test_the_users_own_settings_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _write(tmp_path / "home", {".npmrc": f"registry=https://user:pw@{PRIVATE}/npm/\n"})
    monkeypatch.setenv("HOME", str(home))
    project = _write(tmp_path / "p", {"pnpm-lock.yaml": PNPM})
    # The host alone is reported, never the credentials.
    assert _asked(project, NPM) == (set(), {PRIVATE: 2})
    # A lockfile that says a package is from npm is believed; the project's own setting overrides the user's.
    assert _asked(_write(tmp_path / "q", {"package-lock.json": _npm_lock("https://registry.npmjs.org/x")}), NPM)[0] == {SECRET, OPEN}
    _write(project, {".npmrc": "registry=https://registry.npmjs.org/\n"})
    assert _asked(project, NPM)[0] == {SECRET, OPEN}


def test_a_mirror_the_user_names_counts_as_public(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _write(tmp_path, {"package-lock.json": _npm_lock(f"https://{PRIVATE}/s.tgz")})
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", f"other.test, https://{PRIVATE}/npm")
    assert _asked(project, NPM)[0] == {OPEN}  # another path on that host
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", PRIVATE)
    assert _asked(project, NPM) == ({SECRET, OPEN}, {})


def test_settings_of_another_project_in_the_repository_do_not_count(tmp_path: Path) -> None:
    fixture = {"test/fixture/.npmrc": "registry=http://localhost:4873\n", "test/fixture/package-lock.json": "broken"}
    _write(tmp_path, {"pnpm-lock.yaml": PNPM, **fixture})
    assert _asked(tmp_path, NPM)[0] == {SECRET, OPEN}
    inside = dict.fromkeys(NPM, "/test/fixture/package-lock.json")
    assert _asked(tmp_path, NPM, found_in=inside) == (set(), {"localhost:4873": 2})


def test_packages_of_an_unreadable_lockfile_are_not_looked_up(tmp_path: Path) -> None:
    _write(tmp_path, {"package-lock.json": "{ broken"})
    assert _asked(tmp_path, NPM) == (set(), {"a lockfile that could not be read": 2})


CARGO = '[[package]]\nname = "{}"\nversion = "1.0.0"\nsource = "{}"\n'
HEX = '"{0}": {{:hex, :{0}, "1.0.0", "aa", [:mix], [], "{1}", "' + "a" * 64 + '"}},\n'
NUGET = '<configuration><packageSources><clear/>{}</packageSources>{}</configuration>'
FEEDS = '<add key="nuget.org" value="https://api.nuget.org/v3/index.json"/><add key="acme" value="https://nuget.acme.test/v3"/>'
MAPPING = '<packageSourceMapping><packageSource key="nuget.org"><package pattern="*"/></packageSource><packageSource key="acme"><package pattern="secret*"/></packageSource></packageSourceMapping>'
POM = "<project><groupId>x</groupId><artifactId>y</artifactId><repositories><repository><url>{}</url></repository></repositories></project>"


@pytest.mark.parametrize(
    ("kind", "files", "opened"),
    [
        ("cargo", {"Cargo.lock": CARGO.format("secret", "registry+https://crates.acme.test/index") + CARGO.format("open", "registry+https://github.com/rust-lang/crates.io-index")}, True),
        ("cargo", {"Cargo.lock": CARGO.format("secret", "git+https://github.com/acme/secret#a") + CARGO.format("open", "sparse+https://index.crates.io/")}, True),
        ("gem", {"Gemfile.lock": "GEM\n  remote: https://gems.acme.test/\n  specs:\n    secret (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    open (1.0.0)\n"}, True),
        ("gem", {"Gemfile.lock": "GIT\n  remote: https://github.com/acme/secret\n  specs:\n    secret (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    open (1.0.0)\n"}, True),
        ("hex", {"mix.lock": "%{\n" + HEX.format("secret", "hexpm:acme") + HEX.format("open", "hexpm") + "}"}, True),
        ("hex", {"mix.lock": '%{\n"secret": {:git, "https://git.acme.test/s.git", "abc", []},\n' + HEX.format("open", "hexpm") + "}"}, True),
        ("pub", {"pubspec.lock": 'packages:\n  secret: {source: hosted, version: "1.0.0", description: {url: "https://pub.acme.test"}}\n  open: {source: hosted, version: "1.0.0", description: {url: "https://pub.dev"}}\n'}, True),
        ("cocoapods", {"Podfile.lock": "PODS:\n  - secret (1.0.0)\n  - open (1.0.0)\nSPEC REPOS:\n  https://git.acme.test/specs.git:\n    - secret\n  trunk:\n    - open\n"}, True),
        ("cocoapods", {"Podfile.lock": "PODS:\n  - secret (1.0.0)\n  - open (1.0.0)\nEXTERNAL SOURCES:\n  secret:\n    :path: ../secret\n"}, True),
        ("nuget", {"NuGet.config": NUGET.format(FEEDS, MAPPING)}, True),
        ("nuget", {"NuGet.config": NUGET.format(FEEDS, "")}, False),
        ("maven", {"pom.xml": POM.format("https://nexus.acme.test/repo")}, False),
        ("maven", {"pom.xml": POM.format("https://repo.maven.apache.org/maven2")}, None),
        ("maven", {"build.gradle": 'repositories {\n  maven { url "https://nexus.acme.test/repo" }\n  mavenCentral()\n}\n'}, False),
        ("maven", {"build.gradle.kts": 'repositories { maven("https://nexus.acme.test/repo") }\n'}, False),
        ("maven", {"build.gradle.kts": 'repositories { maven { url = uri("https://nexus.acme.test/repo") } }\n'}, False),
        ("pypi", {"requirements.txt": "--extra-index-url https://pypi.acme.test/simple\nsecret==1.0.0\nopen==1.0.0\n"}, False),
        ("pypi", {"requirements.txt": "secret @ git+https://github.com/acme/secret\nopen==1.0.0\n"}, True),
        ("pypi", {"uv.lock": 'version = 1\n[[package]]\nname = "secret"\nversion = "1.0.0"\nsource = { git = "https://github.com/acme/secret" }\n[[package]]\nname = "open"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'}, True),
        ("pypi", {"poetry.lock": '[[package]]\nname = "secret"\nversion = "1.0.0"\n[package.source]\ntype = "legacy"\nurl = "https://pypi.acme.test/simple"\n[[package]]\nname = "open"\nversion = "1.0.0"\n'}, True),
        ("pypi", {"Pipfile.lock": json.dumps({"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "acme", "url": "https://pypi.acme.test"}]}, "default": {"secret": {"version": "==1.0.0", "index": "acme"}, "open": {"version": "==1.0.0", "index": "pypi"}}})}, True),
    ],
)  # fmt: skip
def test_other_ecosystems(tmp_path: Path, kind: str, files: dict[str, str], opened: bool | None) -> None:
    """``opened``: whether the public package can be told apart; ``None`` when both are public."""
    group = "acme/" if kind == "maven" else ""
    secret, public = f"pkg:{kind}/{group}secret@1.0.0", f"pkg:{kind}/{group}open@1.0.0"
    asked, _ = _asked(_write(tmp_path, files), [secret, public])
    assert asked == ({secret, public} if opened is None else {public} if opened else set())


@pytest.mark.parametrize("name", ["GOPRIVATE", "file"])
def test_go_modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    if name == "file":
        monkeypatch.setenv("HOME", str(_write(tmp_path / "home", {".config/go/env": "GOPRIVATE=github.com/acme/*\n"})))
    else:
        monkeypatch.setenv(name, "*.other.test,github.com/acme/*")
    _write(tmp_path / "p", {"go.mod": "module github.com/x/y\n\nrequire example.com/swapped v1.0.0\nreplace example.com/swapped => ./swapped\n"})
    private = ["pkg:golang/github.com/acme/secret@v1.0.0", "pkg:golang/git.corp.internal/tools@v1.0.0", "pkg:golang/example.com/swapped@v1.0.0"]
    public = "pkg:golang/github.com/open/lib@v1.0.0"
    assert _asked(tmp_path / "p", [*private, public])[0] == {public}


def test_a_git_dependency_gets_its_supplier_from_its_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path, {"Cargo.lock": CARGO.format("secret", "git+https://github.com/acme/secret?branch=main#abc")})
    purl = "pkg:cargo/secret@1.0.0"
    refuse = httpx.Client(transport=httpx.MockTransport(lambda request: pytest.fail(f"asked {request.url}")))
    sbom = _sbom([purl])
    details = complete_sbom(sbom, tmp_path, ["cargo"], registry=True, client=refuse)
    [component] = sbom.components
    assert (component.supplier.name, details.withheld) == ("acme", {"github.com": 1})
    assert component.properties["sbombox:supplier:source"] == "repository-owner"
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "github.com")
    assert _asked(tmp_path, [purl])[0] == {purl}


def test_subspec_links_are_left_alone(tmp_path: Path) -> None:
    _write(tmp_path, {"Podfile.lock": "PODS:\n  - a/Core (1.0.0)\n  - a/Extra (1.0.0):\n    - b\n  - b (1.0.0)\n"})
    core, b = "pkg:cocoapods/a@1.0.0#Core", "pkg:cocoapods/b@1.0.0"
    sbom = _sbom([b], found_in={b: "/Podfile.lock"})
    sbom.components[0].bom_ref = b
    extra = sbom.components[0].model_copy(deep=True)
    extra.name, extra.purl, extra.bom_ref = "a/Core", "pkg:cocoapods/a%2FCore@1.0.0", core
    sbom.components.append(extra)
    complete_sbom(sbom, tmp_path, ["generic"])
    assert not [d for d in sbom.dependencies if d.ref == core and d.depends_on]


def test_a_large_hostile_settings_file_is_cheap(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": "maven { " * 200_000, ".npmrc": "@a:registry" + " " * 1_000_000 + "\n", "yarn.lock": '"' * 1_000_000})
    _asked(tmp_path, ["pkg:maven/a/b@1", OPEN])


# ------------------------------------------------------------------ links

A1, B1, B2, C1 = (f"pkg:npm/{n}" for n in ("a@1.0.0", "b@1.0.0", "b@2.0.0", "c@1.0.0"))


def _lock(a_requires: str) -> str:
    return f"""lockfileVersion: '9.0'
importers: {{.: {{dependencies: {{a: {{specifier: '1', version: 1.0.0}}, c: {{specifier: '1', version: 1.0.0}}}}}}}}
packages: {{a@1.0.0: {{}}, b@1.0.0: {{}}, b@2.0.0: {{}}, c@1.0.0: {{}}}}
snapshots: {{a@1.0.0: {{dependencies: {{b: {a_requires}}}}}, b@1.0.0: {{}}, b@2.0.0: {{}}, c@1.0.0: {{dependencies: {{b: 2.0.0}}}}}}
"""


def _links(root: Path, found_in: dict[str, str], *twice: str) -> tuple[dict[str, set[str]], CompletionDetails]:
    """Syft's result for a and c, each linked to both versions of b."""
    sbom = _sbom([A1, B1, B2, C1], found_in=found_in, links={A1: [B1, B2], C1: [B1, B2]})
    for path in twice:  # the same package from a second lockfile, which completion merges
        again = sbom.components[0].model_copy(deep=True)
        again.bom_ref, again.properties = "again", {"syft:location:0:path": path}
        sbom.components.append(again)
    details = complete_sbom(sbom, root, ["npm"])
    return {d.ref: set(d.depends_on) for d in sbom.dependencies}, details


def test_links_to_versions_the_lockfile_does_not_give_are_removed(tmp_path: Path) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": _lock("1.0.0")})
    graph, details = _links(tmp_path, dict.fromkeys((A1, B1, B2, C1), "/pnpm-lock.yaml"))
    assert (graph[A1], graph[C1], details.wrong_edges) == ({B1}, {B2}, 2)


def test_a_package_in_two_lockfiles_has_the_links_of_both(tmp_path: Path) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": _lock("1.0.0"), "sub/pnpm-lock.yaml": _lock("2.0.0")})
    graph, _ = _links(tmp_path, dict.fromkeys((A1, B1, B2, C1), "/pnpm-lock.yaml"), "/sub/pnpm-lock.yaml")
    assert (graph[A1], graph[C1]) == ({B1, B2}, {B2})


@pytest.mark.parametrize("second", ["/sub/bun.lock", "/sub/package-lock.json", "/node_modules/a/package.json"])
def test_links_stay_when_a_lockfile_cannot_be_read(tmp_path: Path, second: str) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": _lock("1.0.0"), second.lstrip("/"): "{ broken"})
    graph, _ = _links(tmp_path, dict.fromkeys((A1, B1, B2, C1), "/pnpm-lock.yaml"), second)
    assert (graph[A1], graph[C1]) == ({B1, B2}, {B2})


def test_links_stay_without_locations(tmp_path: Path) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": _lock("1.0.0")})
    graph, details = _links(tmp_path, {})
    assert (graph[A1], details.wrong_edges) == ({B1, B2}, 0)


@pytest.mark.parametrize(
    "text",
    [
        'a@^1, a@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/a"\n  dependencies:\n    b "^1"\n\nb@^1:\n  version "1.0.0"\n\nb@^2:\n  version "2.0.0"\n\nc@1:\n  version "1.0.0"\n  dependencies:\n    b "^2"\n',
        '__metadata:\n  version: 8\n\n"a@npm:^1, a@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n  dependencies:\n    b: "npm:^1"\n  languageName: node\n\n"b@npm:^1":\n  version: 1.0.0\n  resolution: "b@npm:1.0.0"\n\n"b@npm:^2":\n  version: 2.0.0\n  resolution: "b@npm:2.0.0"\n\n"c@npm:1":\n  version: 1.0.0\n  resolution: "c@npm:1.0.0"\n  dependencies:\n    b: "npm:^2"\n',
    ],
    ids=["yarn 1", "yarn 4"],
)  # fmt: skip
def test_yarn_links(tmp_path: Path, text: str) -> None:
    _write(tmp_path, {"yarn.lock": text})
    assert len(read_lockfile(tmp_path / "yarn.lock")[0].packages) == 4
    graph, _ = _links(tmp_path, dict.fromkeys((A1, B1, B2, C1), "/yarn.lock"))
    assert (graph[A1], graph[C1]) == ({B1}, {B2})
