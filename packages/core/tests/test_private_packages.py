"""Names of private packages are never sent to public registries (sbombox_core.generate.sources)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.python import PythonDetails, complete_python_sbom

H = "a" * 64
CRATES = "registry+https://github.com/rust-lang/crates.io-index"


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _component(purl: str, **extra: Any) -> dict[str, Any]:
    name, _, version = purl.split("?")[0].split("/", 1)[1].rpartition("@")
    return {"type": "library", "name": unquote(name), "version": version, "purl": purl, "bom-ref": purl, **extra}


def _ask(root: Path, *components: str | dict[str, Any]) -> tuple[list[str], CompletionDetails | PythonDetails]:
    """Complete an SBOM of ``components`` in ``root``; every URL requested, unescaped, and the summary."""
    urls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        urls.append(unquote(str(request.url)))
        return httpx.Response(404)

    items = [_component(c) if isinstance(c, str) else c for c in components]
    sbom = load(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": items}))
    client = httpx.Client(transport=httpx.MockTransport(answer))
    kind = items[0]["purl"].split(":")[1].split("/")[0]
    if kind == "pypi":
        return urls, complete_python_sbom(sbom, root, registry=True, client=client)
    ecosystem = kind
    return urls, complete_sbom(sbom, root, [ecosystem], registry=True, client=client)


def _npm_lock(packages: dict[str, Any], version: int = 3) -> str:
    return json.dumps({"name": "app", "lockfileVersion": version, "packages": packages})


NPM = _npm_lock(
    {
        "": {"name": "app"},
        "node_modules/@acme/secret-lib": {
            "version": "2.0.0",
            "resolved": "https://npm.acme.internal/@acme/secret-lib/-/secret-lib-2.0.0.tgz",
        },
        "node_modules/ms": {"version": "2.1.3", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"},
    }
)
SECRET, MS = "pkg:npm/%40acme/secret-lib@2.0.0", "pkg:npm/ms@2.1.3"

#: Lockfile name and text, the purl of a private package in it, and of a public one.
LOCKFILES = {
    "npm": ({"package-lock.json": NPM}, SECRET, MS),
    "npm-shrinkwrap": ({"npm-shrinkwrap.json": NPM}, SECRET, MS),
    "npm-both-files": ({"npm-shrinkwrap.json": _npm_lock({}), "package-lock.json": NPM}, SECRET, MS),
    "npm-v1": (
        {
            "package-lock.json": json.dumps(
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "@acme/secret-lib": {"version": "2.0.0", "resolved": "https://npm.acme.com/s/-/s-2.0.0.tgz"},
                        "ms": {"version": "2.1.3"},
                    },
                }
            )
        },
        SECRET,
        MS,
    ),
    "npm-git": (
        {
            "package-lock.json": _npm_lock(
                {
                    "node_modules/secret": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/a/secret.git#ab"},
                    "node_modules/ms": {"version": "2.1.3"},
                }
            )
        },
        "pkg:npm/secret@1.0.0",
        MS,
    ),
    "npm-alias": (
        {
            "package-lock.json": _npm_lock(
                {
                    "node_modules/short": {
                        "name": "@acme/secret-lib", "version": "2.0.0", "resolved": "https://npm.acme.com/s.tgz",
                    }
                }
            )
        },
        SECRET,
        MS,
    ),
    "npm-bundled-in-a-private-package": (
        {
            "package-lock.json": _npm_lock(
                {
                    "node_modules/@acme/x": {"version": "1.0.0", "resolved": "https://npm.acme.com/x.tgz"},
                    "node_modules/@acme/x/node_modules/secret-inner": {"version": "1.0.0", "inBundle": True},
                }
            )
        },
        "pkg:npm/secret-inner@1.0.0",
        MS,
    ),
    "npm-workspace": (
        {
            "package-lock.json": _npm_lock(
                {
                    "node_modules/@acme/secret-lib": {"resolved": "libs/s", "link": True},
                    "libs/s": {"name": "@acme/secret-lib", "version": "2.0.0"},
                }
            )
        },
        SECRET,
        MS,
    ),
    "pnpm-tarball": (
        {
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n"
            "  '@acme/secret-lib@2.0.0':\n    resolution: {integrity: x, tarball: https://npm.acme.com/s.tgz}\n"
            "  ms@2.1.3:\n    resolution: {integrity: x}\n"
        },
        SECRET,
        MS,
    ),
    "pnpm-5-host-key": (
        {
            "pnpm-lock.yaml": "lockfileVersion: 5.4\npackages:\n"
            "  npm.acme.com/@acme/secret-lib/2.0.0:\n    resolution: {integrity: x}\n"
            "    name: '@acme/secret-lib'\n    version: 2.0.0\n"
            "  /ms/2.1.3:\n    resolution: {integrity: x}\n"
        },
        SECRET,
        MS,
    ),
    "yarn-1": (
        {
            "yarn.lock": '# yarn lockfile v1\n\n"@acme/secret-lib@^2.0.0":\n  version "2.0.0"\n'
            '  resolved "https://npm.acme.com/@acme/secret-lib/-/secret-lib-2.0.0.tgz#abc"\n\n'
            'ms@2.1.3, ms@^2.1.0:\n  version "2.1.3"\n'
            '  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#574c"\n'
        },
        SECRET,
        MS,
    ),
    "yarn-4": (
        {
            "yarn.lock": '__metadata:\n  version: 8\n\n"@acme/secret-lib@npm:^2.0.0":\n  version: 2.0.0\n'
            '  resolution: "@acme/secret-lib@npm:2.0.0::__archiveUrl=https%3A%2F%2Fnpm.acme.com%2Fs.tgz"\n\n'
            '"ms@npm:^2.1.0":\n  version: 2.1.3\n  resolution: "ms@npm:2.1.3"\n'
        },
        SECRET,
        MS,
    ),
    "yarn-4-workspace": (
        {
            "yarn.lock": '"@acme/secret-lib@workspace:*, @acme/secret-lib@workspace:libs/s":\n'
            '  version: 0.0.0-use.local\n  resolution: "@acme/secret-lib@workspace:libs/s"\n'
        },
        SECRET,
        MS,
    ),
    "cargo": (
        {
            "Cargo.lock": f"""version = 4
[[package]]
name = "secret-crate"
version = "1.0.0"
source = "sparse+https://cargo.acme.com/index/"
[[package]]
name = "serde"
version = "1.0.0"
source = "{CRATES}"
"""
        },
        "pkg:cargo/secret-crate@1.0.0",
        "pkg:cargo/serde@1.0.0",
    ),
    "cargo-member": (
        {"Cargo.lock": '[[package]]\nname = "secret-crate"\nversion = "1.0.0"\n'},
        "pkg:cargo/secret-crate@1.0.0",
        "pkg:cargo/serde@1.0.0",
    ),
    "gem": (
        {
            "Gemfile.lock": "GEM\n  remote: https://gems.acme.com/\n  specs:\n    secret-gem (1.0.0)\n\n"
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nDEPENDENCIES\n  rack\n  secret-gem!\n"
        },
        "pkg:gem/secret-gem@1.0.0",
        "pkg:gem/rack@3.0.0",
    ),
    "gem-path": (
        {
            "Gemfile.lock": "PATH\n  remote: engines/s\n  specs:\n    secret-gem (1.0.0)\n\n"
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n"
        },
        "pkg:gem/secret-gem@1.0.0",
        "pkg:gem/rack@3.0.0",
    ),
    "gem-one-of-two-remotes": (
        {
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  remote: https://gems.acme.com/\n  specs:\n"
            "    secret-gem (1.0.0)\n"
        },
        "pkg:gem/secret-gem@1.0.0",
        "pkg:gem/rack@3.0.0",
    ),
    "pub": (
        {
            "pubspec.lock": "packages:\n"
            "  secret_pkg:\n    dependency: direct main\n    source: hosted\n    version: 1.0.0\n"
            "    description: {name: secret_pkg, url: 'https://pub.acme.com'}\n"
            "  http:\n    dependency: direct main\n    source: hosted\n    version: 1.2.0\n"
            "    description: {name: http, url: 'https://pub.dev'}\n"
        },
        "pkg:pub/secret_pkg@1.0.0",
        "pkg:pub/http@1.2.0",
    ),
    "cocoapods": (
        {
            "Podfile.lock": "PODS:\n  - SecretKit (1.0.0)\n  - Alamofire (5.0.0)\n"
            "SPEC REPOS:\n  https://git.acme.com/specs.git:\n    - SecretKit\n  trunk:\n    - Alamofire\n"
        },
        "pkg:cocoapods/SecretKit@1.0.0",
        "pkg:cocoapods/Alamofire@5.0.0",
    ),
    "cocoapods-external": (
        {
            "Podfile.lock": "PODS:\n  - SecretKit (1.0.0)\n"
            "EXTERNAL SOURCES:\n  SecretKit:\n    :git: https://git.acme.com/kit.git\n"
        },
        "pkg:cocoapods/SecretKit@1.0.0",
        "pkg:cocoapods/Alamofire@5.0.0",
    ),
    "mix-organisation": (
        {
            "mix.lock": "%{\n"
            f'  "secret_app": {{:hex, :secret_app, "1.0.0", "{H}", [:mix], '
            f'[{{:jason, "~> 1.0", [hex: :jason, repo: "hexpm", optional: false]}}], "hexpm:acme", "{H}"}},\n'
            f'  "jason": {{:hex, :jason, "1.4.1", "{H}", [:mix], [], "hexpm", "{H}"}},\n}}\n'
        },
        "pkg:hex/secret_app@1.0.0",
        "pkg:hex/jason@1.4.1",
    ),
    "mix-git": (
        {"mix.lock": '%{\n  "secret_app": {:git, "https://git.acme.com/s.git", "abc", []},\n}\n'},
        "pkg:hex/secret_app@1.0.0",
        "pkg:hex/jason@1.4.1",
    ),
    "rebar-git": (
        {"rebar.lock": '[{<<"secret_app">>,\n  {git,"https://git.acme.com/s.git",{ref,"abc"}},\n  0}].\n'},
        "pkg:hex/secret_app@1.0.0",
        "pkg:hex/jason@1.4.1",
    ),
    "conan": (
        {"conan.lock": json.dumps({"version": "0.5", "requires": ["secret/1.0@acme/stable#ab%1", "zlib/1.3#cd%1"]})},
        "pkg:conan/secret@1.0",
        "pkg:conan/zlib@1.3",
    ),
    "go-replaced-by-a-directory": (
        {"go.mod": "module go.acme.com/app\nrequire go.acme.com/secret v1.0.0\nreplace go.acme.com/secret => ../s\n"},
        "pkg:golang/go.acme.com/secret@v1.0.0",
        "pkg:golang/github.com/google/uuid@v1.6.0",
    ),
    "go-internal-host": (
        {"go.mod": "module app\n"},
        "pkg:golang/git.acme.internal/team/secret@v1.0.0",
        "pkg:golang/github.com/google/uuid@v1.6.0",
    ),
    "nuget-project": (
        {
            "packages.lock.json": json.dumps(
                {"dependencies": {"net8.0": {"Acme.Secret": {"type": "Project"}, "Serilog": {"resolved": "4.0.0"}}}}
            )
        },
        "pkg:nuget/Acme.Secret@1.0.0",
        "pkg:nuget/Serilog@4.0.0",
    ),
    "maven-module": (
        {"core/pom.xml": "<project><groupId>com.acme</groupId><artifactId>secret</artifactId></project>"},
        "pkg:maven/com.acme/secret@1.0",
        "pkg:maven/org.slf4j/slf4j-api@2.0.0",
    ),
    "uv": (
        {
            "uv.lock": '[[package]]\nname = "secret-py"\nversion = "1.0"\n'
            'source = { registry = "https://pypi.acme.com/simple" }\n'
            '[[package]]\nname = "httpx"\nversion = "0.28.1"\nsource = { registry = "https://pypi.org/simple" }\n'
        },
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "uv-git": (
        {"uv.lock": '[[package]]\nname = "secret-py"\nversion = "1.0"\nsource = { git = "https://git.acme.com/s" }\n'},
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "poetry": (
        {
            "poetry.lock": '[[package]]\nname = "Secret_Py"\nversion = "1.0"\n[package.source]\ntype = "legacy"\n'
            'url = "https://pypi.acme.com/simple"\nreference = "acme"\n'
            '[[package]]\nname = "httpx"\nversion = "0.28.1"\n'
        },
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "pipenv": (
        {
            "Pipfile.lock": json.dumps(
                {
                    "_meta": {
                        "sources": [
                            {"name": "pypi", "url": "https://pypi.org/simple"},
                            {"name": "acme", "url": "https://pypi.acme.com/simple"},
                        ]
                    },
                    "default": {
                        "secret-py": {"version": "==1.0"},  # Pipenv does not say which index this came from
                        "httpx": {"version": "==0.28.1", "index": "pypi"},
                    },
                }
            )
        },
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "pdm": (
        {"pdm.lock": '[[package]]\nname = "secret-py"\nversion = "1.0"\ngit = "https://git.acme.com/s.git"\n'},
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "requirements-url": (
        {
            "requirements.txt": "secret-py @ https://files.acme.com/secret_py-1.0-py3-none-any.whl\nhttpx==0.28.1\n"
        },
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
    "requirements-path": (
        {
            "requirements.txt": "-e ./libs/s\nhttpx==0.28.1\n",
            "libs/s/pyproject.toml": '[project]\nname = "secret-py"\n',
        },
        "pkg:pypi/secret-py@1.0",
        "pkg:pypi/httpx@0.28.1",
    ),
}


def _bare(purl: str) -> str:
    """The part of a purl's name no request may contain."""
    return unquote(purl.split("@")[0] if "%40" not in purl else purl.rpartition("@")[0]).rpartition("/")[2].lower()


@pytest.mark.parametrize("case", LOCKFILES)
@pytest.mark.parametrize("folder", ["", "services/api/"])
def test_a_private_name_is_never_requested(tmp_path: Path, case: str, folder: str) -> None:
    files, private, public = LOCKFILES[case]
    _write(tmp_path, {folder + name: text for name, text in files.items()})
    urls, details = _ask(tmp_path, private, public)
    assert not [u for u in urls if _bare(private) in u.lower()]
    assert [u for u in urls if _bare(public) in u.lower()], "public packages are still looked up"
    # The private package that brings a bundled one is in the SBOM too, as the lockfile has it.
    assert sum(details.withheld.values()) == (2 if "bundled" in case else 1)


def test_a_public_package_of_the_same_name_does_not_describe_a_private_one(tmp_path: Path) -> None:
    """The public namesake is someone else's package: its licence and supplier would be wrong in the SBOM."""
    _write(tmp_path, {"package-lock.json": NPM})
    components = [_component(SECRET), _component(MS)]
    sbom = load(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}))
    namesake = {"license": "GPL-3.0-only", "author": {"name": "Someone Else"}}
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=namesake)))
    complete_sbom(sbom, tmp_path, ["npm"], registry=True, client=client)
    private, public = sbom.components
    assert private.licenses == [] and private.supplier is None and private.author is None
    assert [x.expression for x in public.licenses] == ["GPL-3.0-only"]
    assert public.supplier is not None and public.supplier.name == "Someone Else"


def test_every_version_of_a_private_name_is_left_out(tmp_path: Path) -> None:
    _write(tmp_path, {"package-lock.json": NPM})
    urls, _ = _ask(tmp_path, "pkg:npm/%40acme/secret-lib@9.9.9", "pkg:npm/%40ACME/Secret-Lib@2.0.0")
    assert not [u for u in urls if "secret" in u.lower()]


def test_a_host_that_only_starts_like_the_public_one_is_private(tmp_path: Path) -> None:
    for host in ("registry.npmjs.org.acme.com", "registry.npmjs.org:8443", "registry.npmjs.org@npm.acme.com"):
        entry = {"version": "2.0.0", "resolved": f"https://{host}/s.tgz"}
        _write(tmp_path, {"package-lock.json": _npm_lock({"node_modules/@acme/secret-lib": entry})})
        assert _ask(tmp_path, SECRET)[0] == [], host


# ------------------------------------------------------------------ what the SBOM itself says


@pytest.mark.parametrize(
    "component",
    [
        _component("pkg:npm/secret@1.0?repository_url=https://npm.acme.com"),
        _component("pkg:npm/secret@1.0?vcs_url=git%2Bssh://git@github.com/acme/secret.git"),
        _component("pkg:npm/secret@1.0", externalReferences=[{"type": "distribution", "url": "https://npm.acme.com/s"}]),
        _component("pkg:pypi/secret@1.0?repository_url=https://pypi.acme.com/simple"),
        _component("pkg:pypi/secret@1.0?vcs_url=git%2Bhttps://git.acme.com/s.git"),
        _component("pkg:pypi/secret@1.0?download_url=https://files.acme.com/secret-1.0.zip"),
        _component("pkg:maven/com.acme/secret@1.0?repository_url=https://maven.acme.com"),
        _component("pkg:pub/secret@1.0?hosted_url=https://pub.acme.com"),
        _component("pkg:conan/secret@1.0?user=acme&channel=stable"),
    ],
)
def test_a_source_in_the_component_is_respected(tmp_path: Path, component: dict[str, Any]) -> None:
    urls, details = _ask(tmp_path, component)
    assert urls == [] and sum(details.withheld.values()) == 1


def test_public_sources_in_a_component_do_not_stop_the_lookup(tmp_path: Path) -> None:
    distribution = [{"type": "distribution", "url": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}]
    assert _ask(tmp_path, _component(MS, externalReferences=distribution))[0]
    assert _ask(tmp_path, "pkg:pypi/httpx@0.28.1?repository_url=https://pypi.org/simple")[0]
    assert _ask(tmp_path, "pkg:pub/http@1.2.0?hosted_url=pub.dev")[0]


def test_an_index_cyclonedx_py_lists_as_possible_does_not_overrule_the_lockfile(tmp_path: Path) -> None:
    files, _, public = LOCKFILES["poetry"]
    _write(tmp_path, files)
    possible = {
        "type": "distribution", "comment": "implicit dist extra-url", "url": "https://pypi.acme.com/simple/httpx/",
    }
    assert _ask(tmp_path, _component(public, externalReferences=[possible]))[0]


# ------------------------------------------------------------------ settings, where lockfiles name no registry

PNPM = (
    "lockfileVersion: '9.0'\npackages:\n  '@acme/secret-lib@2.0.0':\n    resolution: {integrity: x}\n"
    "  ms@2.1.3:\n    resolution: {integrity: x}\n"
)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (".npmrc", "@acme:registry=https://npm.acme.com/\n//npm.acme.com/:_authToken=${TOKEN}\n"),
        (".npmrc", "@acme:registry = ${ACME_REGISTRY}\n"),
        (".yarnrc", '"@acme:registry" "https://npm.acme.com/"\n'),
        (".yarnrc.yml", "npmScopes:\n  acme:\n    npmRegistryServer: https://npm.acme.com\n"),
        ("pnpm-workspace.yaml", "registries:\n  '@acme': https://npm.acme.com/\n"),
        ("pnpm-workspace.yaml", "registries:\n  https://npm.acme.com/:\n    scopes: ['@acme']\n"),
    ],
)
def test_a_scope_with_its_own_registry_is_private(tmp_path: Path, name: str, text: str) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": PNPM, name: text})
    urls, _ = _ask(tmp_path, SECRET, MS)
    assert urls and not [u for u in urls if "secret" in u]


def test_a_scope_registry_wins_over_a_lockfile_that_says_npmjs(tmp_path: Path) -> None:
    """npm reads registry.npmjs.org in a lockfile as "the registry in use", so it does not prove a package public."""
    lock = NPM.replace("npm.acme.internal", "registry.npmjs.org")
    _write(tmp_path, {"package-lock.json": lock, ".npmrc": "@acme:registry=https://npm.acme.com/\n"})
    urls, _ = _ask(tmp_path, SECRET, MS)
    assert urls and not [u for u in urls if "secret" in u]


def test_settings_at_the_top_of_the_repository_apply_to_a_member(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    _write(tmp_path, {".npmrc": "@acme:registry=https://npm.acme.com/\n", "packages/web/pnpm-lock.yaml": PNPM})
    urls, _ = _ask(tmp_path / "packages" / "web", SECRET, MS)
    assert urls and not [u for u in urls if "secret" in u]


def test_the_users_npmrc_counts_unless_the_project_names_a_registry(tmp_path: Path) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": PNPM})
    _write(Path(os.environ["HOME"]), {".npmrc": "registry=https://npm.acme.com/\n"})
    assert _ask(tmp_path, SECRET, MS)[0] == []
    _write(tmp_path, {".npmrc": "registry=https://registry.npmjs.org/\n"})
    assert _ask(tmp_path, MS)[0]


def test_a_default_registry_does_not_hide_packages_the_lockfile_says_are_public(tmp_path: Path) -> None:
    _write(tmp_path, {"package-lock.json": NPM, ".npmrc": "registry=https://npm.acme.com/\n"})
    urls, _ = _ask(tmp_path, SECRET, MS)
    assert urls and all("ms" in u for u in urls)


def test_workspace_members_and_unpublishable_packages_are_the_projects_own(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "package.json": '{"name": "root", "workspaces": ["packages/*", "!packages/x"]}',
            "packages/one/package.json": '{"name": "@acme/secret-one"}',
            "packages/one/fixtures/package.json": '{"name": "ms"}',
            "tools/package.json": '{"name": "secret-tool", "private": true}',
        },
    )
    urls, details = _ask(tmp_path, "pkg:npm/%40acme/secret-one@1.0.0", "pkg:npm/secret-tool@1.0.0", MS)
    assert urls and not [u for u in urls if "secret" in u]
    assert details.withheld == {"this project": 2}


@pytest.mark.parametrize("where", ["environment", "go env -w"])
def test_goprivate_is_respected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    if where == "environment":
        monkeypatch.setenv("GOPRIVATE", "github.com/acme/*,go.acme.com")
    else:
        monkeypatch.setenv("GOENV", str(tmp_path / "env"))
        (tmp_path / "env").write_text("GOPRIVATE=github.com/acme/*,go.acme.com\n")
    urls, _ = _ask(
        tmp_path,
        "pkg:golang/github.com/acme/secret@v1.0.0",
        "pkg:golang/go.acme.com/secret/v2@v2.0.0",
        "pkg:golang/github.com/google/uuid@v1.6.0",
        "pkg:golang/stdlib@1.22.0",
    )
    assert not [u for u in urls if "secret" in u]
    assert [u for u in urls if "uuid" in u] and [u for u in urls if "stdlib" in u]


NUGET_SOURCES = (
    '<add key="nuget.org" value="https://api.nuget.org/v3/index.json"/>'
    '<add key="acme" value="https://nuget.acme.com/v3/index.json"/>'
)


def test_nuget_source_mapping_decides_per_package(tmp_path: Path) -> None:
    mapping = (
        '<packageSourceMapping><packageSource key="nuget.org"><package pattern="*"/></packageSource>'
        '<packageSource key="acme"><package pattern="Acme.*"/></packageSource></packageSourceMapping>'
    )
    config = f"<configuration><packageSources><clear/>{NUGET_SOURCES}</packageSources>{mapping}</configuration>"
    _write(tmp_path, {"NuGet.Config": config})
    urls, _ = _ask(tmp_path, "pkg:nuget/Acme.Secret@1.0.0", "pkg:nuget/Serilog@4.0.0")
    assert urls and not [u for u in urls if "secret" in u.lower()]


def test_nuget_sources_without_a_mapping_leave_every_package_out(tmp_path: Path) -> None:
    config = f"<configuration><packageSources>{NUGET_SOURCES}</packageSources></configuration>"
    _write(tmp_path, {"nuget.config": config})
    assert _ask(tmp_path, "pkg:nuget/Acme.Secret@1.0.0", "pkg:nuget/Serilog@4.0.0")[0] == []


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("requirements.txt", "--extra-index-url https://pypi.acme.com/simple\nsecret-py==1.0\n"),
        ("requirements.txt", "--index-url=https://u:${PW}@pypi.acme.com/simple\nsecret-py==1.0\n"),
        ("requirements.txt", "-r deps/base.in\n"),
        ("pyproject.toml", '[[tool.uv.index]]\nname = "acme"\nurl = "https://pypi.acme.com/simple"\n'),
        ("pyproject.toml", '[[tool.poetry.source]]\nname = "acme"\nurl = "https://pypi.acme.com/simple"\n'),
        ("Pipfile", '[[source]]\nname = "acme"\nurl = "https://pypi.acme.com/simple"\n'),
    ],
)
def test_a_private_python_index_leaves_out_packages_without_a_recorded_source(
    tmp_path: Path, name: str, text: str
) -> None:
    _write(tmp_path, {"deps/base.in": "-i https://pypi.acme.com/simple\n", name: text})
    assert _ask(tmp_path, "pkg:pypi/secret-py@1.0")[0] == []


def test_pip_settings_of_the_machine_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path, {"requirements.txt": "secret-py==1.0\n"})
    assert _ask(tmp_path, "pkg:pypi/secret-py@1.0")[0]
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://pypi.acme.com/simple")
    assert _ask(tmp_path, "pkg:pypi/secret-py@1.0")[0] == []
    monkeypatch.delenv("PIP_EXTRA_INDEX_URL")
    _write(Path(os.environ["HOME"]), {".config/pip/pip.conf": "[global]\nindex-url = https://pypi.acme.com/simple\n"})
    assert _ask(tmp_path, "pkg:pypi/secret-py@1.0")[0] == []


def test_an_explicit_uv_index_only_covers_the_packages_assigned_to_it(tmp_path: Path) -> None:
    pyproject = (
        '[[tool.uv.index]]\nname = "acme"\nurl = "https://pypi.acme.com/simple"\nexplicit = true\n'
        '[tool.uv.sources]\nsecret-py = { index = "acme" }\n'
    )
    _write(tmp_path, {"pyproject.toml": pyproject})
    urls, _ = _ask(tmp_path, "pkg:pypi/secret-py@1.0", "pkg:pypi/httpx@0.28.1")
    assert urls == ["https://pypi.org/pypi/httpx/0.28.1/json"]


# ------------------------------------------------------------------ mirrors, damage


MIRRORED = NPM.replace("https://registry.npmjs.org/", "https://art.acme.com/api/npm/public/").replace(
    "https://npm.acme.internal/", "https://art.acme.com/api/npm/private/"
)


def test_packages_from_a_company_mirror_are_left_out_until_it_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, {"package-lock.json": MIRRORED})
    urls, details = _ask(tmp_path, SECRET, MS)
    assert urls == [] and sum(details.withheld.values()) == 2
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "https://art.acme.com/api/npm/public/, other.acme.com")
    urls, details = _ask(tmp_path, SECRET, MS)
    assert urls and not [u for u in urls if "secret" in u] and sum(details.withheld.values()) == 1


def test_a_listed_mirror_does_not_open_a_scope_with_its_own_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "art.acme.com")
    _write(tmp_path, {"package-lock.json": MIRRORED, ".npmrc": "@acme:registry=https://art.acme.com/api/npm/private/\n"})
    urls, _ = _ask(tmp_path, SECRET, MS)
    assert urls and not [u for u in urls if "secret" in u]


@pytest.mark.parametrize(
    ("name", "text", "purl"),
    [
        ("package-lock.json", '{"packages": {"node_modules/@acme/secret-lib": ', SECRET),
        ("package-lock.json", '{"packages": {"node_modules/@acme/secret-lib": {"version": 2, "resolved": [', SECRET),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages: [\n", SECRET),
        ("Cargo.lock", "[[package]\n", "pkg:cargo/secret-crate@1.0.0"),
        ("poetry.lock", "[[package]\n", "pkg:pypi/secret-py@1.0"),
    ],
)
def test_a_lockfile_that_cannot_be_read_counts_as_private(tmp_path: Path, name: str, text: str, purl: str) -> None:
    _write(tmp_path, {name: text})
    assert _ask(tmp_path, purl)[0] == []


def test_nothing_is_read_or_counted_when_lookups_are_off(tmp_path: Path) -> None:
    _write(tmp_path, {"package-lock.json": NPM})
    sbom = load(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [_component(SECRET)]}))
    details = complete_sbom(sbom, tmp_path, ["npm"])
    assert details.withheld == {}
