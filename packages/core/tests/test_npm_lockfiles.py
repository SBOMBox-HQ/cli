"""Completing npm SBOMs from package-lock.json, npm-shrinkwrap.json and pnpm-lock.yaml."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sbombox_core import load
from sbombox_core.generate import generate_with_report
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.lockfiles import Lockfile, read_lockfiles


def _digest(name: str, alg: str = "sha512") -> bytes:
    return hashlib.new(alg, name.encode()).digest()


def _sri(name: str, alg: str = "sha512") -> str:
    return f"{alg}-{base64.b64encode(_digest(name, alg)).decode()}"


def _entry(name: str, version: str, /, **extra: Any) -> dict[str, Any]:
    return {"version": version, "integrity": _sri(f"{name}@{version}"), **extra}


def _npm_lock(root: dict[str, Any], packages: dict[str, dict[str, Any]]) -> str:
    return json.dumps({"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo", **root}, **packages}})


#: ms is there twice: debug@2 gets its own nested ms@2.0.0, everything else the hoisted ms@2.1.3.
NPM_LOCK = _npm_lock(
    {
        "version": "1.0.0",
        "dependencies": {"debug": "^2", "@acme/log": "^1"},
        "devDependencies": {"ms": "*", "vite": "*"},
    },
    {
        "node_modules/debug": _entry("debug", "2.6.9", license="MIT", dependencies={"ms": "2.0.0"}),
        "node_modules/debug/node_modules/ms": _entry("ms", "2.0.0", license="MIT"),
        "node_modules/ms": _entry("ms", "2.1.3", license="(MIT OR Apache-2.0)"),
        "node_modules/@acme/log": _entry(
            "@acme/log", "1.0.0", license="SEE LICENSE IN LICENSE.md", dependencies={"ms": "^2.1.0"},
            optionalDependencies={"fsevents": "*"}, peerDependencies={"absent-peer": "*"},
        ),
        "node_modules/vite": _entry("vite", "7.0.0", license="MIT", dev=True),
    },
)
NPM_COMPONENTS = [("debug", "2.6.9"), ("ms", "2.0.0"), ("ms", "2.1.3"), ("@acme/log", "1.0.0"), ("vite", "7.0.0")]

PNPM_LOCK = f"""lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      react-dom:
        specifier: ^19
        version: 19.2.0(react@19.2.0)
      width-cjs:
        specifier: npm:string-width@^4
        version: string-width@4.2.3
      shared:
        specifier: workspace:*
        version: link:packages/shared
    devDependencies:
      vite:
        specifier: ^7
        version: 7.0.0

  packages/shared:
    dependencies:
      react-dom:
        specifier: ^19
        version: 19.2.0(react@18.3.1)
      string-width:
        specifier: ^7
        version: 7.0.0

packages:

  '@acme/scheduler@0.27.0':
    resolution: {{integrity: {_sri("@acme/scheduler@0.27.0")}}}

  react-dom@19.2.0:
    resolution: {{integrity: {_sri("react-dom@19.2.0")}}}
    peerDependencies:
      react: ^19

  react@18.3.1:
    resolution: {{integrity: {_sri("react@18.3.1")}}}

  react@19.2.0:
    resolution: {{integrity: {_sri("react@19.2.0")}}}

  string-width@4.2.3:
    resolution: {{integrity: {_sri("string-width@4.2.3")}}}

  string-width@7.0.0:
    resolution: {{integrity: {_sri("string-width@7.0.0")}}}

  vite@7.0.0:
    resolution: {{integrity: {_sri("vite@7.0.0")}}}

snapshots:

  '@acme/scheduler@0.27.0(react@19.2.0)':
    dependencies:
      react: 19.2.0

  react-dom@19.2.0(react@18.3.1):
    dependencies:
      '@acme/scheduler': 0.27.0(react@19.2.0)
      react: 18.3.1

  react-dom@19.2.0(react@19.2.0):
    dependencies:
      '@acme/scheduler': 0.27.0(react@19.2.0)
      react: 19.2.0

  react@18.3.1: {{}}

  react@19.2.0: {{}}

  string-width@4.2.3: {{}}

  string-width@7.0.0: {{}}

  vite@7.0.0:
    optionalDependencies:
      fsevents: 2.3.3
"""
PNPM_COMPONENTS = [
    ("@acme/scheduler", "0.27.0"),
    ("react-dom", "19.2.0"),
    ("react", "18.3.1"),
    ("react", "19.2.0"),
    ("string-width", "4.2.3"),
    ("string-width", "7.0.0"),
    ("vite", "7.0.0"),
]


def _syft(root: Path, packages: list[tuple[str, str]]) -> dict[str, Any]:
    """An SBOM shaped like syft's for a JavaScript lockfile: no digests, no licences."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "file", "name": str(root), "bom-ref": "root"}},
        "components": [
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name.replace('@', '%40')}@{version}",
                "bom-ref": f"{name}@{version}",
            }
            for name, version in packages
        ],
    }


def _sbom(root: Path, packages: list[tuple[str, str]]) -> Any:
    return load(json.dumps(_syft(root, packages)))


def _graph(sbom: Any) -> dict[str, list[str]]:
    return {d.ref: sorted(d.depends_on) for d in sbom.dependencies}


def _read(root: Path) -> Lockfile:
    [lock] = read_lockfiles(root, ["npm"])
    return lock


def _hashes(lock: Lockfile) -> dict[tuple[str, str | None], list[str]]:
    return {(p.name, p.version): [h.alg for h in p.hashes] for p in lock.packages}


# ------------------------------------------------------------------ the whole way, with syft


@pytest.mark.parametrize(
    ("filename", "text", "packages"),
    [
        ("package-lock.json", NPM_LOCK, NPM_COMPONENTS),
        ("npm-shrinkwrap.json", NPM_LOCK, NPM_COMPONENTS),
        ("pnpm-lock.yaml", PNPM_LOCK, PNPM_COMPONENTS),
    ],
)
def test_syft_without_registries_gets_every_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, text: str, packages: list[tuple[str, str]]
) -> None:
    monkeypatch.setenv("SBOMBOX_GENERATOR", "syft")
    (tmp_path / filename).write_text(text)

    def run(cmd: list[str], **kwargs: Any) -> Any:
        Path(cmd[cmd.index("--file") + 1]).write_text(json.dumps(_syft(tmp_path, packages)))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", return_value="/usr/bin/syft"),
        patch("httpx.Client", side_effect=AssertionError("no registry")),
    ):
        result = generate_with_report(tmp_path, ["npm"], enrich=False)
    assert result.passed_over == []  # syft was asked for by name
    assert result.completion is not None and result.completion.lockfiles == [filename]
    assert result.completion.with_hash == len(packages) - 1  # vite is for development
    assert "vite" not in {c.name for c in result.sbom.components}
    for component in result.sbom.components:
        [found] = component.hashes
        assert (found.alg, found.content) == ("SHA-512", _digest(f"{component.name}@{component.version}").hex())


# ------------------------------------------------------------------ npm


def test_npm_licences_and_graph(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(NPM_LOCK)
    sbom = _sbom(tmp_path, NPM_COMPONENTS)
    complete_sbom(sbom, tmp_path, ["npm"])
    licences = {f"{c.name}@{c.version}": [x.expression for x in c.licenses] for c in sbom.components}
    assert licences["debug@2.6.9"] == ["MIT"] and licences["ms@2.1.3"] == ["MIT OR Apache-2.0"]
    assert licences["@acme/log@1.0.0"] == []  # a pointer to a file names no licence
    assert _graph(sbom) == {
        # ms is a development dependency that production code needs anyway, so not a direct one.
        "root": ["@acme/log@1.0.0", "debug@2.6.9"],
        "debug@2.6.9": ["ms@2.0.0"],
        "ms@2.0.0": [],
        "ms@2.1.3": [],
        "@acme/log@1.0.0": ["ms@2.1.3"],
    }


def test_npm_aliases_workspaces_and_shrinkwrap_precedence(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(_npm_lock({}, {"node_modules/old": _entry("old", "1.0.0")}))
    (tmp_path / "npm-shrinkwrap.json").write_text(
        _npm_lock(
            {"dependencies": {"width-cjs": "npm:string-width@^4", "@acme/ui": "*"}},
            {
                "node_modules/width-cjs": _entry("string-width", "4.2.3", name="string-width"),
                "node_modules/@acme/ui": {"resolved": "packages/ui", "link": True},
                "node_modules/tslib": _entry("tslib", "2.8.1"),
                "packages/ui": {"name": "@acme/ui", "version": "0.1.0", "dependencies": {"ms": "2.0.0", "tslib": "*"}},
                "packages/ui/node_modules/ms": _entry("ms", "2.0.0"),
            },
        )
    )
    lock = _read(tmp_path)
    assert lock.path.name == "npm-shrinkwrap.json" and lock.graph and lock.graph_problem is None
    assert lock.direct == [("string-width", "4.2.3"), ("@acme/ui", "0.1.0")]
    [member] = [p for p in lock.packages if p.local]
    assert (member.namespace, member.name) == ("@acme", "ui")
    assert member.requires == [("ms", "2.0.0"), ("tslib", "2.8.1")]


def test_npm_lockfile_version_1(tmp_path: Path) -> None:
    manifest = {"name": "demo", "dependencies": {"debug": "^2", "w": "npm:x@1"}}
    (tmp_path / "package.json").write_text(json.dumps(manifest))
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "debug": _entry("debug", "2.6.9", requires={"ms": "2.0.0"})
                    | {"dependencies": {"ms": _entry("ms", "2.0.0")}},
                    "ms": _entry("ms", "2.1.3"),
                    "w": {"version": "npm:@acme/x@1.0.0", "integrity": _sri("x")},
                    "forked": {"version": "git+ssh://git@github.com/a/b.git#abc", "integrity": _sri("forked")},
                },
            }
        )
    )
    lock = _read(tmp_path)
    assert lock.direct == [("debug", "2.6.9"), ("@acme/x", "1.0.0")]
    assert next(p for p in lock.packages if p.name == "debug").requires == [("ms", "2.0.0")]
    assert _hashes(lock)[("x", "1.0.0")] == ["SHA-512"] and _hashes(lock)[("forked", None)] == []


def test_only_digests_that_identify_the_release_are_recorded(tmp_path: Path) -> None:
    good = _sri("a", "sha256")
    cases = {
        "sha1": {"integrity": _sri("a", "sha1")},
        "both": {"integrity": f"{_sri('a', 'sha1')} {good} {_sri('a')}?opt"},
        "sha256": {"integrity": good},
        "short": {"integrity": "sha512-AAAA"},
        "junk": {"integrity": ["sha512"]},
        "git": {"integrity": _sri("a"), "resolved": "git+ssh://git@github.com/a/b.git#abc"},
    }
    packages = {f"node_modules/{name}": {"version": "1.0.0", **entry} for name, entry in cases.items()}
    # The same name and version with two digests: neither is certain to be the component's.
    packages["node_modules/twice"] = {"version": "1.0.0", "integrity": _sri("a")}
    packages["node_modules/sha1/node_modules/twice"] = {"version": "1.0.0", "integrity": _sri("b")}
    (tmp_path / "package-lock.json").write_text(_npm_lock({}, packages))
    found = {name: algs for (name, _), algs in _hashes(_read(tmp_path)).items()}
    assert {name: algs for name, algs in found.items() if algs} == {"both": ["SHA-512"], "sha256": ["SHA-256"]}
    assert len(found) == 7


def test_existing_values_are_kept(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(NPM_LOCK)
    body = _syft(tmp_path, NPM_COMPONENTS)
    body["components"][0] |= {
        "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
        "licenses": [{"license": {"id": "ISC"}}],
    }
    body["dependencies"] = [{"ref": "debug@2.6.9", "dependsOn": ["ms@2.1.3"]}]
    sbom = load(json.dumps(body))
    complete_sbom(sbom, tmp_path, ["npm"])
    debug = sbom.components[0]
    assert [h.content for h in debug.hashes] == ["a" * 64] and debug.licenses[0].license.id == "ISC"
    assert _graph(sbom)["debug@2.6.9"] == ["ms@2.0.0", "ms@2.1.3"]


@pytest.mark.parametrize("known", [True, False])
def test_a_registry_is_asked_before_an_unclear_licence_is_used(tmp_path: Path, known: bool) -> None:
    lock = _npm_lock({}, {"node_modules/dict": _entry("dict", "1.0.0", license="CC BY-SA 4.0")})
    (tmp_path / "package-lock.json").write_text(lock)

    def answer(request: httpx.Request) -> httpx.Response:
        if known and request.url.host == "api.deps.dev":
            return httpx.Response(200, json={"licenses": ["CC-BY-SA-4.0"]})
        return httpx.Response(404)

    sbom = _sbom(tmp_path, [("dict", "1.0.0")])
    complete_sbom(
        sbom, tmp_path, ["npm"], registry=True, client=httpx.Client(transport=httpx.MockTransport(answer))
    )
    [licence] = sbom.components[0].licenses
    assert licence.expression == "CC-BY-SA-4.0" if known else licence.license.name == "CC BY-SA 4.0"


# ------------------------------------------------------------------ pnpm


def test_pnpm_graph_follows_peers_aliases_and_versions(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_LOCK)
    sbom = _sbom(tmp_path, PNPM_COMPONENTS)
    details = complete_sbom(sbom, tmp_path, ["npm"])
    assert details.graph_problems == []
    assert _graph(sbom) == {
        "root": ["react-dom@19.2.0", "string-width@4.2.3"],
        # Installed twice, once per React: both edges are real.
        "react-dom@19.2.0": ["@acme/scheduler@0.27.0", "react@18.3.1", "react@19.2.0"],
        "@acme/scheduler@0.27.0": ["react@19.2.0"],
        "react@18.3.1": [],
        "react@19.2.0": [],
        "string-width@4.2.3": [],
        "string-width@7.0.0": [],
    }


def test_links_missing_from_pnpm_sbom_are_added(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pnpm 11's own SBOM names one parent per package; the lockfile has the others."""
    monkeypatch.delenv("SBOMBOX_GENERATOR", raising=False)
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_LOCK)
    body = _syft(tmp_path, PNPM_COMPONENTS)
    body["metadata"]["component"] = {"type": "application", "name": "demo", "bom-ref": "root"}
    body["dependencies"] = [
        {"ref": "root", "dependsOn": ["react-dom@19.2.0", "string-width@4.2.3", "vite@7.0.0"]},
        {"ref": "react-dom@19.2.0", "dependsOn": ["@acme/scheduler@0.27.0", "react@18.3.1", "react@19.2.0"]},
    ]

    def run(cmd: list[str], **kwargs: Any) -> Any:
        Path(cmd[cmd.index("--out") + 1]).write_text(json.dumps(body))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", return_value="/usr/bin/pnpm"),
        patch("sbombox_core.generate._tool_version", return_value=(11, 13, 1)),
    ):
        result = generate_with_report(tmp_path, ["npm"], enrich=False)
    assert result.generator == "pnpm sbom" and result.passed_over == []
    graph = _graph(result.sbom)
    assert graph["@acme/scheduler@0.27.0"] == ["react@19.2.0"]  # react's second parent
    assert graph["react-dom@19.2.0"] == ["@acme/scheduler@0.27.0", "react@18.3.1", "react@19.2.0"]


@pytest.mark.parametrize(
    ("version", "a", "b", "alias"),
    [("'6.0'", "/@s/a@1.0.0(b@2.0.0)", "/b@2.0.0", "/b@2.0.0"), ("5.4", "/@s/a/1.0.0_b@2.0.0", "/b/2.0.0", "/b/2.0.0")],
)
def test_older_pnpm_formats(tmp_path: Path, version: str, a: str, b: str, alias: str) -> None:
    ref = a.removeprefix("/@s/a")[1:]
    (tmp_path / "pnpm-lock.yaml").write_text(f"""lockfileVersion: {version}
dependencies:
  '@s/a': {ref}
packages:
  {a}:
    resolution: {{integrity: {_sri("a")}}}
    dependencies:
      b: 2.0.0
      c: {alias}
  {b}:
    resolution: {{integrity: {_sri("b")}}}
  github.com/acme/tool/abc:
    name: tool
    version: 3.0.0
    resolution: {{tarball: 'https://codeload.github.com/acme/tool/tar.gz/abc', integrity: {_sri("tool")}}}
""")
    lock = _read(tmp_path)
    assert _hashes(lock) == {("a", "1.0.0"): ["SHA-512"], ("b", "2.0.0"): ["SHA-512"], ("tool", "3.0.0"): []}
    assert lock.direct == [("@s/a", "1.0.0")] and lock.packages[0].requires == [("b", "2.0.0")]


def test_pnpm_document_about_pnpm_itself(tmp_path: Path) -> None:
    own = f"""---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm: {{specifier: 12.0.0, version: 12.0.0}}
packages:
  pnpm@12.0.0:
    resolution: {{integrity: {_sri("pnpm@12.0.0")}}}
snapshots:
  pnpm@12.0.0: {{}}
---
"""
    (tmp_path / "pnpm-lock.yaml").write_text(own + PNPM_LOCK)
    sbom = _sbom(tmp_path, [*PNPM_COMPONENTS, ("pnpm", "12.0.0")])
    details = complete_sbom(sbom, tmp_path, ["npm"])
    # Without vite, which is for development, and pnpm, which only installs the rest.
    assert details.with_hash == len(PNPM_COMPONENTS) - 1 and details.lockfiles == ["pnpm-lock.yaml"]
    assert _graph(sbom)["root"] == ["react-dom@19.2.0", "string-width@4.2.3"]


# ------------------------------------------------------------------ a graph that is not exact


@pytest.mark.parametrize(
    ("filename", "text", "problem"),
    [
        (
            "package-lock.json",
            _npm_lock(
                {"dependencies": {"debug": "*"}},
                {"node_modules/debug": _entry("debug", "2.6.9", dependencies={"m\u001bs": "*"})},
            ),
            "package-lock.json has no entry for ms, required by node_modules/debug",
        ),
        (
            "pnpm-lock.yaml",
            PNPM_LOCK.replace("      react: 18.3.1\n", "      react: 17.0.0\n"),
            "pnpm-lock.yaml has no entry for react@17.0.0, required by react-dom@19.2.0(react@18.3.1)",
        ),
        (
            "pnpm-lock.yaml",
            PNPM_LOCK.split("snapshots:")[0],
            "pnpm-lock.yaml lists packages without what they require",
        ),
    ],
)
def test_an_inconsistent_graph_is_left_to_the_generator(tmp_path: Path, filename: str, text: str, problem: str) -> None:
    (tmp_path / filename).write_text(text)
    packages = NPM_COMPONENTS if filename == "package-lock.json" else PNPM_COMPONENTS
    body = _syft(tmp_path, packages)
    own = [{"ref": f"{packages[0][0]}@{packages[0][1]}", "dependsOn": [f"{packages[1][0]}@{packages[1][1]}"]}]
    body["dependencies"] = own
    sbom = load(json.dumps(body))
    details = complete_sbom(sbom, tmp_path, ["npm"])
    assert details.graph_problems == [problem] and details.graph_edges == 0
    assert _graph(sbom) == {own[0]["ref"]: own[0]["dependsOn"]}
    assert details.with_hash > 0  # digests do not depend on the graph


# ------------------------------------------------------------------ hostile files


def _hostile() -> dict[str, tuple[str, str]]:
    many = {f"p{i}": "*" for i in range(20_000)}
    deep = "node_modules/a/" * 60
    aliases = "\n".join(f"  p{i}@1.0.0: *a" for i in range(20_000))
    return {
        "deep json": ("package-lock.json", '{"packages":' + "[" * 200_000),
        "deep yaml": ("pnpm-lock.yaml", "lockfileVersion: " + "[" * 50_000),
        "long path": ("package-lock.json", _npm_lock({}, {"node_modules/a/" * 200_000: {"dependencies": many}})),
        "deep path": (
            "package-lock.json",
            _npm_lock(
                {},
                {deep[:i]: {} for i in range(15, len(deep), 15)} | {f"{deep}node_modules/b": {"dependencies": many}},
            ),
        ),
        "many": (
            "package-lock.json",
            _npm_lock(
                {"dependencies": many},
                {f"node_modules/{n}": {"version": "1.0.0", "dependencies": {"p0": "*", "p1": "*"}} for n in many},
            ),
        ),
        "yaml aliases": (
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\nx: &a\n  dependencies: {"
            + ", ".join(f"p{i}: 1.0.0" for i in range(20_000))
            + f"}}\nsnapshots:\n{aliases}\n",
        ),
        "wrong types": (
            "package-lock.json",
            '{"packages": {"": [], "node_modules/a": 1, "node_modules/b": {"name": 2}}}',
        ),
        "wrong yaml types": ("pnpm-lock.yaml", "lockfileVersion: [1]\nimporters: 3\npackages: {1: 2, a@1.0.0: 3}\n"),
    }


@pytest.mark.parametrize("case", list(_hostile()))
def test_hostile_lockfiles_are_cheap(tmp_path: Path, case: str) -> None:
    filename, text = _hostile()[case]
    (tmp_path / filename).write_text(text)
    components = [(f"p{i}", "1.0.0") for i in range(20_000)] if case == "many" else [("a", "1.0.0")]
    sbom = _sbom(tmp_path, components)
    started = time.perf_counter()
    complete_sbom(sbom, tmp_path, ["npm"])
    assert time.perf_counter() - started < 10


def test_yaml_aliases_are_refused(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_LOCK + "x: &a {}\ny: *a\n")
    assert read_lockfiles(tmp_path, ["npm"]) == []


def test_symlinked_and_oversized_lockfiles_are_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "real.json").write_text(NPM_LOCK)
    (tmp_path / "package-lock.json").symlink_to(tmp_path / "real.json")
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_LOCK)
    monkeypatch.setattr("sbombox_core.generate.lockfiles.MAX_LOCKFILE_BYTES", 100)
    assert read_lockfiles(tmp_path, ["npm"]) == []
