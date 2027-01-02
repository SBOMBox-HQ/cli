"""Faults found on 54 projects not used before: each with a package that ships and one that does not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.development import development_packages
from sbombox_core.generate.formats import read_formats
from sbombox_core.generate.formats.copied import vendored
from sbombox_core.generate.formats.scripts import copied
from sbombox_core.generate.lockfiles import _yarn, read_lockfile
from sbombox_core.generate.sources import ProjectFiles

from .test_package_sources import _sbom, _write


def _entry(key: str, resolution: str, needs: dict[str, str] | None = None, version: str = "1.0.0") -> str:
    listed = "".join(f'    "{name}": "{wanted}"\n' for name, wanted in (needs or {}).items())
    return f'"{key}":\n  version: {version}\n  resolution: "{resolution}"\n' + (f"  dependencies:\n{listed}" if listed else "") + "\n"


def _npm(name: str, needs: dict[str, str] | None = None, version: str = "1.0.0") -> str:
    return _entry(f"{name}@npm:^{version}", f"{name}@npm:{version}", needs, version)


def _shipped(root: Path) -> tuple[set[str], set[str]]:
    """What the ``yarn.lock`` at ``root`` ships, and what only development needs."""
    lock = read_lockfile(root / "yarn.lock")[0]
    assert lock.shipped is not None
    ships = {p.name for p in lock.shipped if not p.local}
    return ships, {p.name for p in lock.packages if not p.local} - ships


HEAD = "__metadata:\n  version: 8\n\n"


@pytest.mark.parametrize("asked", ["patch:app@npm%3A1.0.0#~/.yarn/patches/app.patch", "patch:app@npm%3A1.0.0#./patches/app.patch"])
def test_a_package_that_yarn_patches_ships(tmp_path: Path, asked: str) -> None:
    lock = HEAD + _entry(f"app@{asked}::locator=root%40workspace%3A.", f"app@{asked}::version=1.0.0&hash=ab12&locator=root%40workspace%3A.", {"shared": "npm:^1.0.0"})
    lock += _npm("app") + _npm("shared") + _npm("tester")
    _write(tmp_path, {"package.json": json.dumps({"name": "root", "dependencies": {"app": asked}, "devDependencies": {"tester": "^1.0.0"}}), "yarn.lock": lock})
    ships, only = _shipped(tmp_path)
    assert {"app", "shared"} <= ships
    assert only == {"tester"}


def _links(root: Path, name: str) -> tuple[bool, list[tuple[str, str | None]]]:
    """Whether every range is answered, and what ``name`` needs."""
    lock = read_lockfile(root / "yarn.lock")[0]
    return lock.graph, [need for p in lock.packages if p.name == name for need in p.requires]


def test_a_range_with_a_space_after_it_is_answered(tmp_path: Path) -> None:
    lock = HEAD + _entry("part@npm:^1.0.0, part@npm:^1.0.0 ", "part@npm:1.0.0", None, "1.0.0") + _npm("part", version="2.0.0")
    _write(tmp_path, {"package.json": json.dumps({"dependencies": {"app": "^1.0.0"}, "devDependencies": {"part": "^2.0.0"}}), "yarn.lock": lock + _npm("app", {"part": "npm:^1.0.0 "})})
    assert _links(tmp_path, "app") == (True, [("part", "1.0.0")])
    assert ("part", "2.0.0") not in {(p.name, p.version) for p in read_lockfile(tmp_path / "yarn.lock")[0].shipped or []}


def test_a_range_that_a_resolution_patches_is_answered(tmp_path: Path) -> None:
    patch = "patch:part@npm:1.5.0#./.yarn/patches/part.patch"
    lock = HEAD + _entry(f"part@{patch}::locator=root%40workspace%3A.", f"part@{patch}::version=1.5.0&hash=ab12&locator=root%40workspace%3A.", None, "1.5.0")
    lock += _npm("part", version="2.0.0") + _npm("app", {"part": "npm:^1.0.0"})
    _write(tmp_path, {
        "package.json": json.dumps({"name": "root", "resolutions": {"part@^1.0.0": patch}, "dependencies": {"app": "^1.0.0"}, "devDependencies": {"part": "^2.0.0"}}),
        "yarn.lock": lock,
    })  # fmt: skip
    assert _links(tmp_path, "app") == (True, [("part", "1.5.0")])


def test_a_member_that_takes_a_range_from_the_catalogue(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["core"], "dependencies": {"core": "workspace:^"}}),
        "core/package.json": json.dumps({"name": "core", "dependencies": {"app": "catalog:"}, "devDependencies": {"app-old": "catalog:dev"}}),
        ".yarnrc.yml": "catalog:\n  app: ^2.0.0\ncatalogs:\n  dev:\n    app-old: ^1.0.0 # pinned\n",
        "yarn.lock": HEAD + _entry("core@workspace:^, core@workspace:core", "core@workspace:core", {"app": "catalog:", "app-old": "catalog:dev"}, "0.0.0-use.local")
        + _npm("app", version="1.0.0") + _npm("app", version="2.0.0") + _npm("app-old"),
    })  # fmt: skip
    graph, needs = _links(tmp_path, "core")
    assert graph and set(needs) == {("app", "2.0.0"), ("app-old", "1.0.0")}


def test_a_direct_dependency_with_no_match_ships_in_every_version(tmp_path: Path) -> None:
    lock = HEAD + _npm("app", version="1.0.0") + _npm("app", {"shared": "npm:^1.0.0"}, "2.0.0") + _npm("shared") + _npm("tester")
    _write(tmp_path, {"package.json": json.dumps({"dependencies": {"app": "somewhere:else"}, "devDependencies": {"tester": "^1.0.0"}}), "yarn.lock": lock})
    assert _shipped(tmp_path) == ({"app", "shared"}, {"tester"})


def test_the_development_packages_of_a_member_do_not_ship_when_a_package_needs_that_member(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["packages/*"], "dependencies": {"plugin": "^1.0.0"}}),
        "packages/core/package.json": json.dumps({"name": "core", "dependencies": {"app": "^1.0.0"}, "devDependencies": {"tester": "^1.0.0"}}),
        "yarn.lock": HEAD + _entry("core@workspace:packages/core, core@npm:^1.0.0", "core@workspace:packages/core", {"app": "npm:^1.0.0", "tester": "npm:^1.0.0"}, "0.0.0-use.local")
        + _npm("plugin", {"core": "npm:^1.0.0"}) + _npm("app") + _npm("tester"),
    })  # fmt: skip
    ships, only = _shipped(tmp_path)
    assert {"plugin", "app"} <= ships
    assert only == {"tester"}


@pytest.mark.parametrize("readable", [True, False])
def test_members_of_members(tmp_path: Path, readable: bool) -> None:
    files = {
        "package.json": json.dumps({"name": "root", "workspaces": ["packages/web"]}),
        "packages/web/package.json": json.dumps({"name": "web", "workspaces": ["parts/*"]}),
        "packages/web/parts/menu/package.json": json.dumps({"name": "menu", "dependencies": {"app": "^1.0.0"}, "devDependencies": {"tester": "^1.0.0"}}),
        "yarn.lock": HEAD + _entry("web@workspace:packages/web", "web@workspace:packages/web", None, "0.0.0-use.local")
        + _entry("menu@workspace:packages/web/parts/menu", "menu@workspace:packages/web/parts/menu", {"app": "npm:^1.0.0", "tester": "npm:^1.0.0"}, "0.0.0-use.local")
        + _npm("app") + _npm("tester"),
    }  # fmt: skip
    if not readable:
        del files["packages/web/parts/menu/package.json"]
    _write(tmp_path, files)
    ships, only = _shipped(tmp_path)
    assert "app" in ships
    assert only == ({"tester"} if readable else set())  # in doubt it is listed


@pytest.mark.parametrize("protocol", ["link", "portal"])
def test_a_folder_that_yarn_links_is_no_package_of_a_registry(tmp_path: Path, protocol: str) -> None:
    lock = HEAD + _entry(f"mine@{protocol}:./mine::locator=root%40workspace%3A.", f"mine@{protocol}:./mine::locator=root%40workspace%3A.", {"app": "npm:^1.0.0"}, "0.0.0-use.local")
    _write(tmp_path, {"package.json": json.dumps({"name": "root", "dependencies": {"mine": f"{protocol}:./mine"}, "devDependencies": {"tester": "^1.0.0"}}),
                      "yarn.lock": lock + _npm("app") + _npm("tester")})  # fmt: skip
    ships, only = _shipped(tmp_path)
    assert "app" in ships
    assert only == {"tester"}
    assert not [p for p in read_lockfile(tmp_path / "yarn.lock")[0].packages if p.version == "0.0.0-use.local"]


def test_an_npm_workspace_member_is_listed_once_by_its_name(tmp_path: Path) -> None:
    packages = {"": {"name": "root", "workspaces": ["apps/*"]}, "apps/accounts": {"version": "2.0.0", "dependencies": {"app": "^1.0.0"}},
                "node_modules/accounts": {"resolved": "apps/accounts", "link": True}, "node_modules/app": {"version": "1.0.0"}}  # fmt: skip
    _write(tmp_path, {"package.json": "{}", "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": packages})})
    found = ["pkg:npm/apps/accounts@2.0.0", "pkg:npm/accounts", "pkg:npm/app@1.0.0"]
    sbom = _sbom([found[0], found[2]], found_in=dict.fromkeys(found, "/package-lock.json"), links={found[0]: [found[2]]})
    complete_sbom(sbom, tmp_path, ["npm"], files=ProjectFiles(tmp_path))
    assert {c.purl for c in sbom.components} == {"pkg:npm/accounts@2.0.0", "pkg:npm/app@1.0.0"}


def test_the_python_packages_of_a_workflow_are_optional(tmp_path: Path) -> None:
    lock = 'lock-version = "1.0"\n[[packages]]\nname = "{}"\nversion = "1.0"\n'
    _write(tmp_path, {".github/actions/people/pylock.toml": lock.format("tool"), "pylock.toml": lock.format("app")})
    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, ["pypi"], files=ProjectFiles(tmp_path))
    scopes = {c.name: getattr(c.scope, "value", c.scope) for c in sbom.components}
    assert scopes["tool"] == "optional"
    assert scopes.get("app", "required") != "optional"


@pytest.mark.parametrize(("folder", "used", "left_out"), [("vendor", True, True), ("vendor", False, False), ("tools", True, False)])
def test_the_cargo_lock_of_a_crate_copied_into_the_project(tmp_path: Path, folder: str, used: bool, left_out: bool) -> None:
    def lock(*names: str) -> str:
        return "version = 4\n" + "".join(f'[[package]]\nname = "{n}"\nversion = "1.0.0"\nsource = "registry+x"\n' for n in names)

    _write(tmp_path, {
        "Cargo.toml": '[package]\nname = "mine"\nversion = "1.0.0"\n[dependencies]\napp = "1"\n', "Cargo.lock": lock("app", *(["copy"] if used else [])),
        f"{folder}/copy/Cargo.toml": '[package]\nname = "copy"\nversion = "1.0.0"\n[dependencies]\nold = "1"\n', f"{folder}/copy/Cargo.lock": lock("old"),
    })  # fmt: skip
    found = development_packages(ProjectFiles(tmp_path)).get(tmp_path / folder / "copy" / "Cargo.lock", set())
    assert ("cargo:/old" in {name for name, _ in found}) is left_out


COMMIT = "9cd8574fad8874828b3a8119843527d62d79887a"


@pytest.mark.parametrize(("files", "expected"), [
    pytest.param({"src/lib/css/tree.js": "/**\n * Skipped minification.\n * Original file: /npm/css-tree@3.2.1/dist/csstree.esm.js\n */\n"}, "pkg:npm/css-tree@3.2.1", id="jsdelivr"),
    pytest.param({"src/lib/css/tree.js": "/**\n * Minified by jsDelivr using Terser v5.3.0.\n * Original file: /gh/acme/tree@1.2.0/tree.js\n */\n"}, "pkg:github/acme/tree@1.2.0", id="jsdelivr of a repository"),
    pytest.param({"src/lib/punycode.js": "/*! https://mths.be/punycode v1.3.2 by @mathias */\n"}, "pkg:npm/punycode@1.3.2", id="mths.be"),
    pytest.param({"src/lib/cm/codemirror.js": "// CodeMirror, copyright (c) by Marijn Haverbeke and others\n" + "x();\n" * 900 + 'CodeMirror.version = "5.59.2";\n'}, "pkg:npm/codemirror@5.59.2", id="codemirror"),
    pytest.param({"src/lib/hsluv/hsluv.min.js": "f()", "src/lib/hsluv/README": f"Source:\n\nhttps://github.com/hsluv/hsluv/blob/{COMMIT}/dist/hsluv.min.js\n"}, f"pkg:github/hsluv/hsluv@{COMMIT}", id="readme with a commit"),
    pytest.param({"src/lib/jb/beautifier.min.js": "f()", "src/lib/jb/README": "Source:\nhttps://cdnjs.cloudflare.com/ajax/libs/js-beautify/1.14.7/beautifier.min.js\n"}, "pkg:npm/js-beautify@1.14.7", id="readme with a cdn"),
    pytest.param({"src/lib/mine/mine.js": "f()", "src/lib/mine/README": "Used with https://cdnjs.cloudflare.com/ajax/libs/js-beautify/1.14.7/beautifier.min.js\n"}, None, id="readme of another script"),
    pytest.param({"src/mine/beautifier.min.js": "f()", "src/mine/README": "https://cdnjs.cloudflare.com/ajax/libs/js-beautify/1.14.7/beautifier.min.js\n"}, None, id="not a folder of libraries"),
    pytest.param({"src/lib/codemirror.js": "// CodeMirror, copyright (c) by Marijn Haverbeke and others\n"}, None, id="no version"),
])  # fmt: skip
def test_scripts_copied_with_where_they_are_from(tmp_path: Path, files: dict[str, str], expected: str | None) -> None:
    _write(tmp_path, files)
    listing = copied(tmp_path)
    assert [c.purl for c in listing.components] == [expected] if listing else expected is None


def test_libraries_in_the_source_folder_of_a_c_project(tmp_path: Path) -> None:
    licence = "Permission is hereby granted, free of charge, to any person obtaining a copy"
    _write(tmp_path, {
        "CMakeLists.txt": "project(mine)\n", "src/main.cpp": "int main() {}\n",
        "src/libs/loguru/loguru.hpp": "#define LOGURU_VERSION_MAJOR 2\n#define LOGURU_VERSION_MINOR 2\n#define LOGURU_VERSION_PATCH 0\n",
        "src/libs/simpleini/SimpleIni.h": "/** <table>\n        <tr><th>Version     <td>4.27\n",
        "src/libs/json/json.h": "#define NLOHMANN_JSON_VERSION_MAJOR 3\n#define NLOHMANN_JSON_VERSION_MINOR 12\n#define NLOHMANN_JSON_VERSION_PATCH 0\n",
        "src/libs/whereami/whereami.c": "int x;\n", "src/libs/whereami/LICENSE": licence,
        "src/libs/ours/ours.cpp": "int y;\n",
        "tests/libs/check/check.c": "int z;\n", "tests/libs/check/LICENSE": licence,
    })  # fmt: skip
    listing = vendored(tmp_path)
    assert listing is not None
    assert {(c.name, c.version) for c in listing.components} == {("loguru", "2.2.0"), ("simpleini", "4.27"), ("nlohmann-json", "3.12.0"), ("whereami", None)}
    assert read_formats(tmp_path)


def test_a_package_a_resolution_put_in_the_place_of_another(tmp_path: Path) -> None:
    """Yarn 1 writes the range that was asked for first, and what is used in its place after it."""
    (tmp_path / "package.json").write_text('{"dependencies": {"glob": "^10.0.0", "schema": "^4.0.0"}, "resolutions": {"**/jackspeak": "npm:@acme/noop@1.0.1", "ajv@^6.0.0": "6.15.0", "**/ajv": "6.15.0"}}')
    (tmp_path / "yarn.lock").write_text(
        '# yarn lockfile v1\n\nglob@^10.0.0:\n  version "10.0.0"\n  dependencies:\n    jackspeak "^3.1.2"\n\n'
        'jackspeak@^3.1.2, "jackspeak@npm:@acme/noop@1.0.1":\n  version "1.0.1"\n\n'
        'schema@^4.0.0:\n  version "4.0.0"\n  dependencies:\n    ajv "^8.9.0"\n\najv@6.15.0, ajv@^6.12.2:\n  version "6.15.0"\n\najv@^8.9.0:\n  version "8.20.0"\n'
    )
    lock = _yarn(tmp_path)
    assert lock is not None and lock.shipped is not None
    assert {(f"{p.namespace}/{p.name}" if p.namespace else p.name, p.version) for p in lock.shipped} == {("glob", "10.0.0"), ("@acme/noop", "1.0.1"), ("schema", "4.0.0"), ("ajv", "8.20.0")}


@pytest.mark.parametrize("left_out", [set(), {"plugin", "addons"}, {"helpers", "plugin"}, {"plugin", "addons", "helpers"}])
def test_the_members_of_a_yarn_workspace_do_not_depend_on_what_the_generator_left_out(tmp_path: Path, left_out: set[str]) -> None:
    """Members that need each other in a circle are other ones in each run of Syft."""
    members: dict[str, dict[str, Any]] = {
        "app": {"private": True, "dependencies": {"plugin": "workspace:^"}, "devDependencies": {"published": "workspace:^"}},
        "plugin": {"private": True, "devDependencies": {"addons": "workspace:^"}},
        "addons": {"private": True, "dependencies": {"plugin": "workspace:^"}, "devDependencies": {"helpers": "workspace:^"}},
        "helpers": {"private": True, "dependencies": {"plugin": "workspace:^"}},
        "published": {},
    }
    files = {f"packages/{name}/package.json": json.dumps({"name": name, "version": "2.0.0", **rest}) for name, rest in members.items()}
    lock = HEAD + "".join(_entry(f"{n}@workspace:^, {n}@workspace:packages/{n}", f"{n}@workspace:packages/{n}", version="0.0.0-use.local") for n in members)
    _write(tmp_path, {"package.json": json.dumps({"name": "root", "workspaces": ["packages/*"]}), "yarn.lock": lock, **files})
    found = [f"pkg:npm/{n}@0.0.0-use.local" for n in members if n not in left_out]
    sbom = _sbom(found, found_in=dict.fromkeys(found, "/yarn.lock"))
    complete_sbom(sbom, tmp_path, ["npm"], registry=False)
    assert {(c.name, c.version) for c in sbom.components} == {(name, "2.0.0") for name in members}


@pytest.mark.parametrize("member", ["1.0.0", "2.0.0"])
def test_a_member_and_its_published_copy(tmp_path: Path, member: str) -> None:
    """In one version they are one component, with what either needs."""
    _write(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["core", "util"], "dependencies": {"core": "workspace:^", "app": "^1.0.0"}}),
        "core/package.json": json.dumps({"name": "core", "version": "3.0.0", "dependencies": {"util": "workspace:^"}}),
        "util/package.json": json.dumps({"name": "util", "version": member, "dependencies": {"new": "^1.0.0"}, "devDependencies": {"tester": "^1.0.0"}}),
        "yarn.lock": HEAD + _entry("core@workspace:^, core@workspace:core", "core@workspace:core", {"util": "workspace:^"}, "0.0.0-use.local")
        + _entry("util@workspace:^, util@workspace:util", "util@workspace:util", {"new": "npm:^1.0.0", "tester": "npm:^1.0.0"}, "0.0.0-use.local")
        + _npm("util", {"old": "npm:^1.0.0"}) + _npm("app", {"util": "npm:^1.0.0"}) + _npm("new") + _npm("old") + _npm("tester"),
    })  # fmt: skip
    found = ["pkg:npm/core@0.0.0-use.local", "pkg:npm/util@0.0.0-use.local", *(f"pkg:npm/{n}@1.0.0" for n in ("util", "app", "new", "old", "tester"))]
    sbom = _sbom(found, found_in=dict.fromkeys(found, "/yarn.lock"))
    complete_sbom(sbom, tmp_path, ["npm"], registry=False)
    names = {c.bom_ref: f"{c.name} {c.version}" for c in sbom.components}
    links = {names[d.ref]: {names[r] for r in d.depends_on} for d in sbom.dependencies if d.ref in names}
    assert "tester 1.0.0" not in names.values()
    assert links["core 3.0.0"] == {f"util {member}"}
    assert links["app 1.0.0"] == {"util 1.0.0"}
    if member == "1.0.0":
        assert links["util 1.0.0"] == {"old 1.0.0", "new 1.0.0"}
    else:
        assert links["util 1.0.0"] == {"old 1.0.0"}
        assert links["util 2.0.0"] == {"new 1.0.0"}
