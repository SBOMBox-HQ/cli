"""Projects no third-party package ships with: what counts as proof, what the SBOM says, and how it is judged."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from sbombox_core import generate as generation
from sbombox_core import load, score
from sbombox_core.compliance import check_compliance
from sbombox_core.generate import generate_with_report
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.development import gem_groups
from sbombox_core.generate.lockfiles import NOT_THE_PRODUCT, TEST_FOLDERS
from sbombox_core.generate.nothing import manifests_of, says_nothing_ships
from sbombox_core.generate.sources import ProjectFiles
from sbombox_core.model.results import Grade
from sbombox_core.serialize import FORMATS, serialize_sbom

GEMSPEC = 'Gem::Specification.new do |s|\n  s.name = "a"\n  s.version = "1"\n%s\nend\n'
MIX = 'defmodule A.MixProject do\n  use Mix.Project\n  def project do\n    [\n      app: :a,\n      deps: deps()\n    ]\n  end\n  defp deps do\n    [%s]\n  end\nend\n'
SWIFT = '// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: "A", %stargets: [.target(name: "A")])\n'
ZIG = '.{ .name = .a, .version = "1.0.0", .dependencies = .{%s}, .paths = .{""} }'

#: Manifest -> what it holds when only development needs something, and when something ships.
MANIFESTS = {
    "package.json": ('{"name":"a","devDependencies":{"tap":"1"}}', '{"name":"a","dependencies":{"b":"1"}}'),
    "pyproject.toml": (
        '[project]\nname="a"\ndependencies=[]\n[project.optional-dependencies]\ndev=["pytest"]\n',
        '[project]\nname="a"\ndependencies=["b"]\n',
    ),
    "Pipfile": ('[dev-packages]\npytest="*"\n', '[packages]\nb="*"\n'),
    "requirements.txt": ("# nothing yet\n", "b==1\n"),
    "Cargo.toml": ('[package]\nname="a"\n[dev-dependencies]\nb="1"\n', '[package]\nname="a"\n[target."cfg(unix)".dependencies]\nb="1"\n'),
    "go.mod": ("module example.com/a\n\ngo 1.22\n", "module example.com/a\nrequire example.com/b v1.0.0\n"),
    "composer.json": (
        '{"name":"a/a","require":{"php":">=8","ext-json":"*"},"require-dev":{"b/b":"1"}}',
        '{"name":"a/a","require":{"php":">=8","b/b":"1"}}',
    ),
    "pubspec.yaml": ("name: a\ndev_dependencies:\n  test: ^1.0.0\n", "name: a\ndependencies:\n  b: ^1.0.0\n"),
    "Package.swift": (SWIFT % "", SWIFT % 'dependencies: [.package(url: "https://github.com/b/b", from: "1.0.0")], '),
    "a.gemspec": (GEMSPEC % '  s.add_development_dependency "rake"', GEMSPEC % '  s.add_dependency "b"'),
    "mix.exs": (MIX % '{:ex_doc, "~> 0.30", only: :dev}', MIX % '{:b, "~> 1.0"}'),
    "Project.toml": ('name = "A"\nuuid = "x"\n[extras]\nTest = "y"\n', 'name = "A"\n[deps]\nB = "y"\n'),
    "DESCRIPTION": ("Package: a\nVersion: 1.0\nDepends: R (>= 3.5)\nSuggests: testthat\n", "Package: a\nVersion: 1.0\nImports: b\n"),
    "a-1.0-1.rockspec": (
        'package = "a"\nversion = "1.0-1"\ndependencies = { "lua >= 5.1" }\n',
        'package = "a"\nversion = "1.0-1"\ndependencies = { "lua >= 5.1", "b" }\n',
    ),
    "a.nimble": ('version = "1.0"\nrequires "nim >= 1.6"\n', 'version = "1.0"\nrequires "nim >= 1.6", "b"\n'),
    "build.zig.zon": (ZIG % "", ZIG % ' .b = .{ .url = "https://example.com/b.tar.gz" } '),
    "shard.yml": ("name: a\ndevelopment_dependencies:\n  b:\n    github: b/b\n", "name: a\ndependencies:\n  b:\n    github: b/b\n"),
}  # fmt: skip


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


@pytest.fixture
def no_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generation, "_is_available", lambda *_: False)


# ------------------------------------------------------------------- proof


@pytest.mark.parametrize("name", MANIFESTS)
def test_a_manifest_that_asks_for_nothing_that_ships(tmp_path: Path, name: str) -> None:
    nothing, something = MANIFESTS[name]
    assert says_nothing_ships(ProjectFiles(_write(tmp_path / "without", {name: nothing}))) == [name]
    assert says_nothing_ships(ProjectFiles(_write(tmp_path / "with", {name: something}))) == []


@pytest.mark.parametrize(
    "files",
    [
        {},
        {"README.md": "# a"},
        {"main.py": "import b"},  # code, and nothing says what it uses
        {"package.json": '{"name":"a"}', "tools/run.py": "import b"},  # another language
        {"package.json": '{"name":"a"}', "src/native.c": "int main;"},
        {"package.json": '{"name":"a"}', "vendor/b/index.js": ""},
        {"package.json": '{"name":"a"}', "lib/b.jar": ""},
        {"package.json": '{"name":"a"}', "Dockerfile": "FROM alpine"},
        {"package.json": '{"name":"a"}', "packages/b/package.json": '{"name":"b","dependencies":{"c":"1"}}'},
        {"package.json": "not json"},
        {"pyproject.toml": "[tool.ruff]\nline-length = 100\n", "a.py": ""},
        {"pyproject.toml": '[project]\nname="a"\ndynamic=["dependencies"]\n'},
        {"a.gemspec": GEMSPEC % '  s.extensions = ["ext/extconf.rb"]'},
        {"mix.exs": MIX % "} ++ extra() ++ [{"},
        {"build.zig.zon": ZIG % "", "build.zig": 'exe.linkSystemLibrary("z");'},
    ],
)
def test_any_doubt_leaves_it_open(tmp_path: Path, files: dict[str, str]) -> None:
    assert says_nothing_ships(ProjectFiles(_write(tmp_path, files))) == []


def test_tests_and_examples_are_not_the_product(tmp_path: Path) -> None:
    files = {"package.json": '{"name":"a"}', "examples/package.json": '{"name":"b","dependencies":{"c":"1"}}', "test/a.c": ""}
    assert says_nothing_ships(ProjectFiles(_write(tmp_path, files))) == ["package.json"]


def test_a_lockfile_with_packages_that_ship_outweighs_the_manifest(tmp_path: Path, no_tools: None) -> None:
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "a"}, "node_modules/b": {"version": "1.0.0"}}}
    _write(tmp_path, {"package.json": '{"name":"a"}', "package-lock.json": json.dumps(lock)})
    with pytest.raises(RuntimeError, match="No SBOM generator"):
        generate_with_report(tmp_path)


# ------------------------------------------------------------- generation


def test_no_generator_is_needed_and_the_sbom_says_so(tmp_path: Path, no_tools: None) -> None:
    _write(tmp_path, {"package.json": '{"name":"tiny","version":"1.2.3"}', "index.js": ""})
    result = generate_with_report(tmp_path)
    assert result.nothing_ships == ["package.json"]
    assert result.missing_lockfiles == []
    sbom = result.sbom
    assert sbom.components == [] and sbom.has_no_dependencies
    root = sbom.metadata.component
    assert root is not None and (root.name, root.version) == ("tiny", "1.2.3")
    assert [(d.ref, d.depends_on) for d in sbom.dependencies] == [(root.bom_ref, [])]


def test_a_project_nothing_can_read_is_refused_unless_the_user_says(tmp_path: Path, no_tools: None) -> None:
    _write(tmp_path, {"main.c": "int main(void) { return 0; }"})
    with pytest.raises(RuntimeError, match=r"Cannot tell what .* no_dependencies: true in \.sbombox\.yml"):
        generate_with_report(tmp_path)
    result = generate_with_report(tmp_path, no_dependencies=True)
    assert result.nothing_ships == [".sbombox.yml"]
    assert result.sbom.has_no_dependencies


def test_what_the_user_says_does_not_hide_packages(tmp_path: Path) -> None:
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "a"}, "node_modules/b": {"version": "1.0.0"}}}
    _write(tmp_path, {"package.json": '{"name":"a","dependencies":{"b":"1"}}', "package-lock.json": json.dumps(lock)})
    found = _sbom([{"type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0", "bom-ref": "b"}])
    with (
        patch.object(generation, "_is_available", lambda *_: True),
        patch.object(generation, "_new_enough", lambda *_: True),
        patch.object(generation, "_without_tests", lambda *_: (found, False)),
    ):
        result = generate_with_report(tmp_path, no_dependencies=True)
    assert [c.name for c in result.sbom.components] == ["b"]
    assert result.nothing_ships == [] and not result.sbom.states_no_dependencies


def test_manifests_of_languages_without_a_generator(tmp_path: Path) -> None:
    _write(tmp_path, {"build.sbt": "", "a.cabal": "", "README.md": "", "src/elm.json": "{}"})
    assert manifests_of(tmp_path) == ["a.cabal", "build.sbt"]
    assert manifests_of(tmp_path / "missing") == []


# -------------------------------------------------------------- statement


def _sbom(components: list[dict[str, Any]], *, stated: bool = False, name: str = "app") -> Any:
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": "2026-12-30T00:00:00Z", "component": {"type": "application", "name": name, "bom-ref": "app"}},
        "components": components,
    }  # fmt: skip
    if stated:
        doc["dependencies"] = [{"ref": "app", "dependsOn": []}]
        doc["compositions"] = [{"aggregate": "complete", "dependencies": ["app"]}]
    return load(json.dumps(doc))


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("stated", [True, False])
def test_every_format_keeps_the_statement(fmt: str, stated: bool) -> None:
    again = load(serialize_sbom(_sbom([], stated=stated), fmt))
    assert again.components == []
    assert again.has_no_dependencies is stated


@pytest.mark.parametrize("aggregate", ["complete", "unknown"])
def test_the_statement_in_xml(aggregate: str) -> None:
    text = (
        '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><metadata>'
        '<component type="application" bom-ref="app"><name>app</name></component></metadata><components/>'
        '<dependencies><dependency ref="app"/></dependencies><compositions><composition>'
        f'<aggregate>{aggregate}</aggregate><dependencies><dependency ref="app"/></dependencies></composition></compositions></bom>'
    )
    assert load(text).has_no_dependencies is (aggregate == "complete")


def test_a_statement_that_the_components_contradict_does_not_count() -> None:
    sbom = _sbom([{"type": "library", "name": "b", "version": "1", "bom-ref": "b"}], stated=True)
    assert not sbom.has_no_dependencies
    assert score(sbom).graded


def test_an_empty_graph_is_not_a_statement() -> None:
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [],
        "metadata": {"component": {"type": "application", "name": "a", "bom-ref": "app"}},
        "dependencies": [{"ref": "app", "dependsOn": []}],
    }  # fmt: skip
    assert not load(json.dumps(doc)).has_no_dependencies


def test_checks_of_each_component_depend_on_the_statement() -> None:
    def results(sbom: Any) -> dict[str, Any]:
        return {r.title: r for r in check_compliance(sbom, "ntia").requirements}

    stated, silent = results(_sbom([], stated=True)), results(_sbom([]))
    names = [t for t, r in stated.items() if r.message.startswith("Not applicable")]
    assert len(names) >= 3
    assert {stated[n].status for n in names} == {"pass"}
    assert {silent[n].status for n in names} == {"fail"}
    assert all("does not say that there are none" in silent[n].message for n in names)
    assert score(_sbom([], stated=True)).grade is Grade.NONE


# ------------------------------------------------ the project in its own SBOM


def _at(place: str, purl: str) -> dict[str, Any]:
    """A package as Syft lists it, found in ``place``."""
    name, _, version = purl.rpartition("/")[2].partition("@")
    where = [{"name": "syft:location:0:path", "value": "/" + place}]
    return {"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl, "properties": where}


@pytest.mark.parametrize(
    ("place", "text", "purl"),
    [
        ("DESCRIPTION", "Package: tiny\nVersion: 1.0\n", "pkg:cran/tiny@1.0"),
        ("rockspecs/tiny-1.0-1.rockspec", 'package = "tiny"\nversion = "1.0-1"\n', "pkg:luarocks/tiny@1.0-1"),
    ],
)
def test_a_package_does_not_depend_on_itself(tmp_path: Path, place: str, text: str, purl: str) -> None:
    _write(tmp_path, {place: text})
    sbom = _sbom([_at(place, purl), _at("renv.lock", "pkg:cran/b@2")], name=str(tmp_path))
    complete_sbom(sbom, tmp_path, ["generic"])
    assert [c.name for c in sbom.components] == ["b"]
    assert (sbom.metadata.component.name, sbom.metadata.component.version) == ("tiny", purl.split("@")[1])


def test_a_project_of_two_languages_is_neither_package(tmp_path: Path) -> None:
    _write(tmp_path, {"pyproject.toml": '[project]\nname = "shop"\nversion = "3.0.0-a.0"\n', "package.json": '{"name":"shop","version":"3.0.0-a.0"}'})
    own = [_at("uv.lock", "pkg:pypi/shop@3.0.0a0"), _at("package-lock.json", "pkg:npm/shop@3.0.0-a.0")]
    sbom = _sbom([*own, _at("uv.lock", "pkg:pypi/b@1")], name=str(tmp_path))
    complete_sbom(sbom, tmp_path, ["pypi", "npm"])
    assert [c.name for c in sbom.components] == ["b"]
    # Of two packages with that name in other versions, neither is the project.
    sbom = _sbom([_at("uv.lock", "pkg:pypi/shop@1"), _at("package-lock.json", "pkg:npm/shop@2")], name=str(tmp_path))
    complete_sbom(sbom, tmp_path, ["pypi", "npm"])
    assert len(sbom.components) == 2


# ---------------------------------------- development packages seen on the way


def test_an_optional_group_of_gems_is_for_who_asks_for_it() -> None:
    text = 'gem "a"\ngroup :extra, optional: true do\n  gem "b"\nend\ngroup :extra do\n  gem "c"\nend\n'
    assert gem_groups(text) == {"a": False, "b": True, "c": False}


@pytest.mark.parametrize("folder", ["testsuite", "testsuites", "testdata", "tests"])
def test_test_folders(folder: str) -> None:
    assert NOT_THE_PRODUCT.fullmatch(folder) and TEST_FOLDERS.fullmatch(folder)
    assert not NOT_THE_PRODUCT.fullmatch("suite")


def test_test_packages_of_a_pom_are_left_out_without_lookups(tmp_path: Path) -> None:
    def dependency(name: str, scope: str) -> str:
        return f"<dependency><groupId>org.x</groupId><artifactId>{name}</artifactId><version>1</version>{scope}</dependency>"

    _write(tmp_path, {
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version>"
        f"<dependencies>{dependency('ships', '')}{dependency('junit', '<scope>test</scope>')}</dependencies></project>"
    })  # fmt: skip
    sbom = _sbom([_at("pom.xml", f"pkg:maven/org.x/{name}@1") for name in ("ships", "junit")])
    complete_sbom(sbom, tmp_path, ["maven"])
    assert [c.name for c in sbom.components] == ["ships"]
