"""Packages that only development needs are left out for every lockfile, and what is shipped never is."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from sbombox_core.generate import lockfiles_above
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.development import development_packages, gem_groups, is_development_requirements
from sbombox_core.generate.sources import ProjectFiles
from sbombox_core.model.component import Component
from sbombox_core.model.sbom import Dependency

from .test_package_sources import _sbom, _write


def _development(root: Path) -> set[str]:
    return {key.rpartition("/")[2] for packages in development_packages(ProjectFiles(root)).values() for key, _ in packages}


def _python(*packages: tuple[str, str], needs: dict[str, str] | None = None, version: str = "1") -> str:
    """``[[package]]`` tables: name and one more line, with what it needs."""
    text = ""
    for name, line in packages:
        text += f'[[package]]\nname = "{name}"\nversion = "{version}"\n{line}\n'
        if need := (needs or {}).get(name):
            text += f'[package.dependencies]\n{need} = "*"\n'
    return text


_POETRY = '[tool.poetry]\nname = "a"\nversion = "1"\n[tool.poetry.dependencies]\npython = "^3.12"\napp = "*"\nextra = {version = "*", optional = true}\n[tool.poetry.group.dev.dependencies]\ntester = "*"\nshared = "*"\n'
_NEEDS = {"app": "shared", "tester": "only-test"}
_CARGO = "\n".join(
    ["version = 4"] + [
        f'[[package]]\nname = "{n}"\nversion = "1.0.0"\n{source}dependencies = {json.dumps(needs)}'
        for n, source, needs in (
            ("mine", "", ["app", "tester", "builder"]), ("app", 'source = "registry+x"\n', ["shared"]), ("tester", 'source = "registry+x"\n', ["shared", "only-test"]),
            ("shared", 'source = "registry+x"\n', []), ("only-test", 'source = "registry+x"\n', []), ("builder", 'source = "registry+x"\n', []),
        )
    ]
)  # fmt: skip
_GEMFILE_LOCK = (
    "GEM\n  remote: https://rubygems.org/\n  specs:\n    app (1.0)\n      shared\n    only-test (1.0)\n    shared (1.0)\n    tester (1.0)\n      only-test\n      shared\n\n"
    "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  app\n  tester\n"
)


def _mix(name: str, *needs: str) -> str:
    listed = ", ".join(f'{{:{n.removesuffix("?")}, "~> 1.0", [hex: :{n.removesuffix("?")}, repo: "hexpm", optional: {str(n.endswith("?")).lower()}]}}' for n in needs)
    return f'  "{name}": {{:hex, :{name}, "1.0.0", "{"a" * 64}", [:mix], [{listed}], "hexpm", "{"b" * 64}"}},\n'


@pytest.mark.parametrize("files", [
    pytest.param({"pyproject.toml": _POETRY, "poetry.lock": _python(*((n, "optional = false") for n in ("app", "extra", "shared", "tester", "only-test")), needs=_NEEDS)}, id="poetry-1"),
    pytest.param({"pyproject.toml": _POETRY, "poetry.lock": _python(
        ("app", 'groups = ["main"]'), ("extra", 'groups = ["main"]'), ("shared", 'groups = ["main", "dev"]'), ("tester", 'groups = ["dev"]'), ("only-test", 'groups = ["dev"]'))}, id="poetry-2"),
    pytest.param({"pyproject.toml": '[project]\nname = "a"\nversion = "1"\ndependencies = ["app"]\n[dependency-groups]\ndev = ["tester"]\n', "pdm.lock": _python(
        ("app", 'groups = ["default"]'), ("shared", 'groups = ["default", "dev"]'), ("tester", 'groups = ["dev"]'), ("only-test", 'groups = ["dev"]'))}, id="pdm"),
    pytest.param({"Cargo.toml": '[package]\nname = "mine"\nversion = "1.0.0"\n[dependencies]\napp = "1"\n[dev-dependencies]\ntester = "1"\n[build-dependencies]\nbuilder = "1"\n', "Cargo.lock": _CARGO}, id="cargo"),
    pytest.param({"Gemfile": 'source "https://rubygems.org"\ngem "app"\ngroup :development, :test do\n  gem "tester"\nend\n', "Gemfile.lock": _GEMFILE_LOCK}, id="bundler"),
    pytest.param({"mix.exs": 'defp deps do\n [{:app, "~> 1.0"}, {:tester, "~> 1.0", only: [:dev, :test]}]\nend\n',
                  "mix.lock": "%{\n" + _mix("app", "shared", "only_test?") + _mix("shared") + _mix("tester", "only_test", "shared") + _mix("only_test") + "}\n"}, id="mix"),
])  # fmt: skip
def test_what_development_alone_needs(tmp_path: Path, files: dict[str, str]) -> None:
    _write(tmp_path, files)
    assert {n.replace("_", "-") for n in _development(tmp_path)} == {"tester", "only-test"}


def test_pylock(tmp_path: Path) -> None:
    packages = {"app": "", "tester": "marker = \"'dev' in dependency_groups\"\n", "extra": "marker = \"'fast' in extras\"\n", "both": "marker = \"'dev' in dependency_groups or 'fast' in extras\"\n"}
    _write(tmp_path, {"pylock.toml": 'lock-version = "1.0"\ndependency-groups = ["dev"]\ndefault-groups = []\n' + "".join(
        f'[[packages]]\nname = "{n}"\nversion = "1"\n{marker}' for n, marker in packages.items())})  # fmt: skip
    assert _development(tmp_path) == {"tester"}


def test_requirements_files_for_development(tmp_path: Path) -> None:
    _write(tmp_path, {
        "requirements.txt": "app==1\n-r requirements/test-support.txt\n", "dev-requirements.txt": "tester==1\n",
        "requirements/test-support.txt": "shipped-after-all==1\n", "requirements/dev.txt": "linter==1\n", "requirements/base.txt": "web==1\n",
    })  # fmt: skip
    assert _development(tmp_path) == {"tester", "linter"}
    assert not is_development_requirements(tmp_path / "requirements/base.txt")
    _write(tmp_path, {"docs/requirements.txt": "sphinx==8\n", "tools/pre-commit/requirements.txt": "black==25\n", "service/requirements.txt": "flask==3\n"})
    assert _development(tmp_path) == {"tester", "linter", "sphinx", "black"}


def test_groups_of_a_gemfile() -> None:
    assert gem_groups('gem "a"\ngem "b", group: :test\ngroup :development do\n gem "c"\nend\ngem "d", groups: [:test, :production]\n') == {"a": False, "b": True, "c": True, "d": False}


# ---------------------------------------------------------------- Dart


def _dart(**packages: str) -> str:
    text = "packages:\n"
    for name, (dependency, source) in ((n, v.split("/")) for n, v in packages.items()):
        place = {"path": f'path: "packages/{name}"', "sdk": "flutter", "git": 'url: "https://github.com/acme/x"'}.get(source, f'name: {name}\n      url: "https://pub.dev"')
        text += f'  {name}:\n    dependency: "{dependency}"\n    description:{" " if source == "sdk" else chr(10) + "      "}{place}\n    source: {source}\n    version: "1.0.0"\n'
    return text


_PUBSPEC = "name: a\ndependencies:\n  app: any\ndev_dependencies:\n  tester: any\n  flutter_test:\n    sdk: flutter\n"
_NEEDED = {"app": ["shared"], "tester": ["shared", "only_test"], "ui": ["flutter_test"]}


def _pub_dev(request: httpx.Request) -> httpx.Response:
    name = request.url.path.split("/")[3] if request.url.path.startswith("/api/packages/") else ""
    return httpx.Response(200, json={"version": "1.0.0", "pubspec": {"dependencies": dict.fromkeys(_NEEDED.get(name, []), "any")}})


def _kept(root: Path) -> set[str]:
    files = ProjectFiles(root)
    found_in = {
        f"pkg:pub/{p.name}@1.0.0": f"/{lock.path.relative_to(root).as_posix()}"
        for lock in files.locks if lock.path.parent == root for p in lock.packages if not p.local
    }  # fmt: skip
    sbom = _sbom(list(found_in), found_in=found_in)
    complete_sbom(sbom, root, ["dart"], registry=True, client=httpx.Client(transport=httpx.MockTransport(_pub_dev)), files=files)
    return {c.name for c in sbom.components}


def test_dart_packages_are_followed_with_pub_dev(tmp_path: Path) -> None:
    lock = _dart(app="direct main/hosted", shared="transitive/hosted", tester="direct dev/hosted", only_test="transitive/hosted", flutter_test="direct dev/sdk", matcher="transitive/hosted")
    _write(tmp_path, {"pubspec.yaml": _PUBSPEC, "pubspec.lock": lock})
    assert _kept(tmp_path) == {"app", "shared"}


def test_a_shipped_package_may_need_the_test_library_of_flutter(tmp_path: Path) -> None:
    lock = _dart(ui="direct main/hosted", flutter_test="direct dev/sdk", matcher="transitive/hosted")
    _write(tmp_path, {"pubspec.yaml": _PUBSPEC.replace("app:", "ui:"), "pubspec.lock": lock})
    assert _kept(tmp_path) == {"ui", "matcher"}


def test_a_dart_package_of_the_project_with_its_own_lockfile_ships_what_it_needs(tmp_path: Path) -> None:
    lock = _dart(app="direct main/path", tester="direct dev/hosted", only_test="transitive/hosted")
    _write(tmp_path, {
        "pubspec.yaml": _PUBSPEC, "pubspec.lock": lock,
        "packages/app/pubspec.yaml": "name: app\ndependencies:\n  only_test: any\n", "packages/app/pubspec.lock": _dart(only_test="direct main/hosted"),
    })  # fmt: skip
    assert _kept(tmp_path) >= {"only_test"}
    assert "tester" not in _kept(tmp_path)


def test_a_dart_package_from_git_may_need_any_of_the_others(tmp_path: Path) -> None:
    lock = _dart(app="direct main/git", tester="direct dev/hosted", only_test="transitive/hosted")
    _write(tmp_path, {"pubspec.yaml": _PUBSPEC, "pubspec.lock": lock})
    assert _kept(tmp_path) == {"app", "tester", "only_test"}
    graph = {"packages": [{"name": n, "version": "1.0.0", "dependencies": _NEEDED.get(n, [])} for n in ("app", "tester", "only_test")]}
    _write(tmp_path, {".dart_tool/package_graph.json": json.dumps(graph)})
    assert _kept(tmp_path) == {"app"}


def test_dart_packages_stay_when_pub_dev_does_not_answer(tmp_path: Path) -> None:
    _write(tmp_path, {"pubspec.yaml": _PUBSPEC, "pubspec.lock": _dart(app="direct main/hosted", tester="direct dev/hosted")})
    assert _development(tmp_path) == set()


# ------------------------------------------------- Projects without a lockfile


@pytest.mark.parametrize(("name", "text"), [
    ("package.json", '{"name": "a", "version": "1.0.0", "dependencies": {"app": "1.0.0"}, "devDependencies": {"tester": "1.0.0"}}'),
    ("composer.json", '{"name": "a/a", "require": {"acme/app": "1.0.0"}, "require-dev": {"acme/tester": "1.0.0"}}'),
    ("Cargo.toml", '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\napp = "=1.0.0"\n[dev-dependencies]\ntester = "=1.0.0"\n'),
    ("Gemfile", 'source "https://rubygems.org"\ngem "app", "1.0.0"\ngem "tester", "1.0.0", group: :test\n'),
    ("pyproject.toml", '[project]\nname = "a"\nversion = "1"\ndependencies = ["app==1.0.0"]\n[dependency-groups]\ndev = ["tester==1.0.0"]\n'),
    ("mix.exs", '  defp deps do\n    [{:app, "1.0.0"}, {:tester, "1.0.0", only: :test}]\n  end\n'),
    ("pubspec.yaml", "name: a\ndependencies:\n  app: 1.0.0\ndev_dependencies:\n  tester: 1.0.0\n"),
])  # fmt: skip
@pytest.mark.parametrize("include_dev", [False, True])
def test_manifests_alone(tmp_path: Path, name: str, text: str, include_dev: bool) -> None:
    _write(tmp_path, {name: text})
    files = ProjectFiles(tmp_path)
    files.include_dev = include_dev
    sbom = _sbom([])
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404)))
    complete_sbom(sbom, tmp_path, [], registry=True, client=client, files=files)
    found = {c.name: c.scope for c in sbom.components}
    assert found.get("app", "") != "excluded" and "app" in found
    assert found.get("tester") == ("excluded" if include_dev else None)


# ------------------------------------------------- JavaScript, whatever the generator made of it


def _completed(root: Path, *listed: str, lock: str) -> dict[str, str | None]:
    """What is in the SBOM when the generator found ``listed`` in ``lock``."""
    purls = [f"pkg:npm/{n}@1.0.0" for n in listed]
    sbom = _sbom(purls, found_in=dict.fromkeys(purls, f"/{lock}"))
    complete_sbom(sbom, root, ["npm"], files=ProjectFiles(root))
    return {c.name: c.scope for c in sbom.components}


_PNPM = """lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      tester: {specifier: ^1.0.0, version: 1.0.0}
  packages/web:
    dependencies:
      app: {specifier: ^1.0.0, version: 1.0.0}
packages:
  app@1.0.0: {resolution: {integrity: sha512-AAAA}}
  shared@1.0.0: {resolution: {integrity: sha512-AAAA}}
  tester@1.0.0: {resolution: {integrity: sha512-AAAA}}
snapshots:
  app@1.0.0:
    dependencies: {shared: 1.0.0}
  shared@1.0.0: {}
  tester@1.0.0:
    dependencies: {shared: 1.0.0}
"""
_PNPM_ITSELF = """---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm: {specifier: 12.0.0, version: 12.0.0}
packages:
  pnpm@12.0.0: {resolution: {integrity: sha512-AAAA}}
snapshots:
  pnpm@12.0.0: {}
---
"""


def test_a_pnpm_workspace_ships_what_its_members_need_and_no_development_packages(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": "{}", "pnpm-lock.yaml": _PNPM})
    assert set(_completed(tmp_path, "app", "shared", "tester", lock="pnpm-lock.yaml")) == {"app", "shared"}


@pytest.mark.parametrize("folder", ["", "web/"])
def test_a_pnpm_lockfile_in_two_parts_is_read_in_full(tmp_path: Path, folder: str) -> None:
    _write(tmp_path, {"package.json": "{}", f"{folder}pnpm-lock.yaml": _PNPM_ITSELF + _PNPM})
    assert set(_completed(tmp_path, lock=f"{folder}pnpm-lock.yaml")) == {"app", "shared"}


def test_packages_that_npm_sbom_leaves_out_are_added(tmp_path: Path) -> None:
    entries = {"": {"dependencies": {"app": "^1.0.0"}}, "packages/web": {"name": "web", "version": "1.0.0", "dependencies": {"member": "^1.0.0"}},
               "node_modules/app": {"dependencies": {"shared": "^1.0.0"}}, "node_modules/shared": {}, "node_modules/member": {}, "node_modules/tester": {"dev": True}}  # fmt: skip
    lock = {"lockfileVersion": 3, "packages": {k: {"version": "1.0.0", **v} for k, v in entries.items()}}
    _write(tmp_path, {"package.json": "{}", "package-lock.json": json.dumps(lock)})
    assert set(_completed(tmp_path, "app", lock="package-lock.json")) == {"app", "shared", "member"}


def test_bun_installs_the_peers_a_package_requires(tmp_path: Path) -> None:
    lock = """{"lockfileVersion": 1, "workspaces": {"": {"name": "a", "dependencies": {"app": "^1.0.0"}}}, "packages": {
      "app": ["app@1.0.0", "", {"peerDependencies": {"needed": "*", "maybe": "*"}, "optionalPeers": ["maybe"]}, "sha512-AAAA"],
      "needed": ["needed@1.0.0", "", {}, "sha512-AAAA"],
      "maybe": ["maybe@1.0.0", "", {}, "sha512-AAAA"],
    }}"""
    _write(tmp_path, {"package.json": '{"name": "a", "dependencies": {"app": "^1.0.0"}}', "bun.lock": lock})
    assert set(_completed(tmp_path, "app", "needed", "maybe", lock="bun.lock")) == {"app", "needed"}


@pytest.mark.parametrize("folder", [".github/release", ".ci"])
def test_tools_of_a_workflow_are_not_part_of_the_software(tmp_path: Path, folder: str) -> None:
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"app": "1.0.0"}}, "node_modules/app": {"version": "1.0.0"}}})
    _write(tmp_path, {"package.json": "{}", f"{folder}/package-lock.json": lock})
    assert _completed(tmp_path, "app", lock=f"{folder}/package-lock.json") == {"app": "optional"}


def test_a_hex_package_is_named_as_on_hex_pm(tmp_path: Path) -> None:
    _write(tmp_path, {"mix.exs": 'defp deps do\n [{:hpack, "~> 1.0", hex: :hpack_erl}]\nend\n', "mix.lock": "%{\n" + _mix("hpack").replace("{:hex, :hpack,", "{:hex, :hpack_erl,") + "}\n"})
    sbom = _sbom(["pkg:hex/hpack@1.0.0"], found_in={"pkg:hex/hpack@1.0.0": "/mix.lock"})
    complete_sbom(sbom, tmp_path, ["elixir"], files=ProjectFiles(tmp_path))
    assert [(c.name, c.purl) for c in sbom.components] == [("hpack_erl", "pkg:hex/hpack_erl@1.0.0")]


def test_a_crate_of_the_project_that_is_outside_the_folder_of_the_lockfile(tmp_path: Path) -> None:
    for folder in ("tools", "ledger/src"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "tools/Cargo.toml").write_text('[workspace]\nmembers = ["../ledger"]\n[workspace.dependencies]\nassert_cmd = "2"\n')
    (tmp_path / "ledger/Cargo.toml").write_text('[package]\nname = "ledger"\nversion = "1.0.0"\n[dependencies]\nserde = "1"\n[dev-dependencies]\nassert_cmd = { workspace = true }\n')
    source = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    (tmp_path / "tools/Cargo.lock").write_text(
        'version = 4\n[[package]]\nname = "ledger"\nversion = "1.0.0"\ndependencies = ["serde", "assert_cmd"]\n'
        f'[[package]]\nname = "serde"\nversion = "1.0.0"\n{source}[[package]]\nname = "assert_cmd"\nversion = "2.0.0"\n{source}'
    )
    found = development_packages(ProjectFiles(tmp_path))
    assert found == {tmp_path / "tools/Cargo.lock": {("cargo:/assert_cmd", "2.0.0")}}


_UV = """version = 1
[[package]]
name = "mine"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "app" }]
[package.dev-dependencies]
dev = [{ name = "tester" }]
tests = [{ name = "runner" }, { name = "shared" }]
"""
_TOOLS_THAT_SAY_NO_PLACE = [
    pytest.param("npm", {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "mine", "version": "1.0.0", "dependencies": {"app": "1"}, "devDependencies": {"tester": "1", "runner": "1"}},
        "node_modules/app": {"version": "1.0.0", "dependencies": {"shared": "1"}}, "node_modules/shared": {"version": "1.0.0"},
        "node_modules/tester": {"version": "1.0.0", "dev": True, "dependencies": {"shared": "1"}}, "node_modules/runner": {"version": "1.0.0", "dev": True}}})}, id="npm"),
    pytest.param("pypi", {"pyproject.toml": '[project]\nname = "mine"\nversion = "1.0.0"\ndependencies = ["app"]\n[tool.uv]\ndefault-groups = ["dev", "tests"]\n', "uv.lock": _UV + "".join(
        f'[[package]]\nname = "{n}"\nversion = "1.0.0"\nsource = {{ registry = "https://pypi.org/simple" }}\n{needs}' for n, needs in (
            ("app", 'dependencies = [{ name = "shared" }]\n'), ("shared", ""), ("tester", ""), ("runner", "")))}, id="uv"),
    pytest.param("pypi", {"Pipfile.lock": json.dumps({"default": {n: {"version": "==1.0.0"} for n in ("app", "shared")}, "develop": {n: {"version": "==1.0.0"} for n in ("shared", "tester", "runner")}})}, id="pipenv"),
    pytest.param("composer", {"composer.lock": json.dumps({"packages": [{"name": f"v/{n}", "version": "1.0.0"} for n in ("app", "shared")], "packages-dev": [{"name": f"v/{n}", "version": "1.0.0"} for n in ("tester", "runner")]})}, id="composer"),
]  # fmt: skip


@pytest.mark.parametrize(("kind", "files"), _TOOLS_THAT_SAY_NO_PLACE)
def test_development_packages_go_whichever_tool_listed_them(tmp_path: Path, kind: str, files: dict[str, str]) -> None:
    """``uv export``, cdxgen and cyclonedx-npm list some or all of them, and do not say which lockfile has a package."""
    _write(tmp_path, files)
    vendor = "v/" if kind == "composer" else ""
    sbom = _sbom([f"pkg:{kind}/{vendor}{n}@1.0.0" for n in ("app", "shared", "tester", "runner", "from-elsewhere")])
    details = complete_sbom(sbom, tmp_path, [kind], files=ProjectFiles(tmp_path))
    assert {c.name for c in sbom.components} == {"app", "shared", "from-elsewhere"}
    assert details.development_left_out == 2


def test_a_package_that_one_project_ships_and_another_tests_with_stays(tmp_path: Path) -> None:
    def lock(**listed: str) -> str:
        return json.dumps({k: {n: {"version": "==1.0.0"} for n in v.split()} for k, v in listed.items()})

    _write(tmp_path, {"Pipfile.lock": lock(default="app", develop="tester runner"), "worker/Pipfile.lock": lock(default="tester", develop=""),
                      "examples/Pipfile.lock": lock(default="shown", develop="")})  # fmt: skip
    listed = [f"pkg:pypi/{n}@1.0.0" for n in ("app", "tester", "runner", "shown")]
    sbom = _sbom(listed)
    complete_sbom(sbom, tmp_path, ["pypi"], files=ProjectFiles(tmp_path))
    assert {c.name for c in sbom.components} == {"app", "tester"}
    # A repository of nothing but examples is about those.
    (tmp_path / "Pipfile.lock").unlink()
    (tmp_path / "worker/Pipfile.lock").unlink()
    sbom = _sbom(listed)
    complete_sbom(sbom, tmp_path, ["pypi"], files=ProjectFiles(tmp_path))
    assert "shown" in {c.name for c in sbom.components}


@pytest.mark.parametrize(("step", "version"), [
    (f"acme/tool@{'a' * 40} # v7.0.1", "v7.0.1"), (f'"acme/tool@{"a" * 40}" # v7.0.1', "v7.0.1"), (f"acme/tool@{'a' * 40} # pin@v7", "v7"),
    (f"acme/tool@{'a' * 40}", "a" * 40), (f"acme/tool@{'a' * 40} # main", "a" * 40), (f"acme/tool@{'a' * 40} # 2 steps in one", "a" * 40), ("acme/tool@v6 # v7", "v6"),
])  # fmt: skip
def test_an_action_pinned_to_a_commit_is_listed_once(tmp_path: Path, step: str, version: str) -> None:
    """Syft takes the release from the comment, so the commit made it a second package."""
    _write(tmp_path, {".github/workflows/ci.yml": f"jobs:\n  a:\n    steps:\n      - uses: {step}\n"})
    sbom = _sbom([f"pkg:github/acme/tool@{version}"])
    complete_sbom(sbom, tmp_path, ["generic"], files=ProjectFiles(tmp_path))
    assert [c.version for c in sbom.components] == [version]


@pytest.mark.parametrize(("lock", "manifest", "kind"), [
    ("package-lock.json", '{"name": "a", "dependencies": {"app": "1.0.0"}, "devDependencies": {"tester": "1.0.0"}}', "npm"),
    ("yarn.lock", '{"name": "a", "dependencies": {"app": "1.0.0"}, "devDependencies": {"tester": "1.0.0"}}', "npm"),
    ("composer.lock", '{"name": "a/a", "require": {"v/app": "1.0.0"}, "require-dev": {"v/tester": "1.0.0"}}', "composer"),
    ("Cargo.lock", '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\napp = "=1.0.0"\n[dev-dependencies]\ntester = "=1.0.0"\n', "cargo"),
    ("Gemfile.lock", 'source "https://rubygems.org"\ngem "app", "1.0.0"\ngroup :test do\n  gem "tester", "1.0.0"\nend\n', "gem"),
    ("uv.lock", '[project]\nname = "a"\nversion = "1.0.0"\ndependencies = ["app==1.0.0"]\n[dependency-groups]\ndev = ["tester==1.0.0"]\n', "pypi"),
])  # fmt: skip
def test_a_lockfile_above_the_scanned_folder_does_not_hide_the_packages(tmp_path: Path, lock: str, manifest: str, kind: str) -> None:
    """No tool reads it, so the SBOM of one part of a monorepo was empty."""
    name = {"npm": "package.json", "composer": "composer.json", "cargo": "Cargo.toml", "gem": "Gemfile", "pypi": "pyproject.toml"}[kind]
    _write(tmp_path, {lock: "", f"packages/a/{name}": manifest, ".git/HEAD": ""})
    member = tmp_path / "packages/a"
    sbom = _sbom([])
    complete_sbom(sbom, member, [kind], files=ProjectFiles(member))
    assert [(c.name, c.version) for c in sbom.components] == [("app", "1.0.0")]
    assert lockfiles_above(member, [kind]) == [f"../../{lock}"]
    # From the top the lockfile is read, and what the manifest asks for is not listed beside it.
    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, [kind], files=ProjectFiles(tmp_path))
    assert sbom.components == []
    assert lockfiles_above(tmp_path, [kind]) == []


def test_a_lockfile_outside_the_repository_is_not_mentioned(tmp_path: Path) -> None:
    _write(tmp_path, {"package-lock.json": "", "repo/.git/HEAD": "", "repo/a/package.json": "{}", "plain/a/package.json": "{}", "repo/b/yarn.lock": ""})
    assert lockfiles_above(tmp_path / "repo/a", ["npm"]) == []
    assert lockfiles_above(tmp_path / "repo", ["npm"]) == []
    assert lockfiles_above(tmp_path / "plain/a", ["npm"]) == []
    _write(tmp_path, {"repo/package-lock.json": ""})
    assert lockfiles_above(tmp_path / "repo/b", ["npm"]) == []


@pytest.mark.parametrize(("kind", "files"), [
    ("composer", {"composer.json": '{"name": "a/a", "require": {"v/app": "^1"}, "require-dev": {"v/tester": "^1"}}'}),
    ("cargo", {"Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\napp = "1"\n[dev-dependencies]\ntester = "1"\n'}),
    ("pypi", {"requirements.txt": "app>=1\n", "requirements-dev.txt": "tester>=1\n"}),
    ("npm", {"package.json": '{"name": "a", "dependencies": {"app": "^1"}, "devDependencies": {"tester": "^1"}}'}),
])  # fmt: skip
def test_without_a_lockfile_what_a_manifest_has_for_development_goes(tmp_path: Path, kind: str, files: dict[str, str]) -> None:
    """cdxgen lists it, with no word on the file that asks for it. What stays is known by the manifest and its range."""
    _write(tmp_path, files)
    vendor = "v/" if kind == "composer" else ""

    def names() -> dict[str, tuple[str | None, str | None]]:
        sbom = _sbom([])
        sbom.components = [Component(name=n, group=vendor.rstrip("/") or None, purl=f"pkg:{kind}/{vendor}{n}", bom_ref=n) for n in ("app", "tester", "other")]
        sbom.dependencies = [Dependency(ref="root", depends_on=["app", "tester", "other"])]
        details = complete_sbom(sbom, tmp_path, [kind], files=ProjectFiles(tmp_path))
        assert set(sbom.dependencies[0].depends_on) == {c.name for c in sbom.components}
        assert details.development_left_out == 1
        return {c.name: (c.properties.get("sbombox:component:source"), c.properties.get("sbombox:version:range")) for c in sbom.components}

    manifest = next(iter(files))
    found = names()
    assert found.keys() == {"app", "other"}
    assert found["app"][0] == manifest and found["app"][1] and found["other"] == (None, None)


def test_a_development_tool_in_one_manifest_and_shipped_by_another_stays(tmp_path: Path) -> None:
    _write(tmp_path, {"composer.json": '{"require-dev": {"v/tool": "^1"}}', "app/composer.json": '{"require": {"v/tool": "^1"}}'})
    sbom = _sbom([])
    sbom.components = [Component(name="tool", group="v", purl="pkg:composer/v/tool", bom_ref="tool")]
    complete_sbom(sbom, tmp_path, ["composer"], files=ProjectFiles(tmp_path))
    assert [c.name for c in sbom.components] == ["tool"]


@pytest.mark.parametrize("text", [
    _PNPM.split("snapshots:")[0],  # nothing on what a package needs
    "lockfileVersion: '9.0'\npackages:\n" + _PNPM.split("packages:\n", 1)[1],  # nor on what the project asks for
])  # fmt: skip
def test_a_pnpm_lockfile_that_does_not_say_what_ships_leaves_nothing_out(tmp_path: Path, text: str) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": text})
    assert _completed(tmp_path, "app", "shared", "tester", lock="pnpm-lock.yaml").keys() == {"app", "shared", "tester"}


def test_a_pnpm_requirement_that_cannot_be_found_could_be_any_version(tmp_path: Path) -> None:
    _write(tmp_path, {"pnpm-lock.yaml": _PNPM.replace("    dependencies: {shared: 1.0.0}\n  shared", "    dependencies: {shared: 9.9.9}\n  shared")})
    assert _completed(tmp_path, "app", "shared", "tester", lock="pnpm-lock.yaml").keys() == {"app", "shared"}


@pytest.mark.parametrize("beside", ["bun.lockb", "rush.json", "node_modules/app/package.json"])
def test_what_is_no_lockfile_does_not_hide_the_packages(tmp_path: Path, beside: str) -> None:
    _write(tmp_path, {"package.json": '{"dependencies": {"app": "^1.0.0", "own": "file:lib"}, "devDependencies": {"tester": "1.0.0"}}', beside: '{"version": "1.4.0"}'})
    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, ["npm"], files=ProjectFiles(tmp_path))
    assert [(c.name, c.version) for c in sbom.components] == [("app", "1.4.0" if "node_modules" in beside else None)]


def test_a_rush_lockfile_is_one(tmp_path: Path) -> None:
    _write(tmp_path, {"rush.json": "{}", "common/config/rush/pnpm-lock.yaml": _PNPM, "apps/a/package.json": '{"dependencies": {"app": "^1.0.0"}}'})
    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, ["npm"], files=ProjectFiles(tmp_path))
    assert all(c.version for c in sbom.components)


def test_no_link_points_at_a_package_that_was_left_out(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": '{"dependencies": {"app": "1.0.0"}, "devDependencies": {"tester": "1.0.0"}}'})
    sbom = _sbom([], links={"root": ["app", "tester"], "app": ["app|inner", "gone"], "tester": [], "tester|inner": ["app"], "app|inner": []})
    inside = [Component(name="inner", version="1.0.0", purl="pkg:npm/inner@1.0.0", bom_ref=f"{n}|inner") for n in ("app", "tester")]
    sbom.components = [
        Component(name=n, version="1.0.0", purl=f"pkg:npm/{n}@1.0.0", bom_ref=n, components=[c]) for n, c in zip(("app", "tester"), inside, strict=True)
    ]
    complete_sbom(sbom, tmp_path, ["npm"], files=ProjectFiles(tmp_path))
    assert [c.name for c in sbom.components] == ["app"]
    assert {d.ref: d.depends_on for d in sbom.dependencies} == {"root": ["app"], "app": ["app|inner"], "app|inner": []}


def test_a_package_given_twice_is_listed_once(tmp_path: Path) -> None:
    sbom = _sbom([], links={"root": ["one", "two"], "one": [], "two": ["other"], "other": []})
    purl = "pkg:npm/same@1.0.0"
    sbom.components = [
        Component(name="same", version="1.0.0", purl=purl, bom_ref="one", scope="optional"), Component(name="same", version="1.0.0", purl=purl, bom_ref="two", cpe="cpe:x"),
        Component(name="other", version="1.0.0", purl="pkg:npm/other@1.0.0", bom_ref="other"),
    ]  # fmt: skip
    complete_sbom(sbom, tmp_path, ["npm"], files=ProjectFiles(tmp_path))
    assert [(c.bom_ref, c.scope, c.cpe) for c in sbom.components] == [("one", None, "cpe:x"), ("other", None, None)]
    assert {d.ref: d.depends_on for d in sbom.dependencies} == {"root": ["one"], "one": ["other"], "other": []}
