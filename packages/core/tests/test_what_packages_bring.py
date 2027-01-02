"""Projects without a lockfile: what the packages they name bring is listed too, as the package manager would install it."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.generate import generate_with_report
from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.development import development_packages
from sbombox_core.generate.lockfiles import package_key
from sbombox_core.generate.sources import ProjectFiles

from .test_package_sources import _sbom, _write

_WHEN = "2025-01-01T00:00:00Z"


def _versions(*versions: str) -> dict[str, Any]:
    return {"versions": [{"versionKey": {"version": v}, "publishedAt": _WHEN, "isDefault": v == versions[-1]} for v in versions]}


def _complete(root: Path, answers: dict[str, Any], *found: str) -> tuple[dict[str, str], CompletionDetails, list[str], Any]:
    """``"type/name version"`` -> scope of what is listed, and every address asked."""
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        asked.append(url)
        for end, value in answers.items():
            if url.endswith(end):
                return httpx.Response(200, text=value) if isinstance(value, str) else httpx.Response(200, json=value)
        return httpx.Response(404)

    sbom = _sbom(list(found))
    details = complete_sbom(sbom, root, [], registry=True, facts=False, client=httpx.Client(transport=httpx.MockTransport(answer)), files=ProjectFiles(root))
    listed = {}
    for c in sbom.components:
        if c.purl:
            kind = c.purl[4:].partition("/")[0]
            listed[f"{kind}/{c.group + '/' if c.group else ''}{c.name} {c.version}"] = c.scope or "required"
    return listed, details, asked, sbom


_NPM = {
    "/packages/app": _versions("1.0.0", "1.2.0", "2.0.0"),
    "/packages/inner": _versions("1.0.0", "1.5.0", "2.1.0"),
    "/packages/friend": _versions("3.0.0"),
    "/packages/native": _versions("1.0.0"),
    "/packages/tester": _versions("1.0.0"),
    "/packages/unasked": _versions("1.0.0"),
    "/app/1.2.0": {"version": "1.2.0", "dependencies": {"inner": "^1.0.0", "local": "file:../x"}, "optionalDependencies": {"native": "1.0.0"},
                   "devDependencies": {"tester": "1"}, "peerDependencies": {"friend": ">=3", "unasked": "1"}, "peerDependenciesMeta": {"unasked": {"optional": True}}},
    "/inner/1.5.0": {"version": "1.5.0"},
    "/inner/2.1.0": {"version": "2.1.0", "dependencies": {"app": "^1.0.0"}},
    "/friend/3.0.0": {"version": "3.0.0", "dependencies": {"inner": "^2.0.0"}},
    "/native/1.0.0": {"version": "1.0.0"},
}  # fmt: skip


def test_npm_installs_two_versions_and_the_peers_a_package_requires(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": json.dumps({"name": "mine", "version": "1.0.0", "dependencies": {"app": "^1.0.0"}, "devDependencies": {"tester": "^1.0.0"}})})
    listed, details, _, sbom = _complete(tmp_path, _NPM)
    assert listed == {
        "npm/app 1.2.0": "required", "npm/inner 1.5.0": "required", "npm/inner 2.1.0": "required", "npm/friend 3.0.0": "required", "npm/native 1.0.0": "optional",
    }  # fmt: skip
    assert details.followed["npm"] == 4
    links = {d.ref: set(d.depends_on) for d in sbom.dependencies}
    assert links["pkg:npm/app@1.2.0"] == {"pkg:npm/inner@1.5.0", "pkg:npm/native@1.0.0", "pkg:npm/friend@3.0.0"}


def test_a_lockfile_says_it_all(tmp_path: Path) -> None:
    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"app": "^1.0.0"}}, "node_modules/app": {"version": "1.2.0"}}}
    _write(tmp_path, {"package.json": json.dumps({"name": "mine", "dependencies": {"app": "^1.0.0"}}), "package-lock.json": json.dumps(lock)})
    listed, details, _, _ = _complete(tmp_path, _NPM, "pkg:npm/app@1.2.0")
    assert set(listed) == {"npm/app 1.2.0"} and not details.followed["npm"]


def test_python_takes_one_version_that_suits_all_and_the_extras_asked_for(tmp_path: Path) -> None:
    _write(tmp_path, {"requirements.txt": "app[fast]>=1\ninner\n", "requirements-dev.txt": "tester\n"})
    info = lambda version, *needs: {"info": {"version": version, "requires_dist": list(needs)}}  # noqa: E731
    listed, _, asked, _ = _complete(tmp_path, {
        "/packages/app": _versions("1.0"), "/packages/inner": _versions("1.0", "1.9", "2.0"), "/packages/speed": _versions("3.0"),
        "/packages/win-only": _versions("1.0"), "/packages/old-python": _versions("1.0"), "/packages/unused": _versions("1.0"), "/packages/tester": _versions("1.0"),
        "/app/1.0/json": info("1.0", "inner<2", 'speed; extra == "fast"', 'unused; extra == "docs"', 'win_only; sys_platform == "win32"', 'old-python; python_version < "3.7"'),
        "/inner/1.9/json": info("1.9"), "/inner/2.0/json": info("2.0"), "/speed/3.0/json": info("3.0"), "/win-only/1.0/json": info("1.0"),
    })  # fmt: skip
    assert set(listed) == {"pypi/app 1.0", "pypi/inner 1.9", "pypi/speed 3.0", "pypi/win-only 1.0"}
    assert not any("unused" in url for url in asked)


def test_a_withdrawn_release_is_passed_over(tmp_path: Path) -> None:
    _write(tmp_path, {"requirements.txt": "app\n"})
    listed, *_ = _complete(tmp_path, {
        "/packages/app": _versions("1.0", "1.1"), "/app/1.1/json": {"info": {"version": "1.1", "yanked": True}}, "/app/1.0/json": {"info": {"version": "1.0"}},
    })  # fmt: skip
    assert set(listed) == {"pypi/app 1.0"}


def test_only_the_crates_that_features_turn_on(tmp_path: Path) -> None:
    dep = lambda name, **more: {"name": name, "req": "^1", "features": [], "optional": False, "default_features": True, "kind": "normal", **more}  # noqa: E731
    line = lambda name, vers, *deps, **features: json.dumps({"name": name, "vers": vers, "deps": deps, "features": features, "yanked": False}, separators=(",", ":"))  # noqa: E731
    _write(tmp_path, {"Cargo.toml": '[package]\nname = "mine"\nversion = "0.1.0"\n[dependencies]\napplib = { version = "1", features = ["net"] }\n[dev-dependencies]\ntester = "1"\n'})
    index = "\n".join([
        line("applib", "1.0.0"),
        line("applib", "1.1.0", dep("based"), dep("socket", optional=True), dep("unused", optional=True), dep("testonly", kind="dev"), dep("renamed", package="actual"), net=["dep:socket", "based/extra"]),
    ])  # fmt: skip
    listed, *_ = _complete(tmp_path, {
        "/ap/pl/applib": index, "/ba/se/based": line("based", "1.0.0", dep("more", optional=True), extra=["more"]), "/so/ck/socket": line("socket", "1.3.0"),
        "/mo/re/more": line("more", "1.0.0"), "/ac/tu/actual": line("actual", "1.0.0"), "/te/st/tester": line("tester", "1.0.0"),
        "/un/us/unused": line("unused", "1.0.0"), "/te/st/testonly": line("testonly", "1.0.0"),
    })  # fmt: skip
    assert set(listed) == {"cargo/applib 1.1.0", "cargo/based 1.0.0", "cargo/socket 1.3.0", "cargo/more 1.0.0", "cargo/actual 1.0.0"}


def test_gems_come_from_the_index_bundler_reads(tmp_path: Path) -> None:
    _write(tmp_path, {"Gemfile": 'source "https://rubygems.org"\ngem "app", "~> 1.0"\ngroup :test do\n  gem "tester"\nend\n'})
    listed, *_ = _complete(tmp_path, {
        "/info/app": "---\n1.0 inner:>= 0|checksum:a\n1.4 inner:>= 1&< 3,other:>= 0|checksum:b\n2.0 |checksum:c\n",
        "/info/inner": "---\n2.0 |checksum:a\n2.0-java jar:>= 0|checksum:d\n3.0 |checksum:b\n", "/info/other": "---\n1.0 |checksum:a\n", "/info/tester": "---\n1.0 |checksum:a\n",
    })  # fmt: skip
    assert set(listed) == {"gem/app 1.4", "gem/inner 2.0", "gem/other 1.0"}


def test_composer_leaves_out_what_a_package_replaces_and_php_itself(tmp_path: Path) -> None:
    _write(tmp_path, {"composer.json": json.dumps({"require": {"php": ">=8.2", "acme/framework": "^2.0", "acme/plugin": "^1.0"}, "require-dev": {"acme/tester": "^1.0"}})})
    package = lambda name, *entries: {"packages": {name: list(entries)}}  # noqa: E731
    listed, *_ = _complete(tmp_path, {
        "/p2/acme/framework.json": package("acme/framework", {"version": "v2.1.0", "require": {"php": "^8", "ext-json": "*", "acme/log": "^3.0"}, "replace": {"acme/support": "self.version"}}, {"version": "v2.0.0"}),
        "/p2/acme/plugin.json": package("acme/plugin", {"version": "1.0.0", "require": {"acme/support": "^2.0"}}),
        "/p2/acme/log.json": package("acme/log", {"version": "3.0.0", "require": "__unset"}), "/p2/acme/support.json": package("acme/support", {"version": "v2.1.0"}),
        "/p2/acme/tester.json": package("acme/tester", {"version": "1.0.0"}),
    })  # fmt: skip
    assert set(listed) == {"composer/acme/framework 2.1.0", "composer/acme/plugin 1.0.0", "composer/acme/log 3.0.0"}


def test_a_private_package_is_never_looked_up(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"name": "mine", "version": "1.0.0", "dependencies": {"@acme/secret": "^1.0.0", "app": "^1.0.0"}}), ".npmrc": "@acme:registry=https://npm.acme.example/\n",
    })  # fmt: skip
    listed, _, asked, _ = _complete(tmp_path, _NPM)
    assert "npm/inner 1.5.0" in listed and not any("secret" in url for url in asked)


@pytest.mark.parametrize("down", ["api.deps.dev"])
def test_the_registry_answers_when_deps_dev_does_not(tmp_path: Path, down: str) -> None:
    _write(tmp_path, {"package.json": json.dumps({"name": "mine", "version": "1.0.0", "dependencies": {"app": "^1.0.0"}})})

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == down:
            return httpx.Response(500)
        if request.url.path == "/app":
            return httpx.Response(200, json={"versions": {"1.0.0": {}, "1.1.0": {}}, "time": {"1.0.0": _WHEN, "1.1.0": _WHEN}, "dist-tags": {"latest": "1.1.0"}})
        return httpx.Response(200, json={"version": "1.1.0"}) if request.url.path == "/app/1.1.0" else httpx.Response(404)

    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, [], registry=True, facts=False, client=httpx.Client(transport=httpx.MockTransport(answer)), files=ProjectFiles(tmp_path))
    assert [(c.name, c.version) for c in sbom.components] == [("app", "1.1.0")]


# ------------------------------------------------------------------ what only development needs


def _left_out(root: Path) -> set[str]:
    return {f"{key.rpartition('/')[2]} {version}" for found in development_packages(ProjectFiles(root)).values() for key, version in found}


def test_uv_counts_the_extras_of_a_neighbour_only_when_asked_for(tmp_path: Path) -> None:
    package = lambda name, version, source, more="": f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {{ {source} }}\n{more}\n'  # noqa: E731
    public = 'registry = "https://pypi.org/simple"'
    group = "extra == 'group-4-mine-old'"
    _write(tmp_path, {"pyproject.toml": '[project]\nname = "mine"\nversion = "1"\n', "uv.lock": "version = 1\n" + "".join([
        package("mine", "1", 'editable = "."', 'dependencies = [{ name = "near", extra = ["web"] }, { name = "forked", version = "1.0", marker = "' + group + '" }, { name = "forked", version = "2.0", marker = "' + group.replace("==", "!=") + '" }]\n'
                '[package.optional-dependencies]\nall = [{ name = "own-extra" }]\n[package.dev-dependencies]\ntest = [{ name = "near", extra = ["test"] }]\nold = [{ name = "forked", version = "1.0" }]'),
        package("near", "1", 'editable = "../near"', 'dependencies = [{ name = "inner" }]\n[package.optional-dependencies]\nweb = [{ name = "server" }]\ntest = [{ name = "tester" }]'),
        *(package(n, "1.0", public) for n in ("inner", "server", "tester", "own-extra", "forked", "nobody-asks")), package("forked", "2.0", public),
    ])})  # fmt: skip
    assert _left_out(tmp_path) == {"tester 1.0", "forked 1.0"}


def test_a_gem_of_the_repository_that_only_development_uses(tmp_path: Path) -> None:
    lock = (
        "PATH\n  remote: .\n  specs:\n    mine (1.0)\n      app\n    mine-dev (1.0)\n      app\n      tester\n    mine-extra (1.0)\n      kept\n\n"
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    app (1.0)\n    kept (1.0)\n    only-test (1.0)\n    tester (1.0)\n      only-test\n\n"
        "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  mine!\n  mine-dev!\n"
    )
    _write(tmp_path, {
        "Gemfile": 'source "https://rubygems.org"\ngem "mine", path: "."\ngroup :development, :test do\n  gem "mine-dev", path: "."\nend\n', "Gemfile.lock": lock,
        "mine-dev/mine-dev.gemspec": 'Gem::Specification.new do |s|\n  s.add_dependency "tester"\nend\n',
    })  # fmt: skip
    assert _left_out(tmp_path) == {"tester 1.0", "only-test 1.0"}
    # One that the project needs itself ships, whatever its development gem needs.
    _write(tmp_path, {
        "Gemfile": (tmp_path / "Gemfile").read_text() + 'gem "tester"\n', "Gemfile.lock": lock + "  tester\n",
    })  # fmt: skip
    assert _left_out(tmp_path) == set()


def test_benches_of_a_crate_are_not_shipped(tmp_path: Path) -> None:
    _write(tmp_path, {"benches/web/package.json": json.dumps({"name": "bench", "dependencies": {"app": "1.0.0"}}), "web/package.json": json.dumps({"name": "web", "dependencies": {"friend": "3.0.0"}})})
    listed, *_ = _complete(tmp_path, _NPM)
    assert "npm/friend 3.0.0" in listed and "npm/app 1.0.0" not in listed


def test_libraries_copied_into_a_project_by_what_their_first_lines_say(tmp_path: Path) -> None:
    from sbombox_core.generate.formats.scripts import copied

    below = "/**\n * bootstrap-table - An extended table (Supports Bootstrap, Bulma)\n *\n * @version v1.18.3\n * @license MIT\n */"
    tinymce = "/**\n * TinyMCE version 6.8.6 (TBD)\n */\n" + "x();\n" * 400 + "/**\n * This file bundles the code of\n * DOMPurify 3.2.4 | (c) Cure53 and other contributors\n */"
    react = "!function(){}();\n" * 100 + "/** @license React v16.14.0\n * react-dom.production.min.js\n */\n/** @license React v0.20.2\n * scheduler.production.min.js\n */\n/** @license React v0.1.0\n * other.js\n */"
    _write(tmp_path, {
        "static/libs/pickr.min.js": "/*! Pickr 1.9.1 MIT | https://github.com/Simonwep/pickr */\n!function(){}()", "static/table.js": below, "static/tinymce.min.js": tinymce, "static/main.js": react,
        "vendor/collapse.js": "/* ====\n * Bootstrap: collapse.js v3.4.1\n * https://getbootstrap.com\n */", "vendor/dom.js": "/* esm.sh - esbuild bundle(react-dom@19.2.4/client) es2022 production */",
        "vendor/turndown.js": "// turndown@7.2.0 downloaded from https://ga.jspm.io/npm:turndown@7.2.0/lib/turndown.browser.es.js\n",
        "vendor/uri.js": "/*! someUri v1.1.1 | https://github.com/some-one/someUri */", "src/own.js": "/*! ours v2.0.0 | https://github.com/we/ours */",
        # Plugins and mentions are not the library.
        "vendor/plugin.js": "/**\n * jQuery serializeObject\n * @version 2.5.0\n */", "vendor/progress.js": "/*\n * bootstrap-uploadprogress\n * version: 1.0.0\n */", "vendor/nested.js": "/**\n * Backbone Nested Models\n * Version: 2.0.4\n */",
        "vendor/upload.js": "/*\n * jQuery File Upload Validation Plugin 1.1.2\n * https://github.com/blueimp/jQuery-File-Upload\n */", "src/needs.js": "// works with React or jQuery 1.7.2 and later\n",
    })  # fmt: skip
    found = copied(tmp_path)
    assert found is not None and {(c.purl or "").removeprefix("pkg:") for c in found.components} == {
        "npm/%40simonwep/pickr@1.9.1", "npm/bootstrap-table@1.18.3", "npm/tinymce@6.8.6", "npm/dompurify@3.2.4", "npm/react-dom@16.14.0", "npm/scheduler@0.20.2",
        "npm/bootstrap@3.4.1", "npm/react-dom@19.2.4", "npm/turndown@7.2.0", "github/some-one/someuri@1.1.1",
    }  # fmt: skip


def test_a_gem_for_several_platforms_is_one_release_and_the_projects_own_has_a_version(tmp_path: Path) -> None:
    from sbombox_core.generate.complete import _name_gems

    files = ProjectFiles(tmp_path)
    files.located = {"pkg:gem/mine": {"mine.gemspec"}, "pkg:gem/other": {"Gemfile.lock"}}
    sbom = _sbom(["pkg:gem/nokogiri@1.16.0-x86_64-linux", "pkg:gem/mine@2.0", "pkg:gem/nokogiri@1.16.0-arm64-darwin"])
    for name in ("mine", "other"):
        copy = sbom.components[1].model_copy(deep=True)
        copy.name, copy.version, copy.purl, copy.bom_ref = name, None, f"pkg:gem/{name}", name
        sbom.components.append(copy)
    _name_gems(sbom, files)
    assert {(c.name, c.version) for c in sbom.components} == {("nokogiri", "1.16.0"), ("mine", "2.0"), ("other", None)}
    assert files.own_gems == {package_key("gem", None, "mine")}


@pytest.mark.skipif(shutil.which("syft") is None, reason="needs syft")
def test_the_gemfile_lock_of_the_next_version_and_those_of_tests_are_not_read(tmp_path: Path) -> None:
    lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    {}\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  {}\n"
    _write(tmp_path, {
        "Gemfile": 'source "https://rubygems.org"\ngem "rack"\n', "Gemfile.lock": lock.format("rack (3.0.8)", "rack"),
        "Gemfile.next.lock": lock.format("rack (3.1.0)", "rack"), "Gemfile_next.lock": lock.format("rack (3.2.0)", "rack"),
        "spec/dummy/Gemfile.lock": lock.format("sinatra (4.0.0)", "sinatra"),
    })  # fmt: skip
    purls = {c.purl for c in generate_with_report(tmp_path).sbom.components if (c.purl or "").startswith("pkg:gem/")}
    assert purls == {"pkg:gem/rack@3.0.8"}
