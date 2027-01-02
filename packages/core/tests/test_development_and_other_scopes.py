"""What tests and builds need is listed when asked for, and what generators leave out by mistake is always listed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.generate import _composer_development, _exec
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.formats import read_project
from sbombox_core.generate.lockfiles import LOCKFILES
from sbombox_core.generate.python import complete_python_sbom
from sbombox_core.generate.sources import ProjectFiles

from .test_java_without_lockfile import _dep, _found, _pom, _resolve
from .test_package_sources import _sbom, _write

COMMIT = "14d01d19e43598167a8f8965af478285835ca010"


def _with_dev(root: Path, ecosystem: str) -> dict[str, str | None]:
    files = ProjectFiles(root)
    files.include_dev = True
    sbom = _sbom([])
    complete_sbom(sbom, root, [ecosystem], registry=True, client=_nothing(), files=files)
    return {c.purl or "": c.scope for c in sbom.components}


def _nothing() -> Any:
    return httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404)))


def test_gradle_dependencies_added_by_the_name_of_a_configuration_are_shipped(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle.kts": """
        val shop = "shopImplementation"
        val scan = "scanImplementation"
        dependencies {
            add("${flavor}Implementation", "g:quoted:1")
            add(shop, "g:named:1")
            "liteImplementation"("g:string:1")
            listOf(shop, scan).forEach { configuration ->
                add(configuration, "g:looped:1")
            }
            add("testImplementation", "g:junit:1")
        }"""})  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {})
    assert set(_found(sbom)) == {"g:quoted:1", "g:named:1", "g:string:1", "g:looped:1"}


@pytest.mark.parametrize(("name", "text"), [
    ("build.gradle", "dependencies {\n implementation 'g:a:1'\n testImplementation 'g:junit:1'\n kapt 'g:junit:2'\n}"),
    ("pom.xml", _pom("acme:app:1", _dep("g:a:1"), _dep("g:junit:1", scope="test"), _dep("g:junit:2", type="jar", scope="test"))),
])  # fmt: skip
def test_what_only_tests_need_is_listed_as_excluded_with_include_dev(tmp_path: Path, name: str, text: str) -> None:
    _write(tmp_path, {name: text})
    found = _with_dev(tmp_path, "maven")
    assert found["pkg:maven/g/a@1"] == "required"
    # Of two entries for one package in a pom.xml, Maven takes the last.
    assert found[f"pkg:maven/g/junit@{2 if name == 'pom.xml' else 1}"] == "excluded"
    sbom, _, _ = _resolve(tmp_path, {})
    assert not [c for c in sbom.components if c.name == "junit"]


def test_composer_packages_for_development_are_read(tmp_path: Path) -> None:
    lock = {"packages": [{"name": "acme/app", "version": "1.0"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "11.0.1", "license": ["BSD-3-Clause"]}]}
    _write(tmp_path, {"composer.lock": json.dumps(lock), "tests/composer.lock": json.dumps(lock).replace("phpunit/", "in-tests/")})
    assert [c.purl for c in _composer_development(tmp_path, False)] == ["pkg:composer/phpunit/phpunit@11.0.1"]
    assert len(_composer_development(tmp_path, True)) == 2


def test_a_module_with_an_excluded_version_is_still_listed(tmp_path: Path) -> None:
    _write(tmp_path, {"go.mod": "module acme.test/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/kept v1.2.0\n\tgithub.com/a/other v1.0.0\n)\n\nexclude (\n\tgithub.com/a/kept v1.1.0\n)\n"})
    sbom = _sbom(["pkg:golang/github.com/a/other@v1.0.0"])
    complete_sbom(sbom, tmp_path, ["golang"])
    assert {c.purl for c in sbom.components} == {"pkg:golang/github.com/a/other@v1.0.0", "pkg:golang/github.com/a/kept@v1.2.0"}


def test_a_swift_package_pinned_to_a_commit_has_it_as_version(tmp_path: Path) -> None:
    pins = {"version": 2, "pins": [{"identity": "tool", "kind": "remoteSourceControl", "location": "https://github.com/acme/tool.git",
            "state": {"branch": "main", "revision": COMMIT}}]}  # fmt: skip
    _write(tmp_path, {"Package.resolved": json.dumps(pins)})
    sbom = _sbom(["pkg:swift/github.com/acme/tool@UNKNOWN"])
    sbom.components[0].version, sbom.components[0].purl = "UNKNOWN", "pkg:swift/github.com/acme/tool"
    again = _sbom(["pkg:swift/github.com/acme/tool@UNKNOWN"]).components
    again[0].version, again[0].purl = "UNKNOWN", "pkg:swift/github.com/acme/tool"
    complete_sbom(sbom, tmp_path, ["swift"], development=again)
    assert [c.purl for c in sbom.components] == [f"pkg:swift/github.com/acme/tool@{COMMIT}"]


def test_names_of_private_packages_in_the_new_formats_do_not_go_out(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Dockerfile": "FROM scratch\nRUN pip install --index-url https://pypi.acme.example/simple hidden==1.0\n"
                      "RUN npm install --registry https://npm.acme.example hidden@1.0.0\nRUN pip install known==1.0\n",
        "buildscript-gradle.lockfile": "# This is a Gradle generated file for dependency locking.\ng:known:1=classpath\nempty=\n",
    })  # fmt: skip
    purls = [c.purl for listing in read_project(tmp_path)[0] for c in listing.components]
    assert "pkg:pypi/known@1.0" in purls
    for purls in (["pkg:pypi/known@1.0"], ["pkg:npm/known@1.0.0"]):
        requests: list[str] = []

        def note(request: httpx.Request, requests: list[str] = requests) -> httpx.Response:
            requests.append(str(request.url) + request.content.decode())
            return httpx.Response(404)

        client, sbom = httpx.Client(transport=httpx.MockTransport(note)), _sbom(purls)
        complete_sbom(sbom, tmp_path, ["generic"], registry=True, client=client)
        complete_python_sbom(sbom, tmp_path, registry=True, client=client)
        assert [c for c in sbom.components if c.name == "hidden"]
        assert requests
        assert not [r for r in requests if "hidden" in r]


@pytest.mark.parametrize(("banner", "expected"), [
    ("// https://d3js.org v7.9.2 Copyright 2010-2023 Mike Bostock\n", "pkg:npm/d3@7.9.2"),
    ("/**\n * @popperjs/core v2.11.8 - MIT License\n */\n", "pkg:npm/%40popperjs/core@2.11.8"),
    ("/*! @acme/secret-ui v1.0.0 | (c) Acme */\n", None),
])  # fmt: skip
def test_banners_of_copied_scripts(tmp_path: Path, banner: str, expected: str | None) -> None:
    _write(tmp_path, {"static/copied.min.js": banner + "!function(){}();\n"})
    assert [c.purl for listing in read_project(tmp_path)[0] for c in listing.components] == ([expected] if expected else [])


def test_syft_does_not_ask_for_a_newer_version_unless_told_to(monkeypatch: pytest.MonkeyPatch) -> None:
    given: list[dict[str, str]] = []
    monkeypatch.setattr("subprocess.run", lambda *_, **kwargs: given.append(kwargs.get("env") or {}))
    monkeypatch.delenv("SYFT_CHECK_FOR_APP_UPDATE", raising=False)
    _exec("syft", "/bin/syft", [])
    monkeypatch.setenv("SYFT_CHECK_FOR_APP_UPDATE", "true")
    _exec("syft", "/bin/syft", [])
    assert [env["SYFT_CHECK_FOR_APP_UPDATE"] for env in given] == ["false", "true"]


def test_a_yarn_project_lists_the_same_packages_whatever_syft_makes_of_it(tmp_path: Path) -> None:
    lock = "# yarn lockfile v1\n\n\n" + "\n\n".join(
        f'{name}@^1.0.0:\n  version "1.0.0"\n' + (f'  dependencies:\n    {needs} "^1.0.0"\n' if needs else "")
        for name, needs in (("app", "deep"), ("deep", ""), ("lint", "rules"), ("rules", ""))
    )
    manifest = {"name": "demo", "dependencies": {"app": "^1.0.0"}, "devDependencies": {"lint": "^1.0.0"}}
    _write(tmp_path, {"yarn.lock": lock, "package.json": json.dumps(manifest)})
    for found in (["app"], ["app", "rules"], ["lint", "rules", "deep"], ["lint", "rules", "app", "deep"]):
        purls = [f"pkg:npm/{name}@1.0.0" for name in found]
        sbom = _sbom(purls, found_in=dict.fromkeys(purls, "/yarn.lock"))
        details = complete_sbom(sbom, tmp_path, ["npm"])
        assert {c.name for c in sbom.components} == {"app", "deep"}
        assert details.development_left_out == 2
    purl = "pkg:npm/rules@1.0.0"  # also in a folder that is delivered
    sbom = _sbom([purl], found_in={purl: "/node_modules/rules/package.json"})
    complete_sbom(sbom, tmp_path, ["npm"])
    assert "rules" in {c.name for c in sbom.components}


def test_yarn_resolutions_for_one_dependent_only(tmp_path: Path) -> None:
    entries = {
        "app@npm:^1.0.0": ("app", "1.0.0", {"deep": "npm:^1.0.0"}),
        "other@npm:^1.0.0": ("other", "1.0.0", {"deep": "npm:^1.0.0"}),
        "deep@npm:^1.0.0": ("deep", "1.9.0", {}),
        "deep@npm:2.0.0": ("deep", "2.0.0", {}),
        "deep@npm:3.0.0": ("deep", "3.0.0", {}),
    }
    lock = "__metadata:\n  version: 8\n\n" + "\n\n".join(
        f'"{key}":\n  version: {version}\n  resolution: "{name}@npm:{version}"\n'
        + "".join(["  dependencies:\n", *(f'    {n}: "{r}"\n' for n, r in needs.items())] if needs else [])
        for key, (name, version, needs) in entries.items()
    )
    for resolutions, versions in (
        ({"other/deep": "2.0.0"}, {"app": "1.9.0", "other": "2.0.0"}),
        ({"**/other/deep": "2.0.0"}, {"app": "1.9.0", "other": "2.0.0"}),
        ({"other@npm:1.0.0/deep": "2.0.0", "app@npm:9.0.0/deep": "3.0.0"}, {"app": "1.9.0", "other": "2.0.0"}),
        ({"deep@npm:^1.0.0": "3.0.0"}, {"app": "3.0.0", "other": "3.0.0"}),
        ({"deep@npm:^7.0.0": "3.0.0"}, {"app": "1.9.0", "other": "1.9.0"}),
        ({"deep": "2.0.0"}, {"app": "2.0.0", "other": "2.0.0"}),
    ):
        manifest = {"name": "demo", "dependencies": {"app": "^1.0.0", "other": "^1.0.0"}, "resolutions": resolutions}
        _write(tmp_path, {"yarn.lock": lock, "package.json": json.dumps(manifest)})
        read = LOCKFILES["yarn.lock"](tmp_path)
        assert read.graph
        assert {p.name: p.requires[0][1] for p in read.packages if p.requires} == versions, resolutions


def test_a_yarn_lockfile_without_an_answer_ships_every_version_it_has(tmp_path: Path) -> None:
    lock = "# yarn lockfile v1\n\n\n" + "\n\n".join(
        f'{key}:\n  version "{version}"\n' + ('  dependencies:\n    deep "^9.0.0"\n' if key.startswith("app") else "")
        for key, version in (("app@^1.0.0", "1.0.0"), ("deep@^1.0.0", "1.9.0"), ("deep@^2.0.0", "2.0.0"), ("lint@^1.0.0", "1.0.0"))
    )
    manifest = {"name": "demo", "dependencies": {"app": "^1.0.0"}, "devDependencies": {"lint": "^1.0.0"}}
    _write(tmp_path, {"yarn.lock": lock, "package.json": json.dumps(manifest)})
    read = LOCKFILES["yarn.lock"](tmp_path)
    assert not read.graph and read.shipped is not None
    assert {(p.name, p.version) for p in read.shipped} == {("app", "1.0.0"), ("deep", "1.9.0"), ("deep", "2.0.0")}


def test_npm_references_do_not_change_from_run_to_run(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": "{}"})
    refs = []
    for identifier in ("aaa", "bbb"):
        sbom = _sbom(["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"], links={"pkg:npm/a@1.0.0": ["pkg:npm/b@1.0.0"]})
        for component in sbom.components:
            component.bom_ref = f"{component.purl}?package-id={identifier}"
        for link in sbom.dependencies:
            link.ref, link.depends_on = f"{link.ref}?package-id={identifier}", [f"{r}?package-id={identifier}" for r in link.depends_on]
        complete_sbom(sbom, tmp_path, ["npm"])
        refs.append(({c.bom_ref for c in sbom.components}, [(d.ref, d.depends_on) for d in sbom.dependencies if d.depends_on]))
    assert refs[0] == refs[1]
    assert refs[0][0] == {"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"}


def test_development_packages_in_a_committed_bundle(tmp_path: Path) -> None:
    lock = "# yarn lockfile v1\n\n\n" + "\n\n".join(
        f'"{name}@^{version}":\n  version "{version}"\n'
        for name, version in (("react", "19.0.0"), ("@lit/html", "3.0.0"), ("two", "1.0.0"), ("two", "2.0.0"), ("tabbable", "6.5.2"),
                              ("webpacked", "1.1.0"), ("mentioned", "4.0.0"), ("copied", "5.0.0"), ("lint", "7.0.0"))
    )  # fmt: skip
    manifest = {"name": "demo", "devDependencies": {"react": "^19.0.0"}}
    bundle = """
  // node_modules/react/cjs/react.production.js
  // ../node_modules/.pnpm/@lit+html@3.0.0/node_modules/@lit/html/index.js
  // node_modules/.pnpm/two@2.0.0_react@19.0.0/node_modules/two/index.js
  // node_modules/unknown/index.js
/*!*** ./node_modules/webpacked/lib/index.js ***!/
/*! tabbable 6.5.2 | MIT */
/*! tabbable 9.9.9 | MIT */
// mentioned 4.0.0 is broken, see
  // node_modules/lint/node/package.json, which ends there
 * copied 5.0.0 has a bug
"""
    _write(tmp_path, {
        "yarn.lock": lock, "package.json": json.dumps(manifest), "assets/app.js": bundle,
        "gulpfile.js": "gulp.src('node_modules/lint/dist/lint.js')", "tests/x.js": "// node_modules/lint/index.js\n",
    })  # fmt: skip
    sbom = _sbom([])
    complete_sbom(sbom, tmp_path, ["npm"])
    assert {c.purl for c in sbom.components} == {
        f"pkg:npm/{p}" for p in ("react@19.0.0", "%40lit/html@3.0.0", "two@2.0.0", "tabbable@6.5.2", "webpacked@1.1.0")
    }


def test_drupal_libraries(tmp_path: Path) -> None:
    _write(tmp_path, {"core.libraries.yml": """
htmx:
  remote: https://github.com/bigskysoftware/htmx
  version: "4.0.2"
  license: {name: Zero-Clause BSD}
font:
  remote: https://github.com/rsms/inter
  version: "4.0"
once: {remote: https://git.drupalcode.org/project/once, version: "1.0.1"}
own: {version: VERSION, js: {js/own.js: {}}}
other: {remote: https://git.example.com/a/b, version: "1.0.0"}
slider:
  js: {"https://cdn.jsdelivr.net/npm/swiper@11.1.4/swiper-bundle.min.js": {type: external}}
"""})
    found = {c.purl: c.licenses for listing in read_project(tmp_path)[0] for c in listing.components}
    assert set(found) == {"pkg:npm/htmx.org@4.0.2", "pkg:github/rsms/inter@4.0", "pkg:npm/%40drupal/once@1.0.1", "pkg:npm/swiper@11.1.4"}
    assert "0BSD" in str(found["pkg:npm/htmx.org@4.0.2"])


def test_yarn_workspace_members_have_their_own_version(tmp_path: Path) -> None:
    needs = '  dependencies:\n    "@demo/b": "workspace:^"\n    ms: "npm:^2.0.0"\n    left-pad: "npm:^1.0.0"\n'
    lock = "__metadata:\n  version: 8\n\n" + "\n".join(
        f'"{name}@workspace:^, {name}@workspace:{place}":\n  version: 0.0.0-use.local\n  resolution: "{name}@workspace:{place}"\n{needs if name == "@demo/a" else ""}'
        for name, place in (("demo", "."), ("@demo/a", "packages/a"), ("@demo/b", "packages/b"))
    )
    lock += "".join(f'\n"{n}@npm:^{v[0]}.0.0":\n  version: {v}\n  resolution: "{n}@npm:{v}"\n' for n, v in (("ms", "2.1.3"), ("left-pad", "1.3.0"), ("@demo/b", "0.9.0")))
    _write(tmp_path, {
        "yarn.lock": lock, "package.json": json.dumps({"name": "demo", "version": "3.0.0", "workspaces": ["packages/*"]}),
        "packages/a/package.json": json.dumps({"name": "@demo/a", "version": "1.2.0", "dependencies": {"@demo/b": "workspace:^", "ms": "^2.0.0"},
                                               "devDependencies": {"left-pad": "^1.0.0"}}),
        "packages/b/package.json": json.dumps({"name": "@demo/b", "private": True, "dependencies": {"left-pad": "^1.0.0"}}),
    })  # fmt: skip
    purls = [f"pkg:npm/{name}@0.0.0-use.local" for name in ("demo", "%40demo/a", "%40demo/b")]
    a, b, ms, pad = "pkg:npm/%40demo/a@1.2.0", "pkg:npm/%40demo/b", "pkg:npm/ms@2.1.3", "pkg:npm/left-pad@1.3.0"
    # Syft lists other members, with other links, in each run.
    for listed, links in ((purls, {purls[0]: purls[1:2], purls[1]: [purls[2], pad]}), (purls, {}), (purls[:2], {purls[1]: [ms, pad]})):
        found = [*listed, ms, pad]
        sbom = _sbom(found, found_in=dict.fromkeys(found, "/yarn.lock"), links=links)
        complete_sbom(sbom, tmp_path, ["npm"])
        assert {c.purl: c.version for c in sbom.components} == {a: "1.2.0", b: None, ms: "2.1.3", pad: "1.3.0"}
        graph = {d.ref: sorted(d.depends_on) for d in sbom.dependencies}
        assert (graph[a], graph[b]) == ([b, ms], [pad])
        assert not links.get(purls[0]) or a in graph[sbom.metadata.component.bom_ref]


def test_the_links_of_a_package_in_two_yarn_locks_are_those_of_both(tmp_path: Path) -> None:
    def lock(version: str) -> str:
        return f'# yarn lockfile v1\n\nproxy@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    follow "^1.0.0"\n\nfollow@^1.0.0:\n  version "{version}"\n'

    manifest = json.dumps({"name": "demo", "dependencies": {"proxy": "^1.0.0"}})
    _write(tmp_path, {"yarn.lock": lock("1.1.0"), "package.json": manifest, "site/yarn.lock": lock("1.2.0"), "site/package.json": manifest})
    proxy, one, two = (f"pkg:npm/{p}" for p in ("proxy@1.0.0", "follow@1.1.0", "follow@1.2.0"))
    for named in ("/yarn.lock", "/site/yarn.lock"):  # Syft names either or both
        sbom = _sbom([proxy, one, two], found_in={proxy: named, one: "/yarn.lock", two: "/site/yarn.lock"}, links={})
        complete_sbom(sbom, tmp_path, ["npm"])
        assert sorted({d.ref: d.depends_on for d in sbom.dependencies}[proxy]) == [one, two]


def test_yarn_catalogs(tmp_path: Path) -> None:
    lock = "__metadata:\n  version: 8\n\n" + "\n".join(
        f'"react@npm:^{v}.0.0":\n  version: {v}.0.0\n  resolution: "react@npm:{v}.0.0"\n' for v in (17, 18, 19)
    )
    settings = "catalog:\n  react: ^19.0.0\ncatalogs:\n  old:\n    react: ^17.0.0\n"
    for selector, version in (("catalog:", "19.0.0"), ("catalog:old", "17.0.0"), ("^18.0.0", "18.0.0")):
        _write(tmp_path, {"yarn.lock": lock, ".yarnrc.yml": settings, "package.json": json.dumps({"name": "demo", "dependencies": {"react": selector}})})
        read = LOCKFILES["yarn.lock"](tmp_path)
        assert read.graph and [p.version for p in read.shipped] == [version]


def test_a_go_module_used_itself_and_in_place_of_another(tmp_path: Path) -> None:
    _write(tmp_path, {"go.mod": "module acme.test/app\n\nrequire (\n\tgithub.com/b/fork v1.1.0\n\tgithub.com/a/first v1.0.0\n\tgithub.com/a/same v1.0.0\n)\n\n"
                      "replace (\n\tgithub.com/a/first => github.com/b/fork v1.0.0\n\tgithub.com/a/same => github.com/a/same v1.5.0\n)\n"})  # fmt: skip
    sbom = _sbom(["pkg:golang/github.com/b/fork@v1.0.0", "pkg:golang/github.com/a/same@v1.5.0"])  # what Syft says
    complete_sbom(sbom, tmp_path, ["golang"], registry=False)
    assert sorted(c.purl for c in sbom.components if (c.purl or "").startswith("pkg:golang/")) == [
        "pkg:golang/github.com/a/same@v1.5.0", "pkg:golang/github.com/b/fork@v1.0.0", "pkg:golang/github.com/b/fork@v1.1.0",
    ]  # fmt: skip
