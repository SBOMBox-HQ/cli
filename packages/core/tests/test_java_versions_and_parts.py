"""The versions and packages that Maven and Gradle themselves take, where 0.1.6 first took others.

Each case was found on a real project: see docs/competitive/java-sources-2026-12-31.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.cache import LookupCache
from sbombox_core.enrich.client import RegistryClient
from sbombox_core.enrich.registries import lookup
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.poms import PomReader, pom_text
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_java_without_lockfile import _dep, _exclude, _found, _pom, _resolve
from .test_package_sources import _sbom, _write

GOOGLE, CENTRAL = "https://dl.google.com/android/maven2", "https://repo1.maven.org/maven2"
MARK = "<!-- do_not_remove: published-with-gradle-metadata -->"


def _at(host: str, coordinates: str, ending: str = "pom") -> str:
    group, name, version = coordinates.split(":")
    return f"{host}/{group.replace('.', '/')}/{name}/{version}/{name}-{version}.{ending}"


def _web(root: Path, files: dict[str, str], *, include_tests: bool = False, **options: Any) -> tuple[dict[str, str], list[str], Any]:
    """What is found for ``root`` when only ``files`` exist, each at its own address, and what was asked for."""
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        text = files.get(str(request.url))
        return httpx.Response(200, text=text) if text is not None else httpx.Response(404)

    sbom, project = _sbom(["pkg:maven/g/a@1"]), ProjectFiles(root)
    project.include_tests = include_tests
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        complete_sbom(sbom, root, ["maven"], registry=True, client=client, files=project, sources=PackageSources(project), **options)
    return _found(sbom), asked, sbom


# ------------------------------------------------------------------ 1. Google's packages


FIREBASE = "com.google.firebase:firebase-admin:9.12.0"


def test_a_package_of_google_can_be_in_either_repository(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": f"dependencies {{ implementation 'androidx.core:core:1.0.0'\n implementation '{FIREBASE}' }}"})
    found, asked, _ = _web(tmp_path, {
        _at(GOOGLE, "androidx.core:core:1.0.0"): _pom("androidx.core:core:1.0.0", _dep("androidx.core:needed:1")),
        _at(CENTRAL, FIREBASE): _pom(FIREBASE, _dep("com.google.cloud:google-cloud-storage:2.1.0")),
    })  # fmt: skip
    assert set(found) == {"androidx.core:core:1.0.0", "androidx.core:needed:1", FIREBASE, "com.google.cloud:google-cloud-storage:2.1.0"}
    assert _at(CENTRAL, "androidx.core:core:1.0.0") not in asked  # Google has it, so nobody else is asked


def test_a_range_of_a_package_of_google_is_looked_up_in_either_repository(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("com.google.firebase:firebase-admin:[9.0,10.0)"))})
    folder = f"{CENTRAL}/com/google/firebase/firebase-admin/maven-metadata.xml"
    versions = "<version>9.1.0</version><version>9.12.0</version><version>10.0.0</version>"
    found, _, _ = _web(tmp_path, {folder: f"<metadata><versioning><versions>{versions}</versions></versioning></metadata>"})
    assert set(found) == {FIREBASE}


def test_the_facts_of_a_package_of_google_are_found_in_either_repository() -> None:
    files = {
        _at(CENTRAL, FIREBASE): _pom(FIREBASE, more="<licenses><license><name>Apache-2.0</name></license></licenses>"),
        _at(CENTRAL, FIREBASE, "jar.sha1"): "a" * 40,
        _at(GOOGLE, "androidx.core:core:1.0.0"): _pom("androidx.core:core:1.0.0"),
        _at(GOOGLE, "androidx.core:core:1.0.0", "jar.sha256"): "b" * 64,
    }

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=files[str(request.url)]) if str(request.url) in files else httpx.Response(404)

    needs = {"license", "supplier", "hash"}
    with httpx.Client(transport=httpx.MockTransport(answer)) as http:
        client = RegistryClient(http)
        admin = lookup("maven", "com.google.firebase", "firebase-admin", "9.12.0", client, needs=needs)
        core = lookup("maven", "androidx.core", "core", "1.0.0", client, needs=needs)
    assert (admin.licenses, admin.hash, admin.sources) == (["Apache-2.0"], ("SHA-1", "a" * 40), ["Maven Central"])
    assert (core.supplier, core.hash, core.sources) == ("Google", ("SHA-256", "b" * 64), ["Google Maven"])
    assert admin.supplier != "Google"  # that it is there says nothing of who made it


# ------------------------------------------------------------------ 2. modules of one Maven project


def _modules(root: Path, **poms: str) -> Path:
    listed = "".join(f"<module>{name}</module>" for name in poms)
    top = _pom("x:root:1", more=f"<packaging>pom</packaging><modules>{listed}</modules>")
    return _write(root, {"pom.xml": top, **{f"{name}/pom.xml": text for name, text in poms.items()}})


def _of(root: Path, name: str, central: dict[str, str]) -> dict[str, str]:
    """The packages of one module, with the scope."""
    from concurrent.futures import ThreadPoolExecutor

    from sbombox_core.generate.java import _Resolution, read_java_project

    reader = PomReader(installed=lambda *key: central.get(":".join(key)))
    project = read_java_project(ProjectFiles(root), reader)
    assert project is not None
    [module] = [m for m in project.modules if m.name == name]
    with ThreadPoolExecutor(2) as pool:
        resolution = _Resolution(module, reader, pool, {(m.group, m.name) for m in project.modules}, nearest=True)
        return {f"{k[0]}:{k[1]}:{resolution.versions[k]}": scope for k, scope in resolution.shipped().items()}


def test_what_another_module_needs_is_one_level_further_away(tmp_path: Path) -> None:
    root = _modules(
        tmp_path,
        core=_pom("x:core:1", _dep("g:log:1.7"), _dep("g:only:1")),
        app=_pom("x:app:1", _dep("x:core:1"), _dep("g:back:1")),
        far=_pom("x:far:1", _dep("x:app:1"), _dep("g:middle:1")),
    )
    central = {
        "g:back:1": _pom("g:back:1", _dep("g:log:2.0")),
        "g:middle:1": _pom("g:middle:1", _dep("g:close:1")),
        "g:close:1": _pom("g:close:1", _dep("g:only:9")),
    }
    # Both are two away: the one named first counts, which is that of the module.
    assert _of(root, "app", central) == {"g:log:1.7": "compile", "g:only:1": "compile", "g:back:1": "compile"}
    # The module's own is three away, the other two.
    central["g:middle:1"] = _pom("g:middle:1", _dep("g:only:9"))
    assert "g:only:9" in _of(root, "far", central) and "g:only:1" not in _of(root, "far", central)


def test_a_package_two_away_wins_over_what_a_module_of_a_module_needs(tmp_path: Path) -> None:
    root = _modules(
        tmp_path,
        base=_pom("x:base:1", _dep("g:log:1.7")),
        core=_pom("x:core:1", _dep("x:base:1")),
        cli=_pom("x:cli:1", _dep("x:core:1"), _dep("g:logback:1")),
    )
    assert _of(root, "cli", {"g:logback:1": _pom("g:logback:1", _dep("g:log:2.0"))}) == {"g:log:2.0": "compile", "g:logback:1": "compile"}


def test_scopes_exclusions_and_circles_between_modules(tmp_path: Path) -> None:
    root = _modules(
        tmp_path,
        base=_pom("x:base:1", _dep("g:wide:1"), _dep("g:left-out:1"), _dep("x:core:1"), _dep("g:t:1", scope="test")),
        core=_pom("x:core:1", _dep("x:base:1"), _dep("g:run:1", scope="runtime")),
        kit=_pom("x:kit:1", _dep("x:base:1")),
        app=_pom("x:app:1", _dep("x:core:1", scope="runtime", exclusions=_exclude("g", "left-out")), _dep("x:kit:1", scope="test")),
        both=_pom("x:both:1", _dep("x:core:1", scope="provided"), _dep("x:kit:1")),
    )
    assert _of(root, "app", {}) == {"g:wide:1": "runtime", "g:run:1": "runtime"}
    # What a module brings that is only there to compile against is wider when another needs it for good.
    assert _of(root, "both", {}) == {"g:wide:1": "compile", "g:left-out:1": "compile", "g:run:1": "provided"}


# ------------------------------------------------------------------ 3. Spring's plugin and a version of one's own


SPRING = """plugins {{ id 'java'
 id 'org.springframework.boot' version '4.1.2'
 id 'io.spring.dependency-management' version '1.1.7' }}
dependencies {{ {} }}
"""
BOOT = {
    "org.springframework.boot:spring-boot-dependencies:4.1.2": _pom(
        "org.springframework.boot:spring-boot-dependencies:4.1.2", managed=_dep("com.h2database:h2:2.4.240") + _dep("g:log:1.5") + _dep("junit:junit:4.13.2")),
    "g:needs:1": _pom("g:needs:1", _dep("com.h2database:h2:2.9"), _dep("g:log:1.6")),
}  # fmt: skip


def test_a_version_written_in_the_build_comes_before_that_of_springs_bom(tmp_path: Path) -> None:
    script = SPRING.format("runtimeOnly 'com.h2database:h2:2.3.232'\n implementation 'g:needs:1'\n implementation 'g:log'")
    # The plugin gives a package one version wherever it is asked for: the written one, else that of the BOM.
    assert set(_found(_resolve(_write(tmp_path, {"build.gradle": script}), BOOT)[0])) == {"com.h2database:h2:2.3.232", "g:needs:1", "g:log:1.5"}


def test_a_version_written_in_another_module_or_for_tests_does_not_count_here(tmp_path: Path) -> None:
    app = SPRING.format("implementation project(':lib')\n testImplementation 'g:log:9'\n implementation 'g:log'")
    root = _write(tmp_path, {
        "settings.gradle": "include 'app', 'lib'", "app/build.gradle": app,
        "lib/build.gradle": "dependencies { implementation 'com.h2database:h2:2.3.232' }",
    })  # fmt: skip
    found = set(_found(_resolve(root, BOOT)[0]))
    assert {"com.h2database:h2:2.4.240", "g:log:1.5"} <= found and "g:log:9" not in found


def test_an_enforced_platform_wins_over_a_version_written_in_the_build(tmp_path: Path) -> None:
    script = "dependencies { implementation enforcedPlatform('org.springframework.boot:spring-boot-dependencies:4.1.2')\n implementation 'com.h2database:h2:2.9' }"
    assert set(_found(_resolve(_write(tmp_path, {"build.gradle": script}), BOOT)[0])) == {"com.h2database:h2:2.4.240"}


# ------------------------------------------------------------------ 4. named twice


def test_of_two_entries_in_one_pom_the_last_counts_and_a_child_wins_over_its_parent(tmp_path: Path) -> None:
    parent = "<parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent>"
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:libs:1"), _dep("g:child:1"))})
    central = {
        "g:libs:1": _pom("g:libs:1", _dep("g:graph:1", scope="provided"), _dep("g:graph:1", scope="runtime"), _dep("g:gone:1"), _dep("g:gone:1", scope="test")),
        "g:parent:1": _pom("g:parent:1", _dep("g:shared:1"), _dep("g:shared:2")),
        "g:child:1": _pom("g:child:1", _dep("g:shared:3"), more=parent),
    }  # fmt: skip
    assert set(_found(_resolve(tmp_path, central)[0])) == {"g:libs:1", "g:graph:1", "g:child:1", "g:shared:3"}


# ------------------------------------------------------------------ 5. Kotlin packages for several platforms


def _module_file(**parts: str) -> str:
    variants = [{"name": f"{of}Runtime{kind}", "attributes": {"org.jetbrains.kotlin.platform.type": of, "org.gradle.usage": usage, "org.gradle.category": "library"},
                 "available-at": dict(zip(("group", "module", "version"), part.split(":"), strict=True), url="../x")}
                for of, part in parts.items() for kind, usage in (("Api", "java-api"), ("", "java-runtime"))]  # fmt: skip
    return json.dumps({"formatVersion": "1.1", "variants": [{"name": "metadata", "attributes": {}}, *variants]})


STDLIB = _dep("org.jetbrains.kotlin:kotlin-stdlib:2.1.0", scope="runtime")
CLIKT = {
    _at(CENTRAL, "a:clikt:5"): _pom("a:clikt:5", STDLIB, _dep("a:common:1", scope="runtime"), more=MARK),
    _at(CENTRAL, "a:clikt:5", "module"): _module_file(jvm="a:clikt-jvm:5", androidJvm="a:clikt-android:5", js="a:clikt-js:5"),
    _at(CENTRAL, "a:clikt-jvm:5"): _pom("a:clikt-jvm:5", STDLIB, _dep("net.java.dev.jna:jna:5"), more=MARK),
    _at(CENTRAL, "a:clikt-android:5"): _pom("a:clikt-android:5", STDLIB, _dep("androidx.core:core:1.0.0"), more=MARK),
}


@pytest.mark.parametrize(
    ("script", "ships"),
    [
        ("plugins { id 'java' }\ndependencies { implementation 'a:clikt:5' }", {"a:clikt-jvm:5", "net.java.dev.jna:jna:5"}),
        ("plugins { id 'com.android.application' version '8.7.0' }\ndependencies { implementation 'a:clikt:5' }",
         {"a:clikt-android:5", "androidx.core:core:1.0.0"}),
        ("plugins {\n  id 'org.jetbrains.kotlin.jvm' version '2.1.0'\n  id 'com.android.lint' version '8.7.0'\n}\ndependencies { implementation 'a:clikt:5' }",
         {"a:clikt-jvm:5", "net.java.dev.jna:jna:5"}),
        ("android {\n  compileSdk 35\n}\ndependencies { implementation 'a:clikt:5' }", {"a:clikt-android:5", "androidx.core:core:1.0.0"}),
        ("kotlin {\n  androidTarget()\n  jvm(\"desktop\")\n  sourceSets { commonMain.dependencies { implementation(\"a:clikt:5\") } }\n}",
         {"a:clikt-jvm:5", "net.java.dev.jna:jna:5", "a:clikt-android:5", "androidx.core:core:1.0.0"}),
    ],
)  # fmt: skip
def test_the_part_of_a_kotlin_package_that_has_the_code_is_listed(tmp_path: Path, script: str, ships: set[str]) -> None:
    found, _, _ = _web(_write(tmp_path / "app", {"build.gradle.kts" if "commonMain" in script else "build.gradle": script}), CLIKT)
    assert set(found) == {"a:clikt:5", "org.jetbrains.kotlin:kotlin-stdlib:2.1.0", *ships}


def test_the_whole_kotlin_package_is_listed_where_another_names_its_part(tmp_path: Path) -> None:
    """Advisories name ``okhttp``, not ``okhttp-jvm``."""
    files = CLIKT | {
        _at(CENTRAL, "a:okhttp:5"): _pom("a:okhttp:5", _dep("a:okhttp-jvm:5"), more=MARK),
        _at(CENTRAL, "a:okhttp-jvm:5"): _pom("a:okhttp-jvm:5", STDLIB, more=MARK),
        _at(CENTRAL, "a:only-jvm:1"): _pom("a:only-jvm:1", more=MARK),  # there is no a:only
        _at(CENTRAL, "a:other-jvm:1"): _pom("a:other-jvm:1", more=MARK),
        _at(CENTRAL, "a:other:1"): _pom("a:other:1", more=MARK),  # another package, which does not say that this is a part of it
    }
    needs = [_dep(f"a:{n}") for n in ("okhttp-jvm:5", "clikt-jvm:5", "only-jvm:1", "other-jvm:1")]
    parts = {f"a:{n}" for n in ("okhttp-jvm:5", "clikt-jvm:5", "only-jvm:1", "other-jvm:1")} | {"net.java.dev.jna:jna:5", "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"}
    script = {"build.gradle": "dependencies { implementation 'g:lib:1' }"}
    by_gradle, _, _ = _web(_write(tmp_path / "gradle", script), files | {_at(CENTRAL, "g:lib:1"): _pom("g:lib:1", *needs, more=MARK)})
    assert set(by_gradle) == {"g:lib:1", "a:okhttp:5", "a:clikt:5", *parts}
    by_maven, _, _ = _web(_write(tmp_path / "maven", script), files | {_at(CENTRAL, "g:lib:1"): _pom("g:lib:1", *needs)})
    assert set(by_maven) == {"g:lib:1", *parts}


def test_the_parts_are_kept_between_runs_and_not_asked_for_needlessly(tmp_path: Path) -> None:
    names = ("a:named:1", "a:java:1", "a:kotlin:1")
    script = "dependencies { " + "\n".join(f"implementation '{n}'" for n in ("a:clikt:5", *names)) + " }"
    files = CLIKT | {
        _at(CENTRAL, "a:named:1"): _pom("a:named:1", STDLIB, _dep("a:named-jvm:1"), more=MARK),  # the POM says it
        _at(CENTRAL, "a:java:1"): _pom("a:java:1", _dep("g:x:1"), more=MARK),  # no Kotlin
        _at(CENTRAL, "a:kotlin:1"): _pom("a:kotlin:1", STDLIB),  # not published by Gradle
    }
    root, cache = _write(tmp_path / "app", {"build.gradle": script}), LookupCache(tmp_path / "cache")
    first, asked, _ = _web(root, files, cache=cache)
    # A Kotlin package can say more there than in its POM. The other two are not Kotlin or not of Gradle.
    parts = [_at(CENTRAL, n, "module") for n in ("a:clikt-jvm:5", "a:clikt:5", "a:named:1")]
    assert sorted(url for url in asked if url.endswith(".module")) == parts
    second, asked, _ = _web(root, files, cache=cache)
    assert first == second and "a:clikt-jvm:5" in second and not any(url.endswith(".module") for url in asked)


def test_maven_takes_the_package_as_its_pom_says(tmp_path: Path) -> None:
    found, asked, _ = _web(_write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("a:clikt:5"))}), CLIKT)
    assert set(found) == {"a:clikt:5", "a:common:1", "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"}
    assert not any(url.endswith(".module") for url in asked)


@pytest.mark.parametrize("module", ["", "[]", "{}", '{"variants": 3}', '{"variants": [1, {"attributes": []}]}', _module_file(jvm="a:../../x:5")])
def test_an_odd_module_file_changes_nothing(tmp_path: Path, module: str) -> None:
    script = "dependencies { implementation 'a:clikt:5' }"
    found, asked, _ = _web(_write(tmp_path, {"build.gradle": script}), CLIKT | {_at(CENTRAL, "a:clikt:5", "module"): module})
    assert set(found) == {"a:clikt:5", "a:common:1", "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"} and not any("/../" in url for url in asked)


# ------------------------------------------------------------------ smaller ones


def test_the_scope_that_a_maven_project_states_itself_counts(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom(
        "x:app:1", _dep("g:a:1"), _dep("g:bridge:1", scope="test"), _dep("g:servlet:1", scope="provided"), _dep("g:kit:1", scope="test", type="test-jar"),
    )})  # fmt: skip
    central = {
        "g:a:1": _pom("g:a:1", _dep("g:bridge:1"), _dep("g:servlet:1"), _dep("g:kit:1"), _dep("g:b:1")),
        "g:bridge:1": _pom("g:bridge:1", _dep("g:only-there:1"), _dep("g:b:1")),
    }
    # The tests' own jar of g:kit is another file than the one that g:a needs.
    assert _found(_resolve(tmp_path, central)[0]) == {"g:a:1": "compile", "g:b:1": "compile", "g:servlet:1": "provided", "g:kit:1": "compile"}


def test_a_value_after_a_comment_is_read(tmp_path: Path) -> None:
    text = _pom("g:a:1", "<dependency><groupId><!-- who -->g</groupId><artifactId>b</artifactId><version><!-- not 1 -->2<!-- so there --></version></dependency>")
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1"))})
    assert set(_found(_resolve(tmp_path, {"g:a:1": text})[0])) == {"g:a:1", "g:b:2"}
    kept = pom_text(text)
    assert kept is not None and set(_found(_resolve(tmp_path, {"g:a:1": kept})[0])) == {"g:a:1", "g:b:2"}  # as the cache has it


def test_a_licence_is_inherited_from_the_nearest_parent_that_states_one() -> None:
    def child(coordinates: str, parent: str, licence: str = "") -> str:
        group, name, version = parent.split(":")
        above = f"<parent><groupId>{group}</groupId><artifactId>{name}</artifactId><version>{version}</version></parent>"
        return _pom(coordinates, more=above + (f"<licenses><license><name>{licence}</name></license></licenses>" if licence else ""))

    files = {_at(CENTRAL, "g:api:1"): child("g:api:1", "g:middle:1"), _at(CENTRAL, "g:middle:1"): child("g:middle:1", "g:top:1"),
             _at(CENTRAL, "g:top:1"): child("g:top:1", "g:above:1", "EDL 1.0"), _at(CENTRAL, "g:own:1"): child("g:own:1", "g:top:1", "MIT"),
             _at(CENTRAL, "g:ring:1"): child("g:ring:1", "g:ring:1"), _at(CENTRAL, "g:lost:1"): child("g:lost:1", "g:nowhere:1")}  # fmt: skip

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=files[str(request.url)]) if str(request.url) in files else httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(answer)) as http:
        client = RegistryClient(http)
        found = {n: lookup("maven", "g", n, "1", client, needs={"license"}).licenses for n in ("api", "own", "ring", "lost")}
    assert found == {"api": ["EDL 1.0"], "own": ["MIT"], "ring": [], "lost": []}


def test_what_the_managed_entry_leaves_out_is_left_out_of_a_direct_package_too(tmp_path: Path) -> None:
    """Also when the project leaves out something else itself, as Dropwizard does for Liquibase."""
    managed = f"<dependencyManagement><dependencies>{_dep('g:lib:1', exclusions=_exclude('g', 'yaml'))}</dependencies></dependencyManagement>"
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:lib", exclusions=_exclude("g", "xml")), _dep("g:other:1"), more=managed)})
    central = {
        "g:lib:1": _pom("g:lib:1", _dep("g:yaml:1"), _dep("g:xml:1"), _dep("g:text:1")),
        "g:other:1": _pom("g:other:1", _dep("g:between:1")),
        "g:between:1": _pom("g:between:1", _dep("g:yaml:2")),
        **{f"g:{n}": _pom(f"g:{n}") for n in ("yaml:1", "yaml:2", "xml:1", "text:1")},
    }
    assert set(_found(_resolve(tmp_path, central)[0])) == {"g:lib:1", "g:other:1", "g:between:1", "g:text:1", "g:yaml:2"}


# ------------------------------------------------------------------ what nobody can look up


def test_a_wrapper_without_a_version_is_not_looked_up(tmp_path: Path) -> None:
    sbom = _sbom(["pkg:maven/org.gradle/gradle-wrapper@UNKNOWN", "pkg:maven/g/a@1"])
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=client)
    assert any("/g/a/1/" in url for url in asked)
    assert not any("gradle-wrapper" in url for url in asked)
    assert "gradle-wrapper" in {c.name for c in sbom.components}  # it is still listed


def test_the_plugin_that_gradle_brings_itself_is_not_missing(tmp_path: Path) -> None:
    plugin = "org.gradle.kotlin.kotlin-dsl:org.gradle.kotlin.kotlin-dsl.gradle.plugin"
    _write(tmp_path, {"build.gradle.kts": f'dependencies {{\n implementation("{plugin}:$expectedKotlinDslPluginsVersion")\n implementation("g:a:1")\n implementation("g:b:$unknown")\n}}\n'})
    sbom, project = _sbom([]), ProjectFiles(tmp_path)

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_pom("g:a:1")) if "/g/a/1/" in str(request.url) else httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        details = complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=client, files=project, sources=PackageSources(project))
    assert details.unread == 1  # g:b, whose version is not known, and not the plugin
