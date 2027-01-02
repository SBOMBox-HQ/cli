"""Which modules of a Gradle or Maven build ship, and versions that are said somewhere else than beside the package.

Each case was found on a real project: see docs/competitive/release-check-0.1.6-2026-12-31.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .test_java_versions_and_parts import CENTRAL, MARK, _at, _modules, _web
from .test_java_without_lockfile import _dep, _found, _pom, _resolve
from .test_package_sources import _write


def _gradle(root: Path, scripts: dict[str, str], *, settings: str = "", central: dict[str, str] | None = None, **options: object) -> set[str]:
    """The packages listed for a build with these scripts, by the folder each is in."""
    include = "".join(f"include ':{name.replace('/', ':')}'\n" for name in scripts if name)
    _write(root, {"settings.gradle": include + settings, **{f"{n}/build.gradle".lstrip("/"): text for n, text in scripts.items()}})
    return set(_found(_resolve(root, central or {}, **options)[0]))


def _brings(name: str, *, publish: bool = False, more: str = "") -> str:
    plugins = "plugins { id 'java-library'\n id 'maven-publish' }\n" if publish else "plugins { id 'java-library' }\n"
    return f"{plugins}{more}dependencies {{ implementation 'g:{name}:1' }}"


# ------------------------------------------------------------------ modules that only test, measure, show or document


@pytest.mark.parametrize(
    "folder",
    ["tests", "integration-tests", "e2e-test", "test-suite-netty", "test-fixtures", "benchmarks", "app/jmh", "examples/server", "samples", "demo", "e2e", "fuzz", "itests"],
)
def test_a_gradle_module_that_only_tries_the_others_does_not_ship(tmp_path: Path, folder: str) -> None:
    assert _gradle(tmp_path, {"core": _brings("ships"), folder: _brings("tried")}) == {"g:ships:1"}


@pytest.mark.parametrize("folder", ["contest", "latest", "attest", "spring-test", "test-framework", "groovy-test-junit5", "testing", "docs", "exampled"])
def test_a_gradle_module_that_may_ship_is_kept(tmp_path: Path, folder: str) -> None:
    assert _gradle(tmp_path, {"core": _brings("ships"), folder: _brings("maybe")}) == {"g:ships:1", "g:maybe:1"}


def test_a_module_named_for_tests_ships_if_it_is_published_like_the_others(tmp_path: Path) -> None:
    scripts = {"core": _brings("ships", publish=True), "web": _brings("web", publish=True), "core-test": _brings("published", publish=True), "test-utils": _brings("internal")}
    assert _gradle(tmp_path, scripts) == {"g:ships:1", "g:web:1", "g:published:1"}


def test_who_publishes_can_be_said_elsewhere(tmp_path: Path) -> None:
    """Spring has a script for it, and one module that says it itself. That ``spring-test`` does not says nothing then."""
    scripts = {"core": _brings("ships"), "web": _brings("web"), "bom": _brings("bom", publish=True), "spring-test": _brings("published")}
    assert _gradle(tmp_path, scripts) == {"g:ships:1", "g:web:1", "g:bom:1", "g:published:1"}


def test_a_published_library_in_the_folder_of_tests_is_kept(tmp_path: Path) -> None:
    framework = "apply plugin: 'elasticsearch.publish'\ndependencies { implementation 'g:published:1' }"
    scripts = {"core": _brings("ships"), "test/framework": framework, "test/external": _brings("tried"), "examples/plugin": _brings("shown", publish=True)}
    assert _gradle(tmp_path, scripts) == {"g:ships:1", "g:published:1"}


def test_a_module_that_makes_the_manual_does_not_ship(tmp_path: Path) -> None:
    manual = "plugins { id 'org.antora' version '1.0.0' }\ndependencies { implementation 'g:quoted:1' }"
    assert _gradle(tmp_path, {"core": _brings("ships"), "framework-docs": manual}) == {"g:ships:1"}


def test_what_such_a_module_brings_counts_where_one_that_ships_needs_it(tmp_path: Path) -> None:
    core = "plugins { id 'java-library' }\ndependencies { implementation 'g:ships:1'\n implementation project(':test-fixtures') }"
    assert _gradle(tmp_path, {"core": core, "test-fixtures": _brings("needed")}) == {"g:ships:1", "g:needed:1"}


def test_such_modules_are_listed_when_asked_for_or_when_there_is_nothing_else(tmp_path: Path) -> None:
    root = _write(tmp_path / "a", {"settings.gradle": "include ':core', ':benchmarks'", "core/build.gradle": _brings("ships"), "benchmarks/build.gradle": _brings("tried")})
    assert set(_web(root, {})[0]) == {"g:ships:1"}
    assert set(_web(root, {}, include_tests=True)[0]) == {"g:ships:1", "g:tried:1"}
    assert _gradle(tmp_path / "b", {"": "", "samples": _brings("shown")}) == {"g:shown:1"}


def test_hives_itests_do_not_ship_from_a_maven_build(tmp_path: Path) -> None:
    root = _modules(tmp_path, core=_pom("x:core:1", _dep("g:ships:1")), itests=_pom("x:itests:1", _dep("g:tried:1")))
    assert set(_found(_resolve(root, {})[0])) == {"g:ships:1"}


# ------------------------------------------------------------------ configurations, and what is said for all modules


def test_a_configuration_for_fuzzing_does_not_ship(tmp_path: Path) -> None:
    script = "configurations { fuzzImplementation.extendsFrom testImplementation }\ndependencies { implementation 'g:ships:1'\n fuzzImplementation 'g:junit:1' }"
    assert _gradle(tmp_path, {"": script}) == {"g:ships:1"}


def test_what_the_top_script_says_of_the_modules_is_not_for_itself(tmp_path: Path) -> None:
    top = "plugins { id 'java' }\nsubprojects { dependencies { implementation 'g:for-modules:1' } }\ndependencies { implementation 'g:top:1' }"
    central = {"g:for-modules:1": _pom("g:for-modules:1", _dep("g:shared:2")), "g:top:1": _pom("g:top:1", _dep("g:shared:1"))}
    found = _gradle(tmp_path, {"": top, "app": _brings("app")}, central=central)
    assert found == {"g:for-modules:1", "g:top:1", "g:app:1", "g:shared:1", "g:shared:2"}  # each has its own version


def test_a_platform_for_all_modules_but_one_has_a_say_in_each(tmp_path: Path) -> None:
    """As Spring Framework has it, in a configuration of its own."""
    top = 'configure(allprojects - project(":platform")) {\n  dependencies { dependencyManagement(enforcedPlatform(dependencies.project(path: ":platform"))) }\n}'
    platform = "plugins { id 'java-platform' }\ndependencies { constraints { api 'g:log:2' } }"
    scripts = {"": top, "platform": platform, "web": "dependencies { implementation 'g:view:1' }"}
    central = {"g:view:1": _pom("g:view:1", _dep("g:log:1")), "g:log:1": _pom("g:log:1"), "g:log:2": _pom("g:log:2")}
    assert _gradle(tmp_path, scripts, central=central) == {"g:view:1", "g:log:2"}


def test_a_module_can_be_in_another_folder_than_its_name_says(tmp_path: Path) -> None:
    settings = "include ':api'\nproject(':api').projectDir = file('modules/the-api')\n"
    _write(tmp_path, {
        "settings.gradle": f"include ':web'\n{settings}", "web/build.gradle": "dependencies { implementation project(':api') }",
        "modules/the-api/build.gradle": "plugins { id 'java-library' }\ndependencies { api 'g:lib:1'\n testImplementation 'g:junit:1' }",
    })  # fmt: skip
    assert set(_found(_resolve(tmp_path, {})[0])) == {"g:lib:1"}


# ------------------------------------------------------------------ versions


FORCED = {"g:a:1": _pom("g:a:1", _dep("g:shared:1")), "g:b:1": _pom("g:b:1", _dep("g:shared:3"))}


@pytest.mark.parametrize("force", ["force 'g:shared:2'", "force('g:other:1', 'g:shared:2')", "force = ['g:shared:2']"])
def test_a_forced_version_is_used_whatever_is_asked_for(tmp_path: Path, force: str) -> None:
    script = f"configurations.all {{ resolutionStrategy {{ {force} }} }}\ndependencies {{ implementation 'g:a:1'\n implementation 'g:b:1' }}"
    assert _gradle(tmp_path, {"": script}, central=FORCED) == {"g:a:1", "g:b:1", "g:shared:2"}  # and g:other, which nobody needs, is not listed


def test_springs_bom_wins_over_a_forced_version(tmp_path: Path) -> None:
    script = (
        "plugins { id 'io.spring.dependency-management' version '1.1.0' }\n"
        "dependencyManagement { imports { mavenBom 'g:bom:1' } }\nconfigurations.all { resolutionStrategy { force 'g:shared:2' } }\n"
        "dependencies { implementation 'g:a:1' }"
    )
    central = FORCED | {"g:bom:1": _pom("g:bom:1", managed=_dep("g:shared:5"))}
    assert _gradle(tmp_path, {"": script}, central=central) == {"g:a:1", "g:shared:5"}


def test_kotlins_library_is_not_added_where_the_build_says_not_to(tmp_path: Path) -> None:
    script = "plugins { id 'org.jetbrains.kotlin.jvm' version '2.1.0' }\ndependencies { implementation 'g:a:1' }"
    for name, said, ships in (("a", "true", {"g:a:1", "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"}), ("b", "false", {"g:a:1"})):
        _write(tmp_path / name, {"gradle.properties": f"kotlin.stdlib.default.dependency={said}\n"})
        assert _gradle(tmp_path / name, {"": script}) == ships


def test_a_file_with_a_classifier_can_be_of_another_version_than_the_plain_one(tmp_path: Path) -> None:
    """Netty's native parts, of which Maven keeps one version for each."""
    root = _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:near:1"), _dep("g:netty:4.2"))})
    central = {"g:near:1": _pom("g:near:1", _dep("g:epoll:4.1", classifier="linux-x86_64")), "g:netty:4.2": _pom("g:netty:4.2", _dep("g:epoll:4.2"), _dep("g:tests:1", scope="test"))}
    assert set(_found(_resolve(root, central)[0])) == {"g:near:1", "g:netty:4.2", "g:epoll:4.1", "g:epoll:4.2"}


# ------------------------------------------------------------------ catalogs that are packages


CATALOG = '[versions]\nx = "7"\n[libraries]\nneeded = { module = "g:needed", version.ref = "x" }\nunused = { module = "g:unused", version.ref = "x" }\n'


def test_a_catalog_published_as_a_package_is_read(tmp_path: Path) -> None:
    settings = 'dependencyResolutionManagement { versionCatalogs { create("shared") { from("g:catalog:1") } } }'
    _write(tmp_path, {"settings.gradle": settings, "build.gradle": "dependencies { implementation shared.needed\n testImplementation shared.unused }"})
    found, asked, _ = _web(tmp_path, {_at(CENTRAL, "g:catalog:1", "toml"): CATALOG})
    assert set(found) == {"g:needed:7"} and _at(CENTRAL, "g:catalog:1", "toml") in asked


@pytest.mark.parametrize("answer", ["not = [toml", "", "[libraries]\nneeded = 3\n"])
def test_an_odd_catalog_changes_nothing(tmp_path: Path, answer: str) -> None:
    settings = 'dependencyResolutionManagement { versionCatalogs { create("shared") { from("g:catalog:1") } } }'
    _write(tmp_path, {"settings.gradle": settings, "build.gradle": "dependencies { implementation shared.needed\n implementation 'g:a:1' }"})
    assert set(_web(tmp_path, {_at(CENTRAL, "g:catalog:1", "toml"): answer})[0]) == {"g:a:1"}


def test_the_catalog_of_a_micronaut_bom_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle": 'micronautBuild { importMicronautCatalog("micronaut-data") }',
        "gradle/libs.versions.toml": '[libraries]\nmicronaut-data = { module = "io.micronaut.data:micronaut-data-bom", version = "1.2.3" }\n',
        "build.gradle": "dependencies { implementation mnData.needed\n testImplementation mnData.unused }",
    })  # fmt: skip
    assert set(_web(tmp_path, {_at(CENTRAL, "io.micronaut.data:micronaut-data-bom:1.2.3", "toml"): CATALOG})[0]) == {"g:needed:7"}


# ------------------------------------------------------------------ what a Kotlin package tells Gradle


def test_gradle_takes_the_higher_versions_that_a_kotlin_package_names_for_it(tmp_path: Path) -> None:
    runtime = {"org.gradle.usage": "java-runtime", "org.gradle.category": "library", "org.jetbrains.kotlin.platform.type": "jvm"}
    module = {"variants": [{
        "name": "runtime", "attributes": runtime,
        "dependencies": [{"group": "g", "module": "needed", "version": {"requires": "3"}}],
        "dependencyConstraints": [{"group": "g", "module": "shared", "version": {"requires": "2"}}, {"group": "g", "module": "nobodys", "version": {"requires": "2"}}],
    }]}  # fmt: skip
    kotlin = _dep("org.jetbrains.kotlin:kotlin-stdlib:2.1.0")
    files = {
        _at(CENTRAL, "g:lib:1"): _pom("g:lib:1", kotlin, _dep("g:needed:2"), _dep("g:tests:1", scope="test"), more=MARK),
        _at(CENTRAL, "g:lib:1", "module"): json.dumps(module),
        _at(CENTRAL, "g:old:1"): _pom("g:old:1", _dep("g:shared:1")),
    }
    script = {"build.gradle": "dependencies { implementation 'g:lib:1'\n implementation 'g:old:1' }"}
    stdlib = "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"
    assert set(_web(_write(tmp_path / "gradle", script), files)[0]) == {"g:lib:1", "g:old:1", "g:needed:3", "g:shared:2", stdlib}
    maven = {"pom.xml": _pom("x:app:1", _dep("g:lib:1"), _dep("g:old:1"))}
    assert set(_web(_write(tmp_path / "maven", maven), files)[0]) == {"g:lib:1", "g:old:1", "g:needed:2", "g:shared:1", stdlib}


def test_the_part_for_android_is_known_by_its_environment_too(tmp_path: Path) -> None:
    """AndroidX calls both parts ``jvm`` since Compose 1.9."""
    def variant(name: str, environment: str, part: str) -> dict[str, object]:
        attributes = {"org.gradle.usage": "java-runtime", "org.gradle.category": "library", "org.jetbrains.kotlin.platform.type": "jvm", "org.gradle.jvm.environment": environment}
        return {"name": name, "attributes": attributes, "available-at": {"group": "g", "module": part, "version": "1", "url": "../x"}}

    module = {"variants": [variant("jvm", "standard-jvm", "note-jvm"), variant("android", "android", "note-android")]}
    stdlib = _dep("org.jetbrains.kotlin:kotlin-stdlib:2.1.0")
    files = {_at(CENTRAL, "g:note:1"): _pom("g:note:1", stdlib, more=MARK), _at(CENTRAL, "g:note:1", "module"): json.dumps(module)}
    for name, plugin, part in (("app", "com.android.application", "g:note-android:1"), ("java", "java", "g:note-jvm:1")):
        root = _write(tmp_path / name, {"build.gradle": f"plugins {{ id '{plugin}' version '8.7.0' }}\ndependencies {{ implementation 'g:note:1' }}"})
        assert set(_web(root, files)[0]) == {"g:note:1", part, "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"}
        # The POM names the part for Java, as Maven knows no other.
        named = files | {_at(CENTRAL, "g:note:1"): _pom("g:note:1", stdlib, _dep("g:note-jvm:1"), more=MARK), _at(CENTRAL, "g:note-android:1"): _pom("g:note-android:1", stdlib, more=MARK)}
        assert set(_web(root, named)[0]) == {"g:note:1", part, "org.jetbrains.kotlin:kotlin-stdlib:2.1.0"}


# ------------------------------------------------------------------ repositories


def _repository(url: str) -> str:
    return f"<repositories><repository><id>theirs</id><url>{url}</url></repository></repositories>"


def test_a_public_repository_that_has_moved_is_followed_to_another_public_one(tmp_path: Path) -> None:
    import httpx
    from sbombox_core.generate.complete import complete_sbom
    from sbombox_core.generate.sources import PackageSources, ProjectFiles

    from .test_package_sources import _sbom

    old, new = "https://packages.atlassian.com/maven-external", "https://maven.artifacts.atlassian.com"
    for name, to, ships in (("a", new, {"c:jira:1", "g:needed:1"}), ("b", "https://nexus.acme.test/repo", {"c:jira:1"}), ("c", "/elsewhere", {"c:jira:1"})):
        root, asked = _write(tmp_path / name, {"pom.xml": _pom("x:app:1", _dep("c:jira:1"), more=_repository(old))}), []

        def answer(request: httpx.Request, to: str = to, asked: list[str] = asked) -> httpx.Response:
            url = str(request.url)
            asked.append(request.url.host)
            if url == _at(old, "c:jira:1"):
                return httpx.Response(301, headers={"Location": _at(to, "c:jira:1")})
            return httpx.Response(200, text=_pom("c:jira:1", _dep("g:needed:1"))) if url in (_at(new, "c:jira:1"), _at("https://nexus.acme.test/repo", "c:jira:1")) else httpx.Response(404)

        sbom, project = _sbom(["pkg:maven/g/a@1"]), ProjectFiles(root)
        with httpx.Client(transport=httpx.MockTransport(answer)) as client:
            complete_sbom(sbom, root, ["maven"], registry=True, client=client, files=project, sources=PackageSources(project))
        assert set(_found(sbom)) == ships and "nexus.acme.test" not in asked


def test_a_repository_whose_address_is_in_a_variable_can_be_named_as_a_mirror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from .test_package_sources import _asked

    package = ["pkg:maven/com.acme/secret@1.0.0"]
    root = _write(tmp_path / "a", {"pom.xml": _pom("x:app:1", _dep("com.acme:secret:1.0.0"), more=_repository("${env.MAVEN_MIRROR_URL}/releases"))})
    assert _asked(root, package) == (set(), {"MAVEN_MIRROR_URL": 1})
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "OTHER_URL")
    assert _asked(root, package)[0] == set()
    monkeypatch.setenv("SBOMBOX_PUBLIC_MIRRORS", "MAVEN_MIRROR_URL")
    assert _asked(root, package) == (set(package), {})
    # Known here, it is judged by its address.
    monkeypatch.setenv("MAVEN_MIRROR_URL", "https://nexus.acme.test")
    assert _asked(root, package) == (set(), {"nexus.acme.test": 1})
