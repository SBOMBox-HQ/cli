"""Builds that keep versions, repositories or dependencies in a place of their own."""

from __future__ import annotations

from pathlib import Path

import httpx
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_java_without_lockfile import _dep, _found, _pom, _repositories, _resolve
from .test_package_sources import _sbom, _write

SNAPSHOTS = "https://repository.apache.org/content/groups/snapshots"


def _libraries(root: Path, central: dict[str, str] | None = None) -> set[str]:
    sbom, _, _ = _resolve(root, central or {})
    return {f"{c.name}:{c.version}" for c in sbom.components if c.type.value == "library" and (c.purl or "").startswith("pkg:maven/")} - {"a:1"}


def _elsewhere(root: Path, answers: dict[str, str]) -> tuple[set[str], set[str]]:
    """What is found when only ``answers``, by address, are there; and every address asked."""
    asked: set[str] = set()

    def answer(request: httpx.Request) -> httpx.Response:
        asked.add(str(request.url))
        text = answers.get(str(request.url))
        return httpx.Response(200, text=text) if text else httpx.Response(404)

    sbom, files = _sbom([]), ProjectFiles(root)
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        complete_sbom(sbom, root, ["maven"], registry=True, client=client, files=files, sources=PackageSources(files, private=()))
    return set(_found(sbom)), asked


def test_modules_under_src_and_build_files_named_after_their_folder(tmp_path: Path) -> None:
    _write(tmp_path / "src", {
        "settings.gradle": 'include ":core"\nproject(":core").projectDir = file("src/core")',
        "src/core/build.gradle": 'dependencies {\n implementation "g:core:1"\n testImplementation "g:tester:1"\n}',
        "src/test/resources/sample/build.gradle": 'dependencies {\n implementation "g:sample:1"\n}',
    })  # fmt: skip
    assert _libraries(tmp_path / "src") == {"core:1"}
    _write(tmp_path / "named", {
        "settings.gradle": 'include "engine"\nrootProject.children.each { it.buildFileName = "${it.name}.gradle" }',
        "engine/engine.gradle": 'dependencies {\n api "g:engine:1"\n testImplementation "g:tester:1"\n}',
        "engine/other.gradle": 'dependencies {\n api "g:unused:1"\n}',
    })  # fmt: skip
    assert _libraries(tmp_path / "named") == {"engine:1"}


def test_versions_in_a_file_the_build_reads_itself(tmp_path: Path) -> None:
    _write(tmp_path, {
        "versions.properties": "jackson=2.17.0\njunit=5.10.0\n",
        "build.gradle": """
            String jackson = versionMap['jackson']
            String junit = versionMap['junit']
            dependencies {
                implementation "g:databind:$jackson"
                testImplementation "g:junit:$junit"
            }
        """,
    })  # fmt: skip
    assert _libraries(tmp_path) == {"databind:2.17.0"}


def test_a_function_of_the_builds_own_adds_the_version(tmp_path: Path) -> None:
    helper = 'fun DependencyConstraintHandlerScope.apiv(notation: String, versionProp: String = notation.substringAfterLast(":")) =\n    "api"(notation + ":" + versionProp.v)\n'  # noqa: E501
    _write(tmp_path, {
        "settings.gradle.kts": 'include("bom", "core")',
        "gradle.properties": "guava.version=33.0\nslf4j.version=2.0\n",
        "bom/build.gradle.kts": f"""
            plugins {{ `java-platform` }}
            {helper}
            dependencies {{ constraints {{
                apiv("g:guava")
                apiv("g:slf4j-api", "slf4j")
            }} }}
        """,
        "core/build.gradle.kts": """
            dependencies {
                api(platform(project(":bom")))
                implementation("g:guava")
                implementation("g:slf4j-api")
                testImplementation("g:tester:1")
            }
        """,
    })  # fmt: skip
    assert _libraries(tmp_path) == {"guava:33.0", "slf4j-api:2.0"}


def test_what_a_builds_own_plugins_add_to_every_module(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle.kts": 'includeBuild("build-logic")',
        "gradle/libs.versions.toml": """
            [libraries]
            desugar = { module = "com.android.tools:desugar_jdk_libs", version = "2.1.5" }
            compose-ui = { module = "g:compose-ui", version = "1.8" }
            tester = { module = "g:tester", version = "1" }
        """.replace("            ", ""),
        "build.gradle.kts": 'dependencies {\n implementation("g:own:1")\n}',
        "build-logic/build.gradle.kts": 'dependencies {\n implementation("g:of-the-build-itself:1")\n}',
        "build-logic/src/main/kotlin/Android.kt": """
            dependencies {
                coreLibraryDesugaring(libs.desugar)
                "implementation"(libs.findLibrary("compose-ui").get())
                "testImplementation"(libs.findLibrary("tester").get())
            }
        """,
        "build-logic/src/test/kotlin/Plugin.kt": 'dependencies {\n implementation("g:in-a-test:1")\n}',
    })  # fmt: skip
    assert _libraries(tmp_path) == {"own:1", "desugar_jdk_libs:2.1.5", "compose-ui:1.8"}


def test_what_a_distribution_is_put_together_from_ships(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle.kts": """
        dependencies {
            distLib("g:server:1")
            implementation(variantOf(libs.nothing) { classifier("x") })
            testImplementation("g:tester:1")
            checkstyle("g:style:1")
        }
    """})
    assert _libraries(tmp_path) == {"server:1"}


def test_ant_fills_its_templates_of_poms(tmp_path: Path) -> None:
    template = _pom("x:parent:1", managed=_dep("g:asm:@asm.version@") + _dep("g:junit:4"))
    parent = "<parent><groupId>x</groupId><artifactId>parent</artifactId><version>1</version><relativePath>parent-pom.xml</relativePath></parent>"
    _write(tmp_path, {
        "build.xml": '<project><property name="asm.major" value="9"/><property name="asm.version" value="${asm.major}.4"/></project>',
        ".build/parent-pom.xml": template,
        ".build/app-pom.xml": _pom("x:app:1", _dep("g:asm"), _dep("g:junit", scope="test"), more=parent),
    })  # fmt: skip
    assert _libraries(tmp_path) == {"asm:9.4"}


def test_a_snapshot_is_read_from_the_public_repository_that_has_it(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:next:2-SNAPSHOT"), _dep("g:t:1-SNAPSHOT", scope="test"), more=_repositories(SNAPSHOTS))})
    folder = f"{SNAPSHOTS}/g/next/2-SNAPSHOT"
    built = "<snapshotVersion><extension>pom</extension><value>2-20261229.024906-9</value></snapshotVersion>"
    found, asked = _elsewhere(tmp_path, {
        f"{folder}/maven-metadata.xml": f"<metadata><versioning><snapshotVersions>{built}</snapshotVersions></versioning></metadata>",
        f"{folder}/next-2-20261229.024906-9.pom": _pom("g:next:2-SNAPSHOT", _dep("g:brought:1")),
    })  # fmt: skip
    assert found == {"g:next:2-SNAPSHOT", "g:brought:1"}
    assert [a for a in asked if "repo1.maven.org" in a and "SNAPSHOT" in a] == []


def test_repositories_a_parent_names_are_asked_when_they_are_public(tmp_path: Path) -> None:
    parent = "<parent><groupId>g.above</groupId><artifactId>parent</artifactId><version>7</version></parent>"
    central = "https://repo1.maven.org/maven2/g/above/parent/7/parent-7.pom"
    for name, url, public in (("public", SNAPSHOTS, True), ("private", "https://nexus.acme.test/repo", False)):
        root = _write(tmp_path / name, {"pom.xml": _pom("x:app:1", _dep("g:rare:1"), more=parent)})
        found, asked = _elsewhere(root, {
            central: _pom("g.above:parent:7", more=_repositories(url)),
            f"{url}/g/rare/1/rare-1.pom": _pom("g:rare:1", _dep("g:brought:1")),
        })  # fmt: skip
        assert found == ({"g:rare:1", "g:brought:1"} if public else {"g:rare:1"})
        assert any(a.startswith(url) for a in asked) is public


def test_a_list_of_versions_can_import_hundreds_of_others(tmp_path: Path) -> None:
    names = [f"b{i}" for i in range(260)]
    managed = "".join(_dep(f"g:{n}:1", type="pom", scope="import") for n in names)
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:last"), managed=managed)})
    central = {f"g:{n}:1": _pom(f"g:{n}:1", managed=_dep(f"g:of-{n}:1")) for n in names}
    central["g:b259:1"] = _pom("g:b259:1", managed=_dep("g:last:9"))
    assert _libraries(tmp_path, central) == {"last:9"}


def test_scripts_that_several_modules_take_in(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle": 'include "app", "lib"',
        "common.gradle": 'dependencies {\n implementation "g:common:1"\n testImplementation "g:tester:1"\n}\napply from: "$rootDir/gradle/more.gradle"',
        "gradle/more.gradle": 'dependencies {\n runtimeOnly "g:more:1"\n}\napply from: "../common.gradle"',  # each other
        "gradle/unused.gradle": 'dependencies {\n runtimeOnly "g:unused:1"\n}',
        "app/build.gradle": 'def base = ".."\napply from: "$base/common.gradle"\ndependencies {\n api "g:app:1"\n}',
        "lib/build.gradle": 'apply from: rootProject.file("gradle/more.gradle")\napply from: "https://acme.test/x.gradle"\napply from: "../../outside.gradle"',
    })  # fmt: skip
    (tmp_path.parent / "outside.gradle").write_text('dependencies {\n api "g:outside:1"\n}')
    assert _libraries(tmp_path) == {"common:1", "more:1", "app:1"}


def test_configurations_of_a_builds_own_ship_when_one_that_ships_takes_them_in(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        configurations { micronaut; base; tools; docs }
        configurations.implementation.extendsFrom(micronaut)
        micronaut.extendsFrom base
        testImplementation.extendsFrom(tools)
        dependencies {
            micronaut "g:server:1"
            base "g:base:1"
            optional "g:optional:1"
            tools "g:tool:1"
            docs "g:docs:1"
        }
    """})
    sbom, _, _ = _resolve(tmp_path, {})
    assert _found(sbom) == {"g:server:1": "compile", "g:base:1": "compile", "g:optional:1": "provided"}


def test_kotlins_libraries_have_the_version_of_its_plugin(tmp_path: Path) -> None:
    _write(tmp_path, {
        "build.gradle": "plugins {\n id 'org.jetbrains.kotlin.plugin.serialization' version \"${kotlinVersion}\" apply false\n}",
        "gradle.properties": "kotlinVersion=2.4.21",
        "core/build.gradle": """
            apply plugin: "kotlin"
            dependencies {
                implementation("org.jetbrains.kotlin:kotlin-reflect")
                testImplementation("org.jetbrains.kotlin:kotlin-test")
            }
        """,
    })  # fmt: skip
    assert _libraries(tmp_path) == {"kotlin-reflect:2.4.21", "kotlin-stdlib:2.4.21"}


def test_a_package_that_is_only_a_list_of_others_is_followed(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:tools:1", type="pom"))})
    central = {"g:tools:1": _pom("g:tools:1", _dep("g:a-tool:1", type="pom", scope="runtime"), _dep("g:t:1", scope="test"))}
    assert _libraries(tmp_path, central) == {"tools:1", "a-tool:1"}


def test_a_plugin_of_the_builds_own_counts_for_the_modules_that_apply_it(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle.kts": 'includeBuild("tooling")\ninclude("bom", "core", "docs")',
        "tooling/jvm/src/main/kotlin/acme.java.gradle.kts": """
            plugins { id("java"); id("acme.logging") }
            dependencies {
                findProject(":bom")?.let {
                    api(platform(it))
                }
                testImplementation("g:tester:1")
            }
        """,
        "tooling/jvm/src/main/kotlin/acme/logging.gradle.kts": 'package acme\ndependencies {\n    runtimeOnly("g:logger:1")\n}',
        "tooling/jvm/src/main/kotlin/acme.platform.gradle.kts": 'plugins {\n    id("java-platform")\n}',
        "tooling/jvm/src/main/kotlin/acme.unused.gradle.kts": 'dependencies {\n    api("g:unused:1")\n}',
        "bom/build.gradle.kts": 'plugins {\n    id("acme.platform")\n}\ndependencies { constraints {\n    api("g:json:3.1")\n} }',
        "core/build.gradle.kts": 'plugins {\n    id("acme.java")\n}\ndependencies {\n    api("g:json")\n}',
    })  # fmt: skip
    assert _libraries(tmp_path) == {"json:3.1", "logger:1"}


def test_packages_declared_in_a_loop(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle": 'include "a", "b"',
        "a/build.gradle": """
            def modules = ["one", "two"]
            dependencies {
                ['bcprov', 'bcpkix'].each { implementation "org.bouncycastle:${it}-jdk18on:1.85" }
                modules.each { name ->
                    runtimeOnly("g:$name:2") { because 'loop' }
                    testImplementation("g:$name-tests:2")
                }
                for (x in modules) { api "g.more:$x:3" }
                compileOnly providers.provider { "g:given:4" }
            }
        """,
        "b/build.gradle.kts": 'dependencies {\n    listOf("json", "sql").forEach {\n        api("g:groovy-$it:5")\n    }\n}',
    })  # fmt: skip
    assert _libraries(tmp_path) == {
        "bcprov-jdk18on:1.85", "bcpkix-jdk18on:1.85", "one:2", "two:2", "one:3", "two:3", "given:4", "groovy-json:5", "groovy-sql:5",
    }  # fmt: skip


def test_modules_that_the_javafx_plugin_adds(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        plugins { id 'org.openjfx.javafxplugin' version '0.1.0' }
        javafx {
            version = "21.0.5"
            modules = [ 'javafx.controls', 'javafx.fxml' ]
        }
        dependencies { testImplementation "g:tester:1" }
    """})
    central = {"org.openjfx:javafx-controls:21.0.5": _pom("org.openjfx:javafx-controls:21.0.5", _dep("org.openjfx:javafx-graphics:21.0.5"))}
    assert _libraries(tmp_path, central) == {"javafx-controls:21.0.5", "javafx-fxml:21.0.5", "javafx-graphics:21.0.5"}


def test_what_the_antlr_plugin_is_given_ships(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": 'dependencies {\n antlr "g:antlr4:4.13"\n checkstyle "g:style:1"\n}'})
    assert _libraries(tmp_path) == {"antlr4:4.13"}


def test_poms_that_an_ant_build_fills_in_to_publish(tmp_path: Path) -> None:
    pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.server</groupId><artifactId>{}</artifactId><version>@DEPLOY@</version><dependencies>{}</dependencies></project>"
    own = "<dependency><groupId>org.server</groupId><artifactId>api</artifactId><version>@DEPLOY@</version></dependency>"
    _write(tmp_path, {
        "build.xml": "<project><property name='x' value='1'/></project>",
        "res/maven/api.pom": pom.format("api", ""),
        "res/maven/pages.pom": pom.format("pages", own + _dep("org.compiler:ecj:3.46") + _dep("g:tester:1", scope="test")),
        "modules/pool/pom.xml": pom.format("pool", _dep("g:queue:3")).replace("@DEPLOY@", "2.0"),
        "lib/other.pom": pom.format("other", _dep("g:stranger:1")).replace("@DEPLOY@", "2.0"),
    })  # fmt: skip
    assert _libraries(tmp_path) == {"ecj:3.46", "queue:3"}


def test_a_module_whose_version_is_given_on_the_command_line(tmp_path: Path) -> None:
    head = "<project><modelVersion>4.0.0</modelVersion>{}<artifactId>{}</artifactId>{}</project>"
    parent = "<parent><groupId>org.acme</groupId><artifactId>parent</artifactId><version>${release}</version></parent>"
    own = "<dependency><groupId>org.acme</groupId><artifactId>api</artifactId><version>${release}</version></dependency>"
    _write(tmp_path, {
        "pom.xml": head.format("<groupId>org.acme</groupId>", "parent", "<version>${release}</version><packaging>pom</packaging><modules><module>api</module><module>core</module></modules>"),
        "api/pom.xml": head.format(parent, "api", f"<dependencies>{_dep('g:one:1')}</dependencies>"),
        "core/pom.xml": head.format(parent, "core", f"<dependencies>{own}{_dep('g:two:2')}{_dep('g:tester:1', scope='test')}</dependencies>"),
    })  # fmt: skip
    assert _libraries(tmp_path) == {"one:1", "two:2"}
