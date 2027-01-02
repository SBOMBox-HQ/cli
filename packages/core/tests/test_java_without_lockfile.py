"""A pom.xml or build.gradle is followed to everything it brings, as Maven and Gradle would, without running them."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.cache import LookupCache
from sbombox_core.generate.complete import SOURCE_PROPERTY, CompletionDetails, complete_sbom
from sbombox_core.generate.java import SCOPE
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_package_sources import _sbom, _write


def _dep(coordinates: str, **more: str) -> str:
    group, name, *version = coordinates.split(":")
    fields = {"groupId": group, "artifactId": name, **({"version": version[0]} if version else {}), **more}
    return "<dependency>" + "".join(f"<{k}>{v}</{k}>" for k, v in fields.items()) + "</dependency>"


def _pom(coordinates: str, *dependencies: str, managed: str = "", more: str = "") -> str:
    group, name, version = coordinates.split(":")
    return (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        f"<groupId>{group}</groupId><artifactId>{name}</artifactId><version>{version}</version>{more}"
        f"<dependencyManagement><dependencies>{managed}</dependencies></dependencyManagement>"
        f"<dependencies>{''.join(dependencies)}</dependencies></project>"
    )


def _exclude(group: str, name: str) -> str:
    return f"<exclusion><groupId>{group}</groupId><artifactId>{name}</artifactId></exclusion>"


def _resolve(
    root: Path, central: dict[str, str], *, private: tuple[str, ...] = (), registry: bool = True, **options: Any
) -> tuple[Any, CompletionDetails, set[str]]:
    """The completed SBOM of ``root`` when Maven Central has ``central``, and which packages were asked for."""
    poms = {}
    for coordinates, text in central.items():
        group, name, version = coordinates.split(":")
        poms[f"/maven2/{group.replace('.', '/')}/{name}/{version}/{name}-{version}.pom"] = text
    published: dict[str, str] = {}
    for coordinates in central:
        group, name, version = coordinates.split(":")
        folder = f"/maven2/{group.replace('.', '/')}/{name}/maven-metadata.xml"
        published[folder] = published.get(folder, "") + f"<version>{version}</version>"
    for folder, versions in published.items():
        poms[folder] = f"<metadata><versioning><versions>{versions}</versions></versioning></metadata>"
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        text = poms.get(request.url.path) if request.url.host in ("repo1.maven.org", "repo.acme.test") else None
        return httpx.Response(200, text=text) if text else httpx.Response(404)

    sbom = _sbom(["pkg:maven/g/a@1"])
    files = ProjectFiles(root)
    sources = PackageSources(files, private=private)
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        details = complete_sbom(
            sbom, root, ["maven"], registry=registry, client=client, files=files, sources=sources, **options
        )
    assert len(asked) == len(set(asked))
    return sbom, details, set(asked)


def _found(sbom: Any) -> dict[str, str]:
    return {
        f"{c.group}:{c.name}:{c.version}": c.properties[SCOPE]
        for c in sbom.components
        if c.type.value == "library" and SCOPE in c.properties
    }


def test_maven_uses_the_nearest_version_and_the_projects_own_versions_win(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom(
        "acme:app:1", _dep("g:a:1"), _dep("g:b:1"), _dep("g:tests:1", scope="test"), _dep("g:servlet:1", scope="provided"),
        _dep("g:driver:1", scope="runtime"), managed=_dep("g:pinned:9"),
    )})  # fmt: skip
    sbom, details, asked = _resolve(tmp_path, {
        "g:a:1": _pom("g:a:1", _dep("g:deep:1"), _dep("g:pinned:1"), _dep("g:maybe:1", optional="true"),
                      _dep("g:junit:1", scope="test")),
        "g:b:1": _pom("g:b:1", _dep("g:c:1")),
        "g:c:1": _pom("g:c:1", _dep("g:deep:2"), _dep("g:only:1", scope="runtime")),
        "g:driver:1": _pom("g:driver:1", _dep("g:wire:1")),
    })  # fmt: skip
    assert _found(sbom) == {
        "g:a:1": "compile", "g:b:1": "compile", "g:c:1": "compile", "g:deep:1": "compile", "g:pinned:9": "compile",
        "g:only:1": "runtime", "g:driver:1": "runtime", "g:wire:1": "runtime", "g:servlet:1": "provided",
    }  # fmt: skip
    assert (details.resolved, details.unread) == (["Maven"], 0)
    scopes = {c.name: c.scope for c in sbom.components if c.type.value == "library"}
    assert (scopes["servlet"], scopes["a"]) == ("optional", "required")
    links = {d.ref: set(d.depends_on) for d in sbom.dependencies}
    assert links["pkg:maven/g/c@1"] == {"pkg:maven/g/deep@1", "pkg:maven/g/only@1"}
    assert links["root"] == {f"pkg:maven/g/{n}@1" for n in ("a", "b", "driver", "servlet")}
    assert not any("junit" in a or "maybe" in a for a in asked)


def test_maven_reads_parents_properties_boms_exclusions_and_moved_packages(tmp_path: Path) -> None:
    parent = "<parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent>"
    _write(tmp_path, {"pom.xml": f"""<project>{parent}<artifactId>app</artifactId>
        <properties><b.version>2</b.version></properties>
        <dependencies>{_dep("g:a", exclusions=_exclude("g", "unwanted"))}{_dep("g:b:${b.version}")}{_dep("g:old:1")}
        {_dep("g:self:${project.version}")}{_dep("g:nowhere:${unknown}")}</dependencies></project>"""})  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {
        "g:parent:1": _pom("g:parent:1", _dep("g:everyone:1"), more="<properties><b.version>1</b.version></properties>",
                           managed=_dep("g:bom:1", type="pom", scope="import")),
        "g:bom:1": _pom("g:bom:1", managed=_dep("g:a:5") + _dep("g:x:${xv}"), more="<properties><xv>7</xv></properties>"),
        "g:a:5": _pom("g:a:5", _dep("g:x:1"), _dep("g:unwanted:1")),
        "g:old:1": _pom("g:old:1", more="<distributionManagement><relocation><groupId>g.new</groupId></relocation>"
                                        "</distributionManagement>"),
    })  # fmt: skip
    assert set(_found(sbom)) == {
        "g:a:5", "g:b:2", "g:old:1", "g.new:old:1", "g:self:1", "g:everyone:1", "g:x:7",
    }  # fmt: skip
    assert details.unread == 1


def test_lists_of_versions_that_import_each_other_are_survived(tmp_path: Path) -> None:
    def bom(name: str, *imports: str) -> str:
        listed = "".join(_dep(f"org.ring:{i}:1", type="pom", scope="import") for i in imports)
        return _pom(f"org.ring:{name}:1", managed=listed + _dep(f"org.lib:{name}:2"))

    boms = {f"org.ring:{n}:1": bom(n, *i) for n, i in {"a": "b", "b": "c", "c": "a", "own": ["own"]}.items()}
    for number in range(12):  # read at the same time, each from another place in the circle
        first = ["a", "b", "c", "own"][number % 4]
        folder = tmp_path / f"m{number}"
        folder.mkdir()
        (folder / "pom.xml").write_text(
            _pom(f"org.app:m{number}:1", _dep(f"org.lib:{first}"), managed=_dep(f"org.ring:{first}:1", type="pom", scope="import"))
        )
    modules = "".join(f"<module>m{n}</module>" for n in range(12))
    root = _pom("org.app:root:1", more=f"<packaging>pom</packaging><modules>{modules}</modules>")
    (tmp_path / "pom.xml").write_text(root)
    found = _found(_resolve(tmp_path, {**boms, **{f"org.lib:{n}:2": _pom(f"org.lib:{n}:2") for n in ("a", "b", "c", "own")}})[0])
    assert found == {f"org.lib:{n}:2": "compile" for n in ("a", "b", "c", "own")}


def test_modules_are_joined_and_are_not_packages_themselves(tmp_path: Path) -> None:
    module = "<project><parent><groupId>acme</groupId><artifactId>all</artifactId><version>1</version></parent>"
    _write(tmp_path, {
        "pom.xml": _pom("acme:all:1", more="<packaging>pom</packaging><modules><module>lib</module><module>app</module>"
                                           "</modules>", managed=_dep("g:a:3")),
        "lib/pom.xml": f"{module}<artifactId>lib</artifactId><dependencies>{_dep('g:a')}</dependencies></project>",
        "app/pom.xml": f"{module}<artifactId>app</artifactId><dependencies>{_dep('acme:lib:1')}</dependencies></project>",
    })  # fmt: skip
    sbom, _, asked = _resolve(tmp_path, {"g:a:3": _pom("g:a:3")})
    assert _found(sbom) == {"g:a:3": "compile"}
    assert not any("acme" in a for a in asked)


def test_private_packages_are_listed_but_never_asked_for(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("com.acme:billing:1"), _dep("g:a:1"))})
    sbom, _, asked = _resolve(tmp_path, {"g:a:1": _pom("g:a:1")}, private=("com.acme:*",))
    assert set(_found(sbom)) == {"com.acme:billing:1", "g:a:1"}
    assert not any("acme" in a for a in asked)


CENTRAL = "https://repo1.maven.org/maven2/"


def _repositories(*urls: str) -> str:
    return "<repositories>" + "".join(f"<repository><url>{u}</url></repository>" for u in urls) + "</repositories>"


def test_a_private_repository_after_maven_central_does_not_hide_public_packages(tmp_path: Path) -> None:
    public = "https://repo.jenkins-ci.org/public"
    central = {"g:a:1": _pom("g:a:1", _dep("g:b:1"))}
    for number, order in enumerate(
        [(CENTRAL, "https://nexus.acme.test/", public), ("https://nexus.acme.test/", CENTRAL)]
    ):
        root = _write(tmp_path / str(number), {"pom.xml": _pom("x:app:1", _dep("g:a:1"), more=_repositories(*order))})
        sbom, _, asked = _resolve(root, central)
        if number:  # asked first, so anything may be private
            assert (set(_found(sbom)), asked) == ({"g:a:1"}, set())
        else:  # and what Maven Central does not have is not asked for elsewhere
            assert set(_found(sbom)) == {"g:a:1", "g:b:1"}
            assert not any(a.startswith("/public") for a in asked)


def test_another_public_repository_is_asked_for_what_maven_central_does_not_have(tmp_path: Path) -> None:
    more = _repositories("https://repo.jenkins-ci.org/public/")
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1"), more=more)})
    _, _, asked = _resolve(tmp_path, {})
    assert "/public/g/a/1/a-1.pom" in asked


def test_an_installed_copy_says_what_a_private_package_needs(tmp_path: Path) -> None:
    folder = ".m2/repository/com/acme/billing/1"
    _write(
        Path.home(),
        {f"{folder}/billing-1.pom": _pom("com.acme:billing:1", _dep("g:a:1")), f"{folder}/billing-1.jar": "x"},
    )
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("com.acme:billing:1"))})
    sbom, _, asked = _resolve(tmp_path, {}, private=("com.acme:*",))
    assert set(_found(sbom)) == {"com.acme:billing:1", "g:a:1"}
    assert not any("acme" in a for a in asked)
    billing = next(c for c in sbom.components if c.name == "billing")
    assert [(h.alg, h.content) for h in billing.hashes] == [("SHA-256", hashlib.sha256(b"x").hexdigest())]


def test_poms_are_kept_between_runs(tmp_path: Path) -> None:
    root = _write(tmp_path / "p", {"pom.xml": _pom("acme:app:1", _dep("g:a:1"))})
    cache = LookupCache(tmp_path / "cache")
    central = {"g:a:1": _pom("g:a:1", _dep("g:b:1"))}
    _resolve(root, central, cache=cache)
    sbom, _, _ = _resolve(root, {}, cache=cache)
    assert set(_found(sbom)) == {"g:a:1", "g:b:1"}


def test_what_the_build_tool_or_a_jar_said_is_kept(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a:1"))})
    nothing = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404)))
    links = {"pkg:maven/g/a@1": ["pkg:maven/g/z@1"]}
    sbom = _sbom(["pkg:maven/g/a@1", "pkg:maven/g/z@1"], links=links)
    complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=nothing)
    assert _found(sbom) == {}

    sbom = _sbom(
        ["pkg:maven/g/in-jar@4", "pkg:maven/g/named@2"], found_in={"pkg:maven/g/in-jar@4": "/libs/in-jar-4.jar"}
    )
    complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=nothing)
    assert {c.name for c in sbom.components if c.type.value == "library"} == {"in-jar", "a"}


def test_without_a_network_the_generators_list_is_kept(tmp_path: Path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:b:1"))})
    sbom = _sbom(["pkg:maven/g/a@1"])
    client = httpx.Client(transport=httpx.MockTransport(refuse))
    details = complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=client)
    assert "unreachable" in (details.registry_error or "")
    assert (details.resolved, [c.name for c in sbom.components if c.type.value == "library"]) == ([], ["a"])


def test_a_package_whose_version_is_unknown_stays_listed(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a"), _dep("g:b:1"))})
    sbom, details, _ = _resolve(tmp_path, {})
    assert {c.name for c in sbom.components if c.type.value == "library"} == {"a", "b"}
    assert details.unread == 1


def test_a_dependencys_own_exclusions_add_to_the_managed_ones(tmp_path: Path) -> None:
    """As in Maven's own tree of Dropwizard, where Liquibase leaves out more than the managed entry does."""
    managed = _dep("g:a:1", exclusions=_exclude("g", "x"))
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a", exclusions=_exclude("g", "y")), managed=managed)})
    sbom, _, _ = _resolve(tmp_path, {"g:a:1": _pom("g:a:1", _dep("g:x:1"), _dep("g:y:1"))})
    assert set(_found(sbom)) == {"g:a:1"}


def test_a_platforms_versions_reach_indirect_packages_and_other_modules(tmp_path: Path) -> None:
    _write(tmp_path, {
        "build.gradle": "dependencies { implementation project(':api') }",
        "api/build.gradle": "dependencies { api platform('g:bom:1'); api platform(project(':versions'))\n api 'g:a:1' }",
        "versions/build.gradle": "dependencies { constraints { api 'g:other:3' } }",
    })  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {
        "g:bom:1": _pom("g:bom:1", managed=_dep("g:deep:2") + _dep("g:unused:1")),
        "g:a:1": _pom("g:a:1", _dep("g:deep:1"), _dep("g:other:1")),
    })  # fmt: skip
    assert set(_found(sbom)) == {"g:a:1", "g:deep:2", "g:other:3"}


def test_nothing_is_resolved_offline(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:b:1"))})
    sbom, details, asked = _resolve(tmp_path, {}, registry=False)
    assert (details.resolved, asked, [c.name for c in sbom.components if c.type.value == "library"]) == (
        [],
        set(),
        ["a"],
    )


CATALOG = """
[versions]
aa = "1"
bb = { strictly = "2" }
[libraries]
a-core = { module = "g:a", version.ref = "aa" }
b = { group = "g", name = "b", version.ref = "bb" }
bom = "g:bom:1"
[bundles]
both = ["a-core", "b"]
"""


def test_gradle_uses_the_highest_version_and_reads_the_usual_ways_of_declaring(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle.kts": 'include(":lib")',
        "gradle/libs.versions.toml": CATALOG,
        "gradle.properties": "cVersion=3\n",
        "build.gradle.kts": """
            // implementation("g:comment:1")
            val dVersion = "4"
            dependencies {
                implementation(libs.bundles.both)
                implementation(project(":lib"))
                implementation("g:c:$cVersion") { exclude(group = "g", module = "unwanted") }
                runtimeOnly("g:d:${dVersion}")
                implementation(platform(libs.bom))
                implementation("g:governed")
                compileOnly("g:annotations:1")
                testImplementation("g:junit:1")
                implementation("g:computed:${figureItOut()}")
            }
            tasks.jar { exclude("**/generated/**") }
        """,
        "lib/build.gradle": """
            ext { versions = [e: '5'] }
            dependencies {
                api group: 'g', name: 'e', version: versions.e
                api "g:e:$versions.e"
                compileOnly 'g:lib-only:1'
            }
        """,
    })  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {
        "g:a:1": _pom("g:a:1", _dep("g:shared:1.9")),
        "g:b:2": _pom("g:b:2", _dep("g:shared:1.10")),
        "g:c:3": _pom("g:c:3", _dep("g:unwanted:1"), _dep("g:shared:1.10-rc1")),
        "g:bom:1": _pom("g:bom:1", managed=_dep("g:governed:6")),
        "g:shared:1.10": _pom("g:shared:1.10", _dep("g:new:1")),
        "g:shared:1.9": _pom("g:shared:1.9", _dep("g:gone:1")),
    })  # fmt: skip
    assert _found(sbom) == {
        "g:a:1": "compile", "g:b:2": "compile", "g:c:3": "compile", "g:d:4": "runtime", "g:e:5": "compile",
        "g:governed:6": "compile", "g:shared:1.10": "compile", "g:new:1": "compile", "g:annotations:1": "provided",
        "g:lib-only:1": "provided",
    }  # fmt: skip
    assert details.resolved == ["Gradle"]
    assert details.unread == 1


def test_spring_boots_versions_apply_and_can_be_overridden(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        plugins {
            id 'org.springframework.boot' version '4.0.0'
            id 'io.spring.dependency-management' version '1.1.7'
        }
        ext['jackson.version'] = '9'
        dependencies { implementation 'org.springframework.boot:web' }
    """})  # fmt: skip
    boot = "org.springframework.boot"
    managed = _dep(f"{boot}:web:4.0.0") + _dep("j:jackson:${jackson.version}") + _dep("g:log:2")
    sbom, _, _ = _resolve(tmp_path, {
        f"{boot}:spring-boot-dependencies:4.0.0": _pom(f"{boot}:spring-boot-dependencies:4.0.0", managed=managed,
                                                       more="<properties><jackson.version>8</jackson.version></properties>"),
        f"{boot}:web:4.0.0": _pom(f"{boot}:web:4.0.0", _dep("j:jackson:8"), _dep("g:log:3")),
    })  # fmt: skip
    assert set(_found(sbom)) == {f"{boot}:web:4.0.0", "j:jackson:9", "g:log:2"}


def test_modules_set_up_from_the_root_script_are_read(tmp_path: Path) -> None:
    _write(tmp_path, {
        "gradle/dependencies.gradle": """
            ext { versions = [:]; libs = [:] }
            def base = "2"
            versions["core"] = base
            libs += [ core: "g:core:$versions.core" ]
        """,
        "build.gradle": """
            project(':server') {
                configurations { implementation.exclude module: 'jms' }
                def logging = [ libs.core, "g:log:1" ]
                dependencies { implementation logging
                    implementation project(':client') }
            }
            project(':client') { dependencies { implementation "g:wire:1" } }
        """,
    })  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {"g:log:1": _pom("g:log:1", _dep("g:jms:1"))})
    assert (set(_found(sbom)), details.unread) == ({"g:core:2", "g:log:1", "g:wire:1"}, 0)


def test_a_gradle_lockfile_is_believed_over_the_build_script(tmp_path: Path) -> None:
    _write(tmp_path, {
        "build.gradle": "dependencies { implementation 'g:a:1' }",
        "gradle.lockfile": "g:a:2=runtimeClasspath\nempty=\n",
    })  # fmt: skip
    _, details, _ = _resolve(tmp_path, {})
    assert details.resolved == []


@pytest.mark.parametrize(
    "text",
    [
        "<project><dependencies>",
        '<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]><project><groupId>g</groupId><artifactId>&x;</artifactId></project>',
        _pom("g:app:1", more="<parent><groupId>g</groupId><artifactId>app</artifactId><version>1</version></parent>"),
        _pom("g:app:${v}", more="<properties><v>${w}</v><w>${v}</w></properties>"),
        _pom("g:app:1", more="<modules><module>.</module><module>../../..</module></modules>"),
    ],
)
def test_broken_or_hostile_files_are_survived(tmp_path: Path, text: str) -> None:
    root = _write(tmp_path / "deep" / "er", {"pom.xml": text})
    sbom, _, _ = _resolve(root, {})
    assert "passwd" not in "".join(c.name for c in sbom.components)
    assert not any("root:" in (c.name or "") for c in sbom.components)


def test_packages_say_which_file_they_were_resolved_from(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a:1"))})
    sbom, _, _ = _resolve(tmp_path, {})
    assert [c.properties[SOURCE_PROPERTY] for c in sbom.components if c.name == "a"] == ["pom.xml"]


def test_one_gradle_configuration_can_take_several_packages(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        def v = "3"
        dependencies {
            if (speed) { implementation fileTree(dir: libs, include: '*.jar') } else {
                implementation "g:a:1",
                        'g:b:2',
                        "g:c:${v}"
                runtimeOnly("g:d:4", "g:e:5")
            }
            implementation("g:f:6") { exclude group: "g", module: "x" }
            testImplementation "g:t:1", "g:u:1"
        }
    """})  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {"g:f:6": _pom("g:f:6", _dep("g:x:1"))})
    assert _found(sbom) == {
        "g:a:1": "compile", "g:b:2": "compile", "g:c:3": "compile", "g:d:4": "runtime", "g:e:5": "runtime",
        "g:f:6": "compile",
    }  # fmt: skip


def test_source_sets_and_suites_of_tests_do_not_ship(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle.kts": """
        kotlin {
            sourceSets {
                commonMain.dependencies { implementation("g:a:1") }
                val jvmMain by getting { dependencies { api("g:b:1") } }
                commonTest.dependencies {
                    implementation("g:mock:1")
                }
                val jvmTest by getting { dependencies { implementation("g:t:1") } }
                named("iosTest") { dependencies { runtimeOnly("g:u:1") } }
                val latest by getting { dependencies { implementation("g:c:1") } }
            }
        }
        testing { suites { register<JvmTestSuite>("slow") { dependencies { implementation("g:v:1") } } } }
        dependencies { implementation("g:d:1") }
    """})  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {})
    assert set(_found(sbom)) == {"g:a:1", "g:b:1", "g:c:1", "g:d:1"}


def test_builds_in_subfolders_are_resolved_each_on_its_own(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": "{}",
        "backend/pom.xml": _pom("acme:app:1", _dep("g:a:1"), more="<modules><module>core</module></modules>"),
        "backend/core/pom.xml": _pom("acme:core:1", _dep("g:core:1")),
        "backend/src/main/resources/pom.xml": _pom("acme:template:1", _dep("g:template:1")),
        "worker/settings.gradle": "", "worker/build.gradle": 'dependencies { implementation "g:a:2", "g:b:1" }',
        "locked/build.gradle": 'dependencies { implementation "g:locked:1" }',
        "locked/gradle.lockfile": "g:locked:1=runtimeClasspath\n",
        "examples/demo/pom.xml": _pom("acme:demo:1", _dep("g:demo:1")),
        "test-runner/build.gradle": 'dependencies { implementation "g:runner:1" }',
    })  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {"g:a:1": _pom("g:a:1", _dep("g:b:1")), "g:a:2": _pom("g:a:2")})
    assert set(_found(sbom)) == {"g:a:1", "g:b:1", "g:core:1", "g:a:2"}
    assert details.resolved == ["Maven", "Gradle"]
    purls = [c.purl for c in sbom.components]
    assert len(purls) == len(set(purls))
    sources = {c.name: c.properties[SOURCE_PROPERTY] for c in sbom.components if SCOPE in c.properties}
    assert sources["core"] == "backend/pom.xml"


def test_packages_of_a_build_that_was_not_resolved_are_kept(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {"app/pom.xml": _pom("acme:app:1", _dep("g:b:1")), "examples/pom.xml": _pom("acme:x:1", _dep("g:x:1"))},
    )
    sbom = _sbom(
        ["pkg:maven/g/b@0", "pkg:maven/g/x@1"],
        found_in={"pkg:maven/g/b@0": "/app/pom.xml", "pkg:maven/g/x@1": "/examples/pom.xml"},
    )
    nothing = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404)))
    complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=nothing)
    assert sorted(f"{c.name}:{c.version}" for c in sbom.components if c.type.value == "library") == ["b:1", "x:1"]


@pytest.mark.parametrize(
    ("url", "public"),
    [
        ("https://maven-central.storage-download.googleapis.com/maven2/", True),
        ("$rootDir/../node_modules/react-native/android", True),
        ("$rootDir/libs", False),
        ("https://repo.acme.test/node_modules/", False),
    ],
)
def test_copies_of_public_packages_do_not_make_the_rest_private(tmp_path: Path, url: str, public: bool) -> None:
    _write(tmp_path, {"android/build.gradle": f"""
        allprojects {{ repositories {{ maven {{ url "{url}" }}
            mavenCentral() }} }}
        dependencies {{ implementation "g:a:1" }}
    """})  # fmt: skip
    withheld = PackageSources(ProjectFiles(tmp_path), private=()).withheld("maven", "g", "a", "1")
    assert (withheld is None) == public


def test_maven_takes_the_newest_version_in_a_range(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a:1"), _dep("g:own:[1,2)"), _dep("g:none:[7,8)"))})
    sbom, details, _ = _resolve(tmp_path, {
        "g:a:1": _pom("g:a:1", _dep("g:b:[3.0,4.0)")),
        "g:b:2.9": "", "g:b:3.0": "", "g:b:3.10": _pom("g:b:3.10", _dep("g:c:1")), "g:b:3.9": "", "g:b:4.0": "",
        "g:own:1.5": _pom("g:own:1.5"), "g:own:2": "", "g:none:1": "",
    })  # fmt: skip
    assert _found(sbom) == {"g:a:1": "compile", "g:b:3.10": "compile", "g:c:1": "compile", "g:own:1.5": "compile"}
    assert details.unread == 1


def test_in_maven_a_range_further_away_overrules_the_nearest_version(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:b:1"), _dep("g:a:1"))})
    sbom, _, _ = _resolve(tmp_path, {
        "g:a:1": _pom("g:a:1", _dep("g:b:[2,3)"), _dep("g:d:1")), "g:d:1": _pom("g:d:1", _dep("g:b:2.1")),
        "g:b:1": _pom("g:b:1", _dep("g:only-of-the-old:1")), "g:b:2.1": _pom("g:b:2.1"), "g:b:2.2": _pom("g:b:2.2"),
    })  # fmt: skip
    assert set(_found(sbom)) == {"g:a:1", "g:b:2.2", "g:d:1"}


def test_gradle_keeps_a_version_that_is_in_the_range_or_above(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        dependencies {
            implementation "g:a:1", "g:in:1.5", "g:above:3", "g:below:0.5"
            implementation "g:plus:1.+"
            implementation "g:strict:[1.0, 2.0[!!1.2"
            implementation "g:latest:latest.release"
        }
    """})  # fmt: skip
    versions = ("0.5", "1.0", "1.2", "1.5", "1.9", "2.0-rc1", "2.0", "3")
    sbom, _, _ = _resolve(tmp_path, {
        "g:a:1": _pom("g:a:1", *(_dep(f"g:{n}:[1.0,2.0)") for n in ("in", "above", "below"))),
        **{f"g:{n}:{v}": _pom(f"g:{n}:{v}") for n in ("in", "above", "below", "plus", "latest") for v in versions},
    })  # fmt: skip
    assert set(_found(sbom)) == {
        "g:a:1",
        "g:in:1.5",
        "g:above:3",
        "g:below:1.9",
        "g:plus:1.9",
        "g:strict:1.2",
        "g:latest:3",
    }


def test_a_private_package_asked_for_as_a_range_is_not_looked_up(tmp_path: Path) -> None:
    _write(tmp_path, {
        "pom.xml": _pom("acme:app:1", _dep("acme:secret:[1,2)"), _dep("acme:core:[1,2)"), _dep("g:a:1")),
        "other/pom.xml": _pom("acme:core:1.5"),
    })  # fmt: skip
    _, details, asked = _resolve(tmp_path, {}, private=("acme:secret",))
    assert not any("acme" in path for path in asked)
    assert details.unread == 2


def test_gradle_uses_the_highest_version_of_several_boms(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        dependencies {
            implementation platform("g:first:1")
            implementation platform("g:second:1")
            implementation "g:a"
        }
    """})  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {
        "g:first:1": _pom("g:first:1", managed=_dep("g:a:1.9")), "g:second:1": _pom("g:second:1", managed=_dep("g:a:1.10")),
    })  # fmt: skip
    assert set(_found(sbom)) == {"g:a:1.10"}


@pytest.mark.parametrize("tool", ["gradle", "maven"])
def test_jacksons_modules_have_one_version_in_gradle(tmp_path: Path, tool: str) -> None:
    core, extra = "com.fasterxml.jackson.core:core", "com.fasterxml.jackson.dataformat:yaml"
    _write(tmp_path, {"build.gradle": f'dependencies {{ implementation "{core}:2.23.1", "g:a:1" }}'} if tool == "gradle"
           else {"pom.xml": _pom("acme:app:1", _dep(f"{core}:2.23.1"), _dep("g:a:1"))})  # fmt: skip
    central = {"g:a:1": _pom("g:a:1", _dep(f"{extra}:2.18.3"))}
    for version in ("2.18.3", "2.23.1"):
        bom = f"com.fasterxml.jackson:jackson-bom:{version}"
        parent = "<parent><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId>" \
                 f"<version>{version}</version></parent>"  # fmt: skip
        central[bom] = _pom(bom, managed=_dep(f"{core}:{version}") + _dep(f"{extra}:{version}"))
        for module in (core, extra):
            central[f"{module}:{version}"] = _pom(f"{module}:{version}", more=parent)
    sbom, _, _ = _resolve(tmp_path, central)
    assert f"{extra}:{'2.23.1' if tool == 'gradle' else '2.18.3'}" in _found(sbom)


REACT_APP = """
    def jscFlavor = 'io.github.react-native-community:jsc-android:2026004.+'
    dependencies {
        implementation("com.facebook.react:react-android")
        if (hermesEnabled.toBoolean()) {
            implementation("com.facebook.react:hermes-android")
        } else {
            implementation jscFlavor
        }
        implementation "g:library:1"
    }
"""


@pytest.mark.parametrize(
    ("npm", "properties", "expected"),
    [
        ({"react-native": "0.83.9", "hermes-compiler": "0.14.1"}, "hermesEnabled=true",
         {"com.facebook.react:react-android:0.83.9", "com.facebook.hermes:hermes-android:0.14.1"}),
        ({"react-native": "0.76.0"}, "hermesEnabled=true",
         {"com.facebook.react:react-android:0.76.0", "com.facebook.react:hermes-android:0.76.0"}),
        ({"react-native": "0.82.0", "hermes-compiler": "0.0.0"}, "",
         {"com.facebook.react:react-android:0.82.0", "com.facebook.react:hermes-android:0.82.0"}),
        ({"react-native": "0.83.9", "hermes-compiler": "0.14.1"}, "hermesV1Enabled=true",
         {"com.facebook.react:react-android:0.83.9"}),
        ({"react-native": "0.76.0"}, "hermesEnabled=false",
         {"com.facebook.react:react-android:0.76.0", "io.github.react-native-community:jsc-android:2026004.1.0"}),
        ({}, "hermesEnabled=true", set()),
    ],
)  # fmt: skip
def test_react_natives_android_packages_follow_the_npm_package(
    tmp_path: Path, npm: dict[str, str], properties: str, expected: set[str]
) -> None:
    packages = {f"node_modules/{n}": {"version": v} for n, v in npm.items()}
    _write(tmp_path, {
        "package.json": "{}", "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, **packages}}),
        "android/settings.gradle": "include ':app'", "android/gradle.properties": properties,
        "android/app/build.gradle": REACT_APP,
    })  # fmt: skip
    sbom, _, _ = _resolve(tmp_path, {
        "g:library:1": _pom("g:library:1", _dep("com.facebook.react:react-native:+")),
        "com.facebook.react:react-native:0.71.0-rc.0": "",
        "io.github.react-native-community:jsc-android:2026004.1.0": "",
    })  # fmt: skip
    assert set(_found(sbom)) == {"g:library:1", *expected}


def test_what_android_adds_for_older_phones_ships(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": """
        dependencies {
            implementation "g:a:1"
            coreLibraryDesugaring "com.android.tools:desugar_jdk_libs:2.1.5"
            androidTestImplementation "g:tester:1"
        }
    """})
    sbom, _, _ = _resolve(tmp_path, {})
    assert {c.name for c in sbom.components if c.type.value == "library"} == {"a", "desugar_jdk_libs"}


GUAVA, OURS = ("com.google.guava", "guava", "33.0.0-jre"), ("com.acme", "billing", "1.0")


def _asks(root: Path) -> tuple[bool, bool]:
    """Whether Guava, and whether a package of the company's own, may be looked up."""
    sources = PackageSources(ProjectFiles(root), private=())
    return tuple(sources.withheld("maven", *package) is None for package in (GUAVA, OURS))  # type: ignore[return-value]


def test_what_everyone_knows_is_looked_up_next_to_a_private_repository(tmp_path: Path) -> None:
    private = "https://nexus.acme.test/repo"
    pom = _write(tmp_path / "pom", {"pom.xml": _pom("x:app:1", more=_repositories(private))})
    assert _asks(pom) == (True, False)
    sources = PackageSources(ProjectFiles(pom), private=())
    assert sources.withheld("maven", "com.google.guava", "guava", "33.0.0-acme-2")  # says who patched it
    assert sources.withheld("maven", "com.google.guava", "guava-of-ours", "33.0.0")
    gradle = 'repositories {{\n maven {{ url "{}" }}\n {} }}\n'
    assert _asks(_write(tmp_path / "gradle", {"build.gradle": gradle.format(private, "mavenCentral()")})) == (True, False)


def test_what_a_public_pom_names_is_public_too(tmp_path: Path) -> None:
    """A name that Maven Central itself hands out is no secret, but a version of our own of it can be."""
    parent = "<parent><groupId>g.above</groupId><artifactId>parent</artifactId><version>7</version></parent>"
    central = {
        "com.google.guava:guava:33.0.0-jre": _pom("com.google.guava:guava:33.0.0-jre", _dep("g:brought:1"), _dep("g:patched:1"), more=parent),
        "g.above:parent:7": _pom("g.above:parent:7", _dep("g:inherited:1"), managed=_dep("g:managed:v1-of-them")),
        **{f"g:{n}:{v}": _pom(f"g:{n}:{v}") for n, v in (
            ("brought", "1"), ("inherited", "1"), ("managed", "v1-of-them"), ("patched", "1-acme"), ("other", "1"))},
    }  # fmt: skip
    root = _write(tmp_path, {"pom.xml": _pom(
        "x:app:1", _dep("com.google.guava:guava:33.0.0-jre"), _dep("g:brought:1"), _dep("g:managed:v1-of-them"), _dep("com.acme:billing:1.0"),
        managed=_dep("g:patched:1-acme"), more=_repositories("https://nexus.acme.test/repo"),
    )})  # fmt: skip
    sbom, _, asked = _resolve(root, central)
    asked_for = {a.rsplit("/", 1)[1].removesuffix(".pom") for a in asked if a.endswith(".pom")}
    assert asked_for == {"guava-33.0.0-jre", "parent-7", "brought-1", "inherited-1", "managed-v1-of-them"}
    assert {"brought", "inherited", "managed", "patched", "billing"} <= {c.name for c in sbom.components}


def test_modules_of_tests_do_not_ship(tmp_path: Path) -> None:
    modules = "<modules><module>core</module><module>benchmarks</module><module>integration-tests</module><module>test-framework</module></modules>"
    _write(tmp_path, {
        "pom.xml": _pom("x:all:1", more=f"<packaging>pom</packaging>{modules}"),
        "core/pom.xml": _pom("x:core:1", _dep("g:a:1")),
        "benchmarks/pom.xml": _pom("x:benchmarks:1", _dep("g:jmh:1"), _dep("x:core:1")),
        "integration-tests/pom.xml": _pom("x:tests:1", _dep("g:tester:1")),
        "test-framework/pom.xml": _pom("x:framework:1", _dep("g:published:1")),
    })  # fmt: skip
    assert set(_found(_resolve(tmp_path, {})[0])) == {"g:a:1", "g:published:1"}


def test_a_build_that_never_asks_maven_central_tells_it_nothing(tmp_path: Path) -> None:
    private = "https://nexus.acme.test/repo"
    instead = f"<repositories><repository><id>central</id><url>{private}</url></repository></repositories>"
    assert _asks(_write(tmp_path / "pom", {"pom.xml": _pom("x:app:1", more=instead)})) == (False, False)
    only = f'repositories {{ maven {{ url "{private}" }} }}\n'
    assert _asks(_write(tmp_path / "gradle", {"build.gradle": only})) == (False, False)
    _write(Path.home(), {".m2/settings.xml": f"<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>{private}</url></mirror></mirrors></settings>"})  # noqa: E501
    assert _asks(_write(tmp_path / "mirror", {"pom.xml": _pom("x:app:1")})) == (False, False)


def test_a_repositorys_address_can_be_in_a_property(tmp_path: Path) -> None:
    def parent(url: str) -> str:
        return _pom("x:parent:1", more=f"<properties><their.repo>{url}</their.repo></properties>")

    child = _pom("x:app:1", more="<parent><groupId>x</groupId><artifactId>parent</artifactId><version>1</version></parent>"
                 + _repositories("${their.repo}/public"))  # fmt: skip
    for name, url, public in (("a", "https://repo.jenkins-ci.org", True), ("b", "https://nexus.acme.test", False)):
        root = _write(tmp_path / name, {"pom.xml": parent(url), "app/pom.xml": child})
        assert _asks(root) == (True, public)
    of_an_example = _pom("x:app:1", more=_repositories("https://repo.example.com/maven2"))
    assert _asks(_write(tmp_path / "c", {"pom.xml": of_an_example})) == (True, True)
    unknown = _pom("x:app:1", more=_repositories("${nobody.says}"))
    assert _asks(_write(tmp_path / "d", {"pom.xml": unknown})) == (True, False)


def test_a_project_with_thousands_of_build_files_is_read_whole(tmp_path: Path) -> None:
    root = _write(tmp_path, {f"m{n}/pom.xml": "" for n in range(2100)} | {"pom.xml": _pom("x:app:1")})
    assert _asks(root) == (True, True)


OKHTTP = """
[versions]
okhttp = "4.9.2"
[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
junit = { module = "junit:junit", version = "4.13.2" }
"""


def test_a_catalog_named_in_the_settings_is_read(tmp_path: Path) -> None:
    build = "dependencies { implementation(libs.okhttp)\n testImplementation(libs.junit) }"
    _write(tmp_path, {
        "settings.gradle.kts": 'dependencyResolutionManagement { versionCatalogs { create("libs") '
                               '{ from(files("packages/core/gradle/libs.versions.toml")) } } }\ninclude(":app")',
        "packages/core/gradle/libs.versions.toml": OKHTTP,
        "app/build.gradle.kts": build,
    })  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {})
    assert (set(_found(sbom)), details.unread) == ({"com.squareup.okhttp3:okhttp:4.9.2"}, 0)


def test_a_catalog_written_out_in_the_settings_is_read(tmp_path: Path) -> None:
    _write(tmp_path, {
        "settings.gradle": """
            dependencyResolutionManagement { versionCatalogs { libs {
                version('okhttp', '4.9.2')
                library('okhttp', 'com.squareup.okhttp3', 'okhttp').versionRef('okhttp')
                library('gson', 'com.google.code.gson:gson:2.10')
                library('junit', 'junit:junit:4.13.2')
                bundle('net', ['okhttp', 'gson'])
            } } }
        """,
        "build.gradle": "dependencies { implementation libs.bundles.net\n testImplementation libs.junit }",
    })  # fmt: skip
    sbom, details, _ = _resolve(tmp_path, {})
    assert set(_found(sbom)) == {"com.squareup.okhttp3:okhttp:4.9.2", "com.google.code.gson:gson:2.10"}
    assert details.unread == 0


def test_what_a_missing_catalog_would_say_is_counted(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": "dependencies { implementation libs.okhttp }"})
    _, details, _ = _resolve(tmp_path, {})
    assert details.unread == 1


def test_profiles_maven_uses_when_nobody_asks_for_one(tmp_path: Path) -> None:
    def profile(activation: str, name: str) -> str:
        return f"<profile><activation>{activation}</activation><dependencies>{_dep(f'g:{name}:1')}</dependencies></profile>"

    unless_told = profile("<property><name>!skip</name></property>", "unless-told")
    if_told = profile("<property><name>native</name></property>", "if-told")
    new_java, old_java = profile("<jdk>[9,)</jdk>", "new-java"), profile("<jdk>1.8</jdk>", "old-java")
    windows = profile("<os><family>windows</family></os>", "windows")
    usual = profile("<activeByDefault>true</activeByDefault>", "usual")
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1"), more=f"<profiles>{unless_told}{if_told}{new_java}{old_java}{windows}</profiles>")})
    central = {"g:a:1": _pom("g:a:1", more=f"<profiles>{usual}</profiles>")}
    sbom, _, _ = _resolve(tmp_path, central)
    assert set(_found(sbom)) == {"g:a:1", "g:unless-told:1", "g:new-java:1", "g:usual:1"}


def test_the_parents_group_and_version_as_old_poms_write_them(tmp_path: Path) -> None:
    parent = "<parent><groupId>g</groupId><artifactId>parent</artifactId><version>2</version></parent>"
    old = f"<project>{parent}<groupId>${{parent.groupId}}</groupId><artifactId>a</artifactId><version>${{parent.version}}</version><dependencies>{_dep('g:b:1')}</dependencies></project>"  # noqa: E501
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:2"))})
    sbom, _, _ = _resolve(tmp_path, {"g:a:2": old, "g:parent:2": _pom("g:parent:2")})
    assert set(_found(sbom)) == {"g:a:2", "g:b:1"}
