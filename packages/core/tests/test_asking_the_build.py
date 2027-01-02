"""With ``--use-build`` the project's own Maven or Gradle says what ships. Here a script stands in for each."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.generate.complete import CompletionDetails, complete_sbom
from sbombox_core.generate.java import SCOPE
from sbombox_core.generate.java_build import BuildFailed, build_tool, read_gradle_answers, read_maven_answers
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_java_without_lockfile import _dep, _found, _pom
from .test_package_sources import _sbom, _write

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-ins are shell scripts")


def _complete(root: Path, *, registry: bool = False, use_build: bool = True, include_dev: bool = False) -> tuple[Any, CompletionDetails]:
    sbom = _sbom(["pkg:maven/g/a@1"])
    files = ProjectFiles(root)
    files.use_build, files.include_dev = use_build, include_dev
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(404))) as client:
        details = complete_sbom(sbom, root, ["maven"], registry=registry, client=client, files=files, sources=PackageSources(files))
    return sbom, details


def _node(coordinates: str, *children: dict[str, Any], scope: str = "compile") -> dict[str, Any]:
    group, name, version = coordinates.split(":")
    return {"groupId": group, "artifactId": name, "version": version, "type": "jar", "scope": scope, "children": list(children)}


def _maven_says(*trees: dict[str, Any]) -> str:
    text = "\n".join(json.dumps(t) for t in trees)
    return f"""#!/bin/sh
for a in "$@"; do case "$a" in -DoutputFile=*) out="${{a#-DoutputFile=}}";; esac; done
cat > "$out" <<'END'
{text}
END
"""


def _gradle_says(*projects: str) -> str:
    written = "\n".join(f"cat > \"$out/{n}.txt\" <<'END'\n{text}\nEND" for n, text in enumerate(projects))
    return f"""#!/bin/sh
for a in "$@"; do case "$a" in -Dsbombox.answers=*) out="${{a#-Dsbombox.answers=}}";; esac; done
{written}
"""


def _project(path: str, folder: Path, **class_paths: list[str]) -> str:
    """What the script writes down: for each class path, ``a > b`` for a link; ``:`` is a project."""
    rows = [f"P\t{path}\t{folder}"]
    for name, links in class_paths.items():
        kind = "test" if "test" in name else "compile" if "compile" in name else "runtime"
        rows.append(f"C\t{name}\t{kind}")
        pairs = [tuple(link.split(" > ")) for link in links]
        rows += [f"N\t{p}" for p in dict.fromkeys(p for pair in pairs for p in pair if p != ":")]
        rows += [f"D\t{a}\t{b}" for a, b in pairs]
    return "\n".join(rows)


def test_the_answer_of_maven_takes_the_place_of_what_was_read(tmp_path: Path) -> None:
    says = _maven_says(_node("x:app:1", _node("g:a:2", _node("g:b:3", scope="runtime")), _node("g:servlet:1", scope="provided"), _node("g:junit:4", scope="test")))
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1")), "mvnw": says})
    sbom, details = _complete(tmp_path)
    assert _found(sbom) == {"g:a:2": "compile", "g:b:3": "runtime", "g:servlet:1": "provided"}
    assert (details.asked, details.not_asked) == (["Maven"], [])
    links = {d.ref: d.depends_on for d in sbom.dependencies}
    assert links["pkg:maven/g/a@2"] == ["pkg:maven/g/b@3"]


def test_the_projects_own_modules_are_not_packages_but_what_they_bring_is(tmp_path: Path) -> None:
    app = _node("x:app:1", _node("x:core:1", _node("g:a:1")))
    tests = _node("x:integration-tests:1", _node("g:tried:1"))
    modules = "<modules><module>core</module><module>app</module><module>integration-tests</module></modules>"
    parent = "<parent><groupId>x</groupId><artifactId>all</artifactId><version>1</version></parent>"
    files = {f"{m}/pom.xml": f"<project>{parent}<artifactId>{m}</artifactId></project>" for m in ("core", "app", "integration-tests")}
    _write(tmp_path, {"pom.xml": _pom("x:all:1", more=modules), "mvnw": _maven_says(_node("x:all:1"), _node("x:core:1", _node("g:a:1")), app, tests), **files})
    sbom, _ = _complete(tmp_path)
    assert set(_found(sbom)) == {"g:a:1"}


def test_gradle_lists_what_ships_and_not_what_tests_or_compiling_need(tmp_path: Path) -> None:
    app = _project(
        ":app", tmp_path / "app",
        runtimeClasspath=[": > g:a:2", "g:a:2 > g:b:1"],
        compileClasspath=[": > g:a:1", ": > g:api:1"],
        testRuntimeClasspath=[": > g:a:2", ": > g:junit:4"],
    )  # fmt: skip
    perf = _project(":benchmarks", tmp_path / "benchmarks", runtimeClasspath=[": > g:jmh:1"])
    _write(tmp_path, {
        "settings.gradle": "include 'app', 'benchmarks'", "gradlew": _gradle_says(app, perf),
        "app/build.gradle": "dependencies { implementation 'g:a:1' }", "benchmarks/build.gradle": "dependencies { implementation 'g:jmh:1' }",
    })  # fmt: skip
    sbom, details = _complete(tmp_path)
    # Of a package on both class paths, only the version at run time ships.
    assert _found(sbom) == {"g:a:2": "runtime", "g:b:1": "runtime", "g:api:1": "provided"}
    assert details.asked == ["Gradle"]

    sbom, _ = _complete(tmp_path, include_dev=True)
    scopes = {c.name: c.scope for c in sbom.components if c.type.value == "library"}
    assert scopes["junit"] == scopes["jmh"] == "excluded"
    assert scopes["a"] != "excluded"


def test_code_for_a_later_java_has_the_versions_of_the_main_code(tmp_path: Path) -> None:
    text = _project(":", tmp_path, java9RuntimeClasspath=[": > g:a:1", ": > g:only9:1"], runtimeClasspath=[": > g:a:2"])
    answer = read_gradle_answers(tmp_path, [text], lambda *_: False)
    assert [(p.name, p.version) for p in answer.lock.packages] == [("a", "2"), ("only9", "1")]


def test_a_platform_is_no_package(tmp_path: Path) -> None:
    text = f"P\t:\t{tmp_path}\nC\truntimeClasspath\truntime\nB\tg:bom:1\nN\tg:a:1\nD\t:\tg:bom:1\nD\t:\tg:a:1"
    answer = read_gradle_answers(tmp_path, [text], lambda *_: False)
    assert [p.name for p in answer.lock.packages] == ["a"]
    assert answer.lock.direct == [("g:a", "1")]


@pytest.mark.parametrize(
    ("row", "said"),
    [("F\truntimeClasspath\tno such variant", "could not work out runtimeClasspath of :: no such variant"), ("U\tg:gone:1\tHTTP 401.", "could not get g:gone:1, which : needs: HTTP 401$")],
)
def test_an_incomplete_answer_is_not_used(tmp_path: Path, row: str, said: str) -> None:
    text = f"P\t:\t{tmp_path}\nC\truntimeClasspath\truntime\nN\tg:a:1\n{row}"
    with pytest.raises(BuildFailed, match=said):
        read_gradle_answers(tmp_path, [text], lambda *_: False)
    # In a project that only tries out the others it does not matter.
    assert read_gradle_answers(tmp_path, [text], lambda *_: True).lock.packages == []
    with pytest.raises(BuildFailed):
        read_maven_answers(tmp_path, "", lambda *_: False, lambda *_: False)


def test_a_build_that_fails_says_why_and_its_files_are_read_instead(tmp_path: Path) -> None:
    gradlew = "#!/bin/sh\nprintf '\\nFAILURE: Build failed with an exception.\\n\\n* What went wrong:\\nA problem occurred in :app.\\n> Could not run :compile.\\n   > Java 21 is needed\\n\\n* Try:\\n' >&2\nexit 1\n"
    _write(tmp_path, {"build.gradle": "dependencies { implementation 'g:b:1' }", "gradlew": gradlew})
    sbom, details = _complete(tmp_path, registry=True)
    assert set(_found(sbom)) == {"g:b:1"}
    assert details.not_asked == ["Gradle stopped: A problem occurred in :app. Java 21 is needed"]
    assert details.asked == []


def test_a_build_is_never_run_unless_asked_for(tmp_path: Path) -> None:
    script = '#!/bin/sh\ntouch "$(dirname "$0")/ran"\n'
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1")), "mvnw": script, "other/build.gradle": "", "other/gradlew": script})
    _complete(tmp_path, registry=True, use_build=False)
    assert not (tmp_path / "ran").exists() and not (tmp_path / "other/ran").exists()


def test_a_gradle_lockfile_makes_asking_needless(tmp_path: Path) -> None:
    _write(tmp_path, {"build.gradle": "dependencies { implementation 'g:b:1' }", "gradle.lockfile": "g:b:1=runtimeClasspath\n", "gradlew": "#!/bin/sh\ntouch ran\n"})
    _, details = _complete(tmp_path)
    assert (details.asked, details.not_asked, (tmp_path / "ran").exists()) == ([], [], False)


def test_the_wrapper_can_be_above_but_not_outside_the_project(tmp_path: Path) -> None:
    root = _write(tmp_path / "project", {"service/build.gradle": "", "gradlew": ""})
    _write(tmp_path, {"mvnw": ""})
    assert build_tool(root / "service", "gradle", root, lambda _: None) == ["/bin/sh", str(root / "gradlew")]
    with pytest.raises(BuildFailed, match="mvn is not installed"):
        build_tool(root / "service", "maven", root, lambda _: None)


def _keep(store: Path, coordinates: str, *dependencies: str) -> None:
    group, name, version = coordinates.split(":")
    _write(store / group.replace(".", "/") / name / version, {f"{name}-{version}.pom": _pom(coordinates, *dependencies)})


def test_without_lookups_what_maven_downloaded_is_followed(tmp_path: Path) -> None:
    store = Path.home() / ".m2/repository"
    _keep(store, "com.acme:billing:1", _dep("g:deep:1"), _dep("g:tested:1", scope="test"))
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("com.acme:billing:1"))})
    sbom, details = _complete(tmp_path, use_build=False)
    assert set(_found(sbom)) == {"com.acme:billing:1", "g:deep:1"}
    assert details.not_here == 1  # g:deep has no copy


@pytest.mark.parametrize(
    ("file", "text"),
    [(".mvn/maven.config", "-B\n-Dmaven.repo.local=kept/m2\n"), (None, "-Xmx1g -Dmaven.repo.local=kept/m2"), ("~/.m2/settings.xml", "<settings><localRepository>${env.PLACE}/kept/m2</localRepository></settings>")],
)
def test_downloads_are_found_where_the_build_keeps_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file: str | None, text: str) -> None:
    monkeypatch.setenv("PLACE", str(tmp_path))
    if file is None:
        monkeypatch.setenv("MAVEN_OPTS", text)
    else:
        place = Path.home() / file[2:] if file.startswith("~/") else tmp_path / file
        _write(place.parent, {place.name: text})
    _keep(tmp_path / "kept/m2", "com.acme:billing:1", _dep("g:deep:1"))
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("com.acme:billing:1"))})
    sbom, _ = _complete(tmp_path, use_build=False)
    assert set(_found(sbom)) == {"com.acme:billing:1", "g:deep:1"}


def test_gradles_own_file_and_snapshots_are_read_from_its_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sbombox_core.generate.installed import JavaCopies

    shared = tmp_path / "shared"
    monkeypatch.setenv("GRADLE_RO_DEP_CACHE", str(shared))
    _write(shared / "modules-2/files-2.1/com.acme/billing", {
        "1/abc/billing-1.module": '{"variants": []}',
        "2-SNAPSHOT/def/billing-2-20261229.024906-9.pom": "<project/>", "2-SNAPSHOT/def/billing-20-20261229.024906-9.pom": "no",
    })  # fmt: skip
    here = JavaCopies(tmp_path)
    assert here.module("com.acme", "billing", "1") == {"variants": []}
    assert here.pom("com.acme", "billing", "2-SNAPSHOT") == "<project/>"


def test_scope_is_kept_for_the_strongest_use(tmp_path: Path) -> None:
    answer = read_maven_answers(
        tmp_path, json.dumps(_node("x:a:1", _node("g:a:1", scope="provided"))) + json.dumps(_node("x:b:1", _node("g:a:1"))), lambda *_: False, lambda *_: False
    )
    assert [p.properties[SCOPE] for p in answer.lock.packages] == ["compile"]


def test_mavens_reason_is_told_with_its_causes() -> None:
    from sbombox_core.generate.java_build import _reason

    out = "[INFO] Scanning\n[ERROR] Failed to execute goal on project app: Could not collect dependencies for project x:app:1\n"
    out += "[ERROR] com.acme:billing:1 was not found in https://nexus.acme.test -> [Help 1]\n[ERROR] \n[ERROR] To see the full stack trace, use -e\n"
    assert _reason(out, "") == (
        "Failed to execute goal on project app: Could not collect dependencies for project x:app:1 com.acme:billing:1 was not found in https://nexus.acme.test"
    )


def test_when_registries_cannot_be_reached_the_downloads_are_followed(tmp_path: Path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    _keep(Path.home() / ".m2/repository", "g:b:1", _dep("g:deep:1"))
    _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:b:1"), _dep("g:c:1"))})
    sbom = _sbom(["pkg:maven/g/a@1"])
    with httpx.Client(transport=httpx.MockTransport(refuse)) as client:
        details = complete_sbom(sbom, tmp_path, ["maven"], registry=True, client=client)
    assert "unreachable" in (details.registry_error or "")
    assert set(_found(sbom)) == {"g:b:1", "g:c:1", "g:deep:1"}


def test_cdxgen_which_runs_the_build_itself_is_passed_over_if_syft_is_there(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sbombox_core.generate as generate

    for there, expected in (({"cdxgen", "syft"}, "syft"), ({"cdxgen"}, "cdxgen")):
        ran: list[str] = []

        def run(generator: dict[str, Any], *_: Any, ran: list[str] = ran) -> tuple[Any, bool]:
            ran.append(generator["command"])
            return _sbom(["pkg:maven/g/a@1", "pkg:maven/g/b@1"], links={"pkg:maven/g/a@1": ["pkg:maven/g/b@1"]}), False

        monkeypatch.setattr(generate, "_is_available", lambda command, *_, there=there: command in there)
        monkeypatch.setattr(generate, "_new_enough", lambda *_: True)
        monkeypatch.setattr(generate, "_without_tests", run)
        _write(tmp_path, {"pom.xml": _pom("x:app:1", _dep("g:a:1"))})
        result = generate.generate_with_report(tmp_path, ["maven"], use_build=True)
        assert ran == [expected]
        assert expected == "syft" or (result.completion and result.completion.asked == ["cdxgen"])
