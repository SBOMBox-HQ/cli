"""Projects that IntelliJ IDEA builds by itself."""

from pathlib import Path

from sbombox_core.generate.development import DEVELOPMENT
from sbombox_core.generate.eclipse import read_eclipse
from sbombox_core.generate.formats import read_formats

SHA = "ab" * 32


def _library(name: str, *files: str, asked: str = "", kind: str = "") -> str:
    roots = "".join(f'<root url="jar://$MAVEN_REPOSITORY$/{f}!/" />' for f in files)
    checks = "".join(
        f'<artifact url="file://$MAVEN_REPOSITORY$/{f}"><sha256sum>{SHA}</sha256sum></artifact>' for f in files
    )
    asked = f'<properties maven-id="{asked}"><verification>{checks}</verification></properties>' if asked else ""
    return f'<library name="{name}"{kind}>{asked}<CLASSES>{roots}</CLASSES><SOURCES /></library>'


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def _project(root: Path) -> Path:
    def table(library: str) -> str:
        return f'<component name="libraryTable">{library}</component>'

    def module(*entries: str) -> str:
        return f'<module type="JAVA_MODULE"><component name="NewModuleRootManager">{"".join(entries)}</component></module>'

    def uses(name: str, scope: str = "") -> str:
        return f'<orderEntry type="library" {scope} name="{name}" level="project" />'

    return _write(root, {
        ".idea/libraries/Log4J.xml": table(_library(
            "Log4J", "org/slf4j/slf4j-api/2.0.17/slf4j-api-2.0.17.jar", "org/x/brought/1.0-rc.1/brought-1.0-rc.1-all.jar",
            asked="org.slf4j:slf4j-api:2.0.17")),
        ".idea/libraries/JUnit.xml": table(_library("JUnit", "junit/junit/4.13.2/junit-4.13.2.jar", asked="junit:junit:4.13.2")),
        ".idea/libraries/Both.xml": table(_library("Both", "g/both/1/both-1.jar", asked="g:both:1")),
        ".idea/libraries/Unused.xml": table(_library("Unused", "g/unused/1/unused-1.jar", asked="g:unused:1")),
        ".idea/libraries/Mac.xml": '<component><library name="Mac"><CLASSES><root url="jar://$PROJECT_DIR$/lib/x.jar!/" /></CLASSES></library></component>',
        "app/app.iml": module(uses("Log4J"), uses("JUnit", 'scope="TEST"'), uses("Both", 'scope="TEST"'), '<orderEntry type="module-library">'
                              + _library("own", "g/own/2/own-2.jar", asked="g:own:2") + "</orderEntry>", '<orderEntry type="module-library" scope="TEST">'
                              + _library("mock", "g/mock/3/mock-3.jar", asked="g:mock:3") + "</orderEntry>"),
        "core/core.iml": module(uses("Both", 'scope="RUNTIME"')),
        "core/tests/more.tests.iml": module('<orderEntry type="module-library">' + _library("t", "g/tester/1/tester-1.jar", asked="g:tester:1") + "</orderEntry>"),
    })  # fmt: skip


def test_the_libraries_of_every_module_are_listed(tmp_path: Path) -> None:
    [listing] = read_formats(_project(tmp_path))
    found = {c.purl.removeprefix("pkg:maven/"): c for c in listing.components}
    ships = {p for p, c in found.items() if DEVELOPMENT not in c.properties}
    assert ships == {"org.slf4j/slf4j-api@2.0.17", "org.x/brought@1.0-rc.1", "g/both@1", "g/unused@1", "g/own@2"}
    assert found.keys() - ships == {"junit/junit@4.13.2", "g/mock@3", "g/tester@1"}
    assert {h.content for h in found["g/own@2"].hashes} == {SHA}


def test_maven_and_gradle_know_better(tmp_path: Path) -> None:
    assert read_formats(_write(_project(tmp_path), {"pom.xml": "<project/>"})) == []


def test_bundles_that_only_tests_use_are_no_eclipse_project(tmp_path: Path) -> None:
    bundle = "Bundle-SymbolicName: x.plugin\nRequire-Bundle: org.eclipse.core.runtime\n"
    assert read_eclipse(_write(tmp_path, {"plugin/tests/META-INF/MANIFEST.MF": bundle})) is None


def test_a_jar_that_bazel_downloads_is_the_maven_package(tmp_path: Path) -> None:
    def file(name: str, url: str) -> str:
        return f'http_file(\n    name = "{name}",\n    sha256 = "{SHA}",\n    url = "{url}",\n)\n'

    central = "https://cache-redirector.jetbrains.com/maven-central/org/apache/x-core/1.2-rc1/x-core-1.2-rc1"
    _write(tmp_path, {"MODULE.bazel": 'module(name = "lib")\n' + file("x_http", f"{central}.jar") + file("x-sources_http", f"{central}-sources.jar")
                      + file("own_http", "https://maven.acme.test/repository/libs/com/acme/own/2/own-2-all.jar")
                      + file("tool", "https://acme.test/tool-1.2.3.tar.gz")})  # fmt: skip
    [listing] = read_formats(tmp_path)
    assert sorted(c.purl.partition("?")[0] for c in listing.components) == [
        "pkg:generic/tool@1.2.3", "pkg:maven/com.acme/own@2", "pkg:maven/org.apache/x-core@1.2-rc1"]  # fmt: skip
    ours = next(c for c in listing.components if c.name == "own")
    assert "maven.acme.test" in ours.purl  # so that it is not looked up in public
