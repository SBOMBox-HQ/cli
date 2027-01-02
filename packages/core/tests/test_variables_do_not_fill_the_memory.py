"""A small file whose variables name each other must not take gigabytes to read."""

from __future__ import annotations

import re
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pytest
from sbombox_core.generate.dotnet import read_dotnet_project
from sbombox_core.generate.eclipse import read_eclipse
from sbombox_core.generate.formats import read_formats
from sbombox_core.generate.java import _unrolled
from sbombox_core.generate.java import _fill as gradle_fill
from sbombox_core.generate.native import _fetched
from sbombox_core.generate.poms import _Filler
from sbombox_core.generate.sources import ProjectFiles, _filled_url, _xml
from sbombox_core.util.substitute import substitute

LONG = "x" * 50_000


#: Reading any file takes a buffer of 64 MB.
def _cheap(reader: Callable[[], object]) -> None:
    tracemalloc.start()
    try:
        reader()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 100_000_000, f"{peak / 1e6:.0f} MB"


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("Dockerfile", "FROM alpine:3.20\n" + "".join(f'ENV PATH="$PATH:/opt/tool{n}:${{PATH}}"\nENV V{n}="$V{n - 1}$V{n - 1}"\n' for n in range(60)) + "RUN echo $PATH $V59\n"),
        ("Dockerfile", f'FROM alpine:3.20\nENV A="{LONG}"\nRUN echo {"$A " * 20_000}\n'),
        ("CMakeLists.txt", f'set(A "{LONG}")\nfind_package({"${A} " * 20_000})\n'),
        ("package.mk", "package=a\na_version=" + "$(a_version)" * 40 + "\na_download_path=$(a_version)\na_file_name=a.tar.gz\n"),
        ("package.mk", f"package=a\nlong={LONG}\na_version=$(subst x,$(long),$(long))\na_download_path=$(a_version)\na_file_name=a.tar.gz\n"),
        ("configure.ac", f"A={LONG}\nPKG_CHECK_MODULES([X], [glib-2.0 >= {'$A.' * 20_000}])\n"),
        ("WORKSPACE", f'A = "{LONG}"\nhttp_archive(\n    name = "a",\n    url = "{"{A}" * 20_000}",\n)\n'),
        ("versions.txt", f'A={LONG}\nB_BUILD_VERSION=1.0\n  "B_URL b-1.0.tar.gz https://b.org/{"${A}" * 20_000}"\n'),
    ],
)  # fmt: skip
def test_files_of_every_format(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / name).write_text(text)
    _cheap(lambda: read_formats(tmp_path))


def test_cmake_downloads() -> None:
    _cheap(lambda: list(_fetched(f'set(A "{"${A}" * 40}")\nFetchContent_Declare(a GIT_REPOSITORY https://x.org/${{A}} GIT_TAG v1)')))


def test_an_empty_variable_of_cmake() -> None:
    text = 'set(SUFFIX "")\nset(V 1.2.3)\nFetchContent_Declare(tool URL https://github.com/acme/tool/archive/v${V}${SUFFIX}.tar.gz)'
    assert [(c.name, c.version) for c in _fetched(text)] == [("tool", "1.2.3")]


def test_poms() -> None:
    _cheap(lambda: _Filler({"a": LONG})("${a}" * 20_000))


def test_addresses_in_poms(tmp_path: Path) -> None:
    pom = tmp_path / "pom.xml"
    pom.write_text("<project><properties><a>${a}${a}${a}</a></properties><repositories><repository><url>${a}</url></repository></repositories></project>")
    node = _xml(pom).find(".//repository")
    _cheap(lambda: _filled_url("${a}", node, pom))


def test_gradle_scripts() -> None:
    _cheap(lambda: gradle_fill("${a}" * 20_000, {"a": LONG}, {}))
    script = f'["{LONG}", "b"].each {{ name ->\n implementation "org.x:{"$name" * 800}:1.0"\n}}\n'
    _cheap(lambda: _unrolled(script * 5))


def test_eclipse(tmp_path: Path) -> None:
    properties = f"<properties><a>{'${a}' * 40}</a></properties>"
    (tmp_path / "pom.xml").write_text(f"<project><packaging>eclipse-repository</packaging>{properties}<build><plugins><plugin><artifactId>tycho-maven-plugin</artifactId></plugin></plugins></build>"
                                      "<repositories><repository><layout>p2</layout><url>https://x.org/${a}</url></repository></repositories></project>")  # fmt: skip
    _cheap(lambda: read_eclipse(tmp_path))


def test_dotnet(tmp_path: Path) -> None:
    (tmp_path / "a.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><A>{LONG}</A><B>{"$(A)" * 20_000}</B></PropertyGroup>'
        '<ItemGroup><PackageReference Include="X" Version="$(B)" /></ItemGroup></Project>')  # fmt: skip
    _cheap(lambda: read_dotnet_project(ProjectFiles(tmp_path)))


def test_what_is_put_in_is_the_same_as_with_re_sub() -> None:
    values = {"a": "1.2", "b": "", "n": None}
    for text in ("", "none", "$a", "x-$a-$b-$c", "$a$a", "$n-$a"):
        assert substitute(r"\$(\w+)", lambda m: values.get(m[1], m[0]), text) == re.sub(r"\$(\w+)", lambda m: values.get(m[1], m[0]), text)
    assert substitute("a", lambda _: "bb", "aaa", limit=2) == "aaa"
