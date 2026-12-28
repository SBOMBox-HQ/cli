"""The libraries of C and C++ projects are read from vcpkg manifests, Git submodules and CMake scripts."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.cache import LookupCache
from sbombox_core.generate import generate_with_report
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.native import PLATFORMS_PROPERTY, _number, _where, is_native
from sbombox_core.generate.sources import PackageSources, ProjectFiles
from sbombox_core.util.cpes import known_cpe
from sbombox_core.util.license_text import license_in, license_of_text

from .test_package_sources import _sbom, _write
from .test_private_list_and_installed import _license

COMMIT = "a" * 40
BASELINE = {"default": {n: {"baseline": v, "port-version": p} for n, v, p in [
    ("zlib", "1.3.1", 1), ("curl", "8.9.0", 0), ("openssl", "3.3.1", 0), ("winonly", "1", 0), ("tool", "1", 0),
    ("extra", "2", 0), ("internal-x", "1", 0), ("pinned", "1.0", 0), ("newer", "1.0", 0),
]}}  # fmt: skip
PORTS: dict[str, Any] = {
    "zlib": {"name": "zlib", "version": "1.3.1", "license": "Zlib", "homepage": "https://github.com/madler/zlib"},
    "curl": {
        "name": "curl",
        "version": "8.9.0",
        "license": "curl AND ISC",
        "description": ["Transfers data", "with URLs"],
        "dependencies": [{"name": "vcpkg-cmake", "host": True}, "zlib", {"name": "winonly", "platform": "windows"}],
        "default-features": ["ssl"],
        "features": {
            "ssl": {"dependencies": [{"name": "curl", "default-features": False, "features": ["openssl"]}]},
            "openssl": {"dependencies": ["openssl"]},
            "unused": {"dependencies": ["extra"]},
        },
    },
}


def _complete(root: Path, *, private: tuple[str, ...] = (), registry: bool = True, **options: Any) -> tuple[Any, Any, list[str]]:
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(f"/microsoft/vcpkg/{COMMIT}/")
        asked.append(path)
        if path == "versions/baseline.json":
            return httpx.Response(200, json=BASELINE)
        port = PORTS.get(path.split("/")[1]) if path.startswith("ports/") else None
        return httpx.Response(200, json=port) if port else httpx.Response(404)

    files = ProjectFiles(root)
    sbom = _sbom([])
    client = httpx.Client(transport=httpx.MockTransport(answer))
    details = complete_sbom(
        sbom, root, ["generic"], registry=registry, client=client, files=files,
        sources=PackageSources(files, private), **options,
    )  # fmt: skip
    return sbom, details, asked


def _libraries(sbom: Any) -> dict[str, Any]:
    return {c.name: c for c in sbom.components if c.type.value == "library"}


def _manifest(**fields: Any) -> dict[str, str]:
    return {"vcpkg.json": json.dumps({"name": "app", "builtin-baseline": COMMIT, **fields})}


def test_vcpkg_libraries_have_versions_licences_and_what_they_need(tmp_path: Path) -> None:
    _write(tmp_path, _manifest(dependencies=["curl", {"name": "tool", "host": True}]))
    sbom, details, _ = _complete(tmp_path)
    found = _libraries(sbom)
    assert set(found) == {"curl", "zlib", "openssl", "winonly"}
    assert found["zlib"].purl == "pkg:vcpkg/zlib@1.3.1?port_version=1"
    assert found["zlib"].cpe == "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"
    assert _license(found["zlib"]) == "Zlib"
    assert found["curl"].licenses[0].expression == "curl AND ISC"
    assert found["curl"].description == "Transfers data"
    assert (found["winonly"].scope, found["winonly"].properties[PLATFORMS_PROPERTY]) == ("optional", "windows")
    assert found["zlib"].scope == "required"
    links = {d.ref: set(d.depends_on) for d in sbom.dependencies}
    assert links["root"] == {found["curl"].bom_ref}
    assert links[found["curl"].bom_ref] == {found[n].bom_ref for n in ("zlib", "openssl", "winonly")}
    assert (details.native, details.native_sources, details.native_unversioned) == (4, ["vcpkg.json"], [])


def test_vcpkg_overrides_minimums_features_and_the_projects_own_ports(tmp_path: Path) -> None:
    fields = {
        "dependencies": ["pinned", {"name": "newer", "version>=": "1.2#3"}, "ours"],
        "overrides": [{"name": "pinned", "version": "0.9"}],
        "features": {"gui": {"dependencies": ["zlib"]}},
        "vcpkg-configuration": {"overlay-ports": ["ports"]},
    }
    _write(tmp_path, {**_manifest(**fields), "ports/ours/vcpkg.json": '{"name": "ours", "version": "5"}'})
    sbom, _, asked = _complete(tmp_path)
    found = _libraries(sbom)
    assert {n: c.version for n, c in found.items()} == {"pinned": "0.9", "newer": "1.2", "ours": "5", "zlib": "1.3.1"}
    assert found["newer"].purl.endswith("?port_version=3")
    assert found["zlib"].scope == "optional"
    assert not any("ours" in a for a in asked)


def test_only_microsofts_catalogue_is_asked_and_only_about_what_it_has(tmp_path: Path) -> None:
    registry = {"kind": "git", "repository": "https://git.acme.test/ports", "baseline": COMMIT, "packages": ["internal-*"]}
    fields = {"dependencies": ["secret-lib", "internal-x", "zlib", "extra"], "vcpkg-configuration": {"registries": [registry]}}
    _write(tmp_path, _manifest(**fields))
    sbom, details, asked = _complete(tmp_path, private=("extra",))
    assert set(asked) == {"versions/baseline.json", "ports/zlib/vcpkg.json"}
    assert set(_libraries(sbom)) == {"secret-lib", "internal-x", "zlib", "extra"}
    assert "secret-lib" in details.native_unversioned

    default = {"default-registry": {"kind": "git", "repository": "https://git.acme.test/ports", "baseline": COMMIT}}
    _write(tmp_path, {**_manifest(dependencies=["zlib"]), "vcpkg-configuration.json": json.dumps(default)})
    assert _complete(tmp_path)[2] == []


def test_vcpkg_answers_are_kept_between_runs_and_not_needed_offline(tmp_path: Path) -> None:
    root = _write(tmp_path / "p", _manifest(dependencies=["zlib"]))
    cache = LookupCache(tmp_path / "cache")
    assert _complete(root, cache=cache)[2]
    assert _complete(root, cache=cache)[2] == []
    sbom, details, asked = _complete(root, registry=False)
    assert (asked, list(_libraries(sbom)), details.native_unversioned) == ([], ["zlib"], ["zlib"])


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.test", *args], cwd=root, check=True, capture_output=True)


def _repository(root: Path, submodules: dict[str, str]) -> Path:
    text = "".join(f'[submodule "{p}"]\n\tpath = {p}\n\turl = {u}\n' for p, u in submodules.items())
    _write(root, {".gitmodules": text, "CMakeLists.txt": "project(x)"})
    _git(root, "init", "-q")
    _git(root, "remote", "add", "origin", "git@github.com:acme/app.git")
    _git(root, "add", ".")
    for number, path in enumerate(submodules):
        _git(root, "update-index", "--add", "--cacheinfo", f"160000,{str(number + 1) * 40},{path}")
    _git(root, "commit", "-q", "-m", "x")
    return root


def test_submodules_are_listed_at_the_commit_the_project_pins(tmp_path: Path) -> None:
    root = _repository(tmp_path, {
        "third_party/zstd": "https://github.com/facebook/zstd.git",
        "third_party/own": "../shared.git",
        "third_party/lab": "https://user:secret@gitlab.acme.test/team/lib.git",
        "third_party/googletest": "https://github.com/google/googletest",
        "tests/data": "https://github.com/acme/fixtures",
    })  # fmt: skip
    _write(root, {"third_party/zstd/COPYING": "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991"})
    sbom, _, asked = _complete(root)
    found = _libraries(sbom)
    lab = f"pkg:generic/lib@{'3' * 40}?vcs_url=git%2Bhttps://gitlab.acme.test/team/lib%40{'3' * 40}"
    assert {c.purl for c in found.values()} == {
        f"pkg:github/facebook/zstd@{'1' * 40}", f"pkg:github/acme/shared@{'2' * 40}", lab,
    }  # fmt: skip
    assert found["zstd"].licenses[0].license.id == "GPL-2.0"
    assert found["zstd"].external_references[0].url == "https://github.com/facebook/zstd"
    assert (found["zstd"].supplier.name, found["shared"].supplier.name) == ("facebook", "acme")
    assert asked == []


def test_a_repositorys_settings_cannot_make_git_run_a_command(tmp_path: Path) -> None:
    root = _repository(tmp_path, {"lib": "https://github.com/a/b"})
    _git(root, "config", "core.fsmonitor", f"touch {tmp_path}/ran")
    _complete(root)
    assert not (tmp_path / "ran").exists()


CMAKE = """
include(FetchContent)
set(FMT_TAG 10.2.1) # the tag
FetchContent_Declare(fmt GIT_REPOSITORY https://github.com/fmtlib/fmt.git GIT_TAG ${FMT_TAG})
FetchContent_Declare(
  zlib
  URL "https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz"
  URL_HASH SHA256=%s
)
# FetchContent_Declare(old GIT_REPOSITORY https://github.com/a/old GIT_TAG v1)
FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest GIT_TAG v1.14.0)
ExternalProject_Add(lua URL https://www.lua.org/ftp/lua-5.4.6.tar.gz)
CPMAddPackage("gh:nlohmann/json@3.11.3")
CPMAddPackage(NAME spd VERSION 1.12.0 GITHUB_REPOSITORY gabime/spdlog)
FetchContent_Declare(tip GIT_REPOSITORY https://github.com/a/tip GIT_TAG main)
FetchContent_Declare(odd GIT_REPOSITORY ${SOMEWHERE}/x)
""" % ("b" * 64)


def test_what_cmake_fetches_is_listed(tmp_path: Path) -> None:
    ignored = "FetchContent_Declare(t GIT_REPOSITORY https://github.com/a/t GIT_TAG v1)"
    _write(tmp_path, {"CMakeLists.txt": "project(x)", "cmake/deps.cmake": CMAKE, "tests/CMakeLists.txt": ignored})
    sbom, details, _ = _complete(tmp_path)
    found = _libraries(sbom)
    assert {n: c.purl for n, c in found.items()} == {
        "fmt": "pkg:github/fmtlib/fmt@10.2.1", "zlib": "pkg:github/madler/zlib@v1.3.1",
        "lua": "pkg:generic/lua@5.4.6?download_url=https://www.lua.org/ftp/lua-5.4.6.tar.gz",
        "json": "pkg:github/nlohmann/json@3.11.3", "spdlog": "pkg:github/gabime/spdlog@v1.12.0",
        "tip": "pkg:github/a/tip",
    }  # fmt: skip
    assert (found["zlib"].version, found["zlib"].hashes[0].content) == ("1.3.1", "b" * 64)
    assert found["zlib"].cpe and found["lua"].cpe
    assert details.native_unversioned == ["tip"]


def test_a_project_without_a_lockfile_is_no_longer_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sbombox_core.generate as generate

    monkeypatch.setattr(generate, "_is_available", lambda *_: True)
    monkeypatch.setattr(generate, "_new_enough", lambda *_: True)
    monkeypatch.setattr(generate, "_run_generator", lambda *_, **__: _sbom([]))
    _write(tmp_path, {"CMakeLists.txt": CMAKE})
    assert generate_with_report(tmp_path).ecosystems == ["c/c++"]
    _write(tmp_path, {"CMakeLists.txt": "project(x)"})
    with pytest.raises(RuntimeError, match="No packages found"):
        generate_with_report(tmp_path)


@pytest.mark.parametrize(
    ("files", "name", "version"),
    [
        ({"vcpkg.json": '{"name": "app", "version-string": "2.8"}', "CMakeLists.txt": "project(x)"}, "app", "2.8"),
        ({"CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(\n  App\n  VERSION 1.4.0\n  LANGUAGES CXX)"},
         "App", "1.4.0"),
        ({"CMakeLists.txt": "project(app C CXX)\nset(VERSION 9)"}, "app", None),
    ],
)  # fmt: skip
def test_the_project_is_named_by_its_build_files(
    tmp_path: Path, files: dict[str, str], name: str, version: str | None
) -> None:
    _write(tmp_path, files)
    sbom = _sbom([])
    sbom.metadata.component = None
    complete_sbom(sbom, tmp_path, ["generic"])
    assert (sbom.metadata.component.name, sbom.metadata.component.version) == (name, version)


def test_other_projects_submodules_are_left_alone(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": "{}", ".gitmodules": ""})
    assert not is_native(tmp_path)


@pytest.mark.parametrize(
    ("expression", "platforms"),
    [
        ("windows", {"windows"}), ("!windows", {"linux", "macos"}), ("linux | freebsd", {"linux"}),
        ("!(windows & !mingw)", {"linux", "macos"}), ("!uwp", {"windows", "linux", "macos"}), ("osx, linux", {"linux", "macos"}),
        ("android", set()), ("!" * 400 + "windows", {"windows"}), ("((((", set()),
    ],
)  # fmt: skip
def test_platform_expressions(expression: str, platforms: set[str]) -> None:
    assert _where(expression) == platforms


@pytest.mark.parametrize(
    ("tag", "number"),
    [("v1.2.3", "1.2.3"), ("release-1.12.1", "1.12.1"), ("VER-2-13-3", "2.13.3"), ("boost-1_84_0", "1.84.0"),
     ("OpenSSL_1_1_1w", "1.1.1w"), ("1.0.0-rc1", "1.0.0-rc1"), ("main", None), (COMMIT, None), (None, None)],
)  # fmt: skip
def test_versions_are_read_from_tags(tag: str | None, number: str | None) -> None:
    assert _number(tag) == number


def test_only_well_known_libraries_with_a_version_get_a_cpe() -> None:
    assert known_cpe("OpenSSL", "3.0.1") == "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"
    assert known_cpe("libjpeg-turbo", "3.0.1") == r"cpe:2.3:a:libjpeg\-turbo:libjpeg\-turbo:3.0.1:*:*:*:*:*:*:*"
    assert known_cpe("openssl", COMMIT) is None
    assert known_cpe("my-openssl", "1.0") is None


MIT = 'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated ' \
      'documentation files (the "Software"), to deal in the Software without restriction'  # fmt: skip
BSD2 = "Redistributions of source code must retain the above. Redistributions in binary form must reproduce the above."


@pytest.mark.parametrize(
    ("text", "name"),
    [
        (f"Copyright (c) 2020 X\n\n{MIT}", "MIT"),
        (BSD2, "BSD-2-Clause"),
        (f"{BSD2} Neither the name of X nor the names of its contributors", "BSD-3-Clause"),
        ("Apache License\n  Version 2.0, January 2004", "Apache-2.0"),
        ("GNU LESSER GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007 ... the GNU General Public License version 3", "LGPL-3.0"),
        ("Boost Software License - Version 1.0", "BSL-1.0"),
        (f"{MIT}\n\n{BSD2}", None),
        ("All rights reserved.", None),
    ],
)  # fmt: skip
def test_licences_are_recognised_by_their_text(tmp_path: Path, text: str, name: str | None) -> None:
    assert license_of_text(text) == name
    _write(tmp_path, {"LICENSE.txt": text})
    assert [c.license.id for c in license_in(tmp_path)] == ([name] if name else [])


def test_conan_packages_get_a_cpe_too(tmp_path: Path) -> None:
    sbom = _sbom(["pkg:conan/libcurl@8.9.0", "pkg:conan/unheard-of@1.0"])
    complete_sbom(sbom, tmp_path, ["conan"])
    assert [bool(c.cpe) for c in sbom.components if c.type.value == "library"] == [True, False]
