"""Files in which a project lists what it is built from, in a form of its own."""

from __future__ import annotations

from pathlib import Path

from sbombox_core.generate.formats import read_formats


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)


def _found(root: Path) -> dict[str, str | None]:
    return {(c.purl or "").removeprefix("pkg:").split("?")[0]: c.version for listing in read_formats(root) for c in listing.components}


def test_archives_of_a_cmake_build_by_name_address_and_digest(tmp_path: Path) -> None:
    digest = "a" * 40
    _write(tmp_path, {"cmake/deps.txt": f"#Name;Url;SHA1\nabseil_cpp;https://github.com/abseil/abseil-cpp/archive/refs/tags/20250814.0.zip;{digest}\n"
        f"d3d;https://www.nuget.org/api/v2/package/Microsoft.Direct3D.D3D12/1.621.0;{digest}\ngoogletest;https://github.com/google/googletest/archive/v1.17.0.zip;{digest}\n",
        "ci/deps.txt": "cmake\nninja-build\n"})  # fmt: skip
    assert _found(tmp_path) == {"github/abseil/abseil-cpp@20250814.0": "20250814.0", "nuget/Microsoft.Direct3D.D3D12@1.621.0": "1.621.0"}


def test_versions_and_addresses_for_a_shell(tmp_path: Path) -> None:
    _write(tmp_path, {"cpp/thirdparty/versions.txt": f"""
ARROW_ZSTD_BUILD_VERSION=v1.6.0
ARROW_ZSTD_BUILD_SHA256_CHECKSUM={"b" * 64}
ARROW_BOOST_BUILD_VERSION=1.92.0
ARROW_GTEST_BUILD_VERSION=1.17.0
DEPENDENCIES=(
  "ARROW_ZSTD_URL zstd-${{ARROW_ZSTD_BUILD_VERSION}}.tar.gz https://github.com/facebook/zstd/archive/${{ARROW_ZSTD_BUILD_VERSION}}.tar.gz"
  "ARROW_BOOST_URL boost-${{ARROW_BOOST_BUILD_VERSION}}.tar.gz https://archives.boost.io/boost_${{ARROW_BOOST_BUILD_VERSION//./_}}.tar.gz"
  "ARROW_GTEST_URL gtest-${{ARROW_GTEST_BUILD_VERSION}}.tar.gz https://github.com/google/googletest/archive/v${{ARROW_GTEST_BUILD_VERSION}}.tar.gz"
)
"""})  # fmt: skip
    assert _found(tmp_path) == {"github/facebook/zstd@v1.6.0": "1.6.0", "generic/boost@1.92.0": "1.92.0"}


def test_sources_of_julia(tmp_path: Path) -> None:
    commit = "c" * 40
    _write(tmp_path, {
        "deps/curl.version": "# -*- makefile -*-\nCURL_JLL_NAME := LibCURL\nCURL_VER := 8.24.0\n", "deps/clang.version": "CLANG_JLL_NAME := Clang\nCLANG_JLL_VER := 23.1.4+5\n",
        "deps/libuv.version": f"LIBUV_VER := 2\nLIBUV_BRANCH=julia-uv2-1.53.1\nLIBUV_SHA1={commit}\n", "deps/libuv.mk": "LIBUV_GIT_URL:=https://github.com/JuliaLang/libuv.git\n",
        "stdlib/Tar.version": f"TAR_BRANCH = master\nTAR_SHA1 = {commit}\nTAR_GIT_URL := https://github.com/JuliaIO/Tar.jl.git\n", "app.version": "1.2.3\n",
    })  # fmt: skip
    assert _found(tmp_path) == {"generic/curl@8.24.0": "8.24.0", f"github/julialang/libuv@{commit}": "1.53.1", f"github/juliaio/tar.jl@{commit}": commit}


def test_scripts_that_mediawiki_copies(tmp_path: Path) -> None:
    _write(tmp_path, {"resources/lib/foreign-resources.yaml": """
CLDRPluralRuleParser:
  version: 1.6.5
  purl: pkg:npm/santhoshtr/CLDRPluralRuleParser@1.6.5
  license: MIT
  src: https://registry.npmjs.org/cldrpluralruleparser/-/cldrpluralruleparser-1.6.5.tgz
  integrity: sha384-2X605FbWe/KeH5YGArppcb6YNh94K20RVin0MdFjIZpTE79G0LW9CHhIdJhL0ReK
jquery:
  version: 3.7.1
  files:
    jquery.js:
      src: https://code.jquery.com/jquery-3.7.1.js
i18n:
  version: 1.0.10
  purl: pkg:github/wikimedia/jquery.i18n@1.0.10
own: {type: doc-only}
"""})
    assert _found(tmp_path) == {"npm/cldrpluralruleparser@1.6.5": "1.6.5", "npm/jquery@3.7.1": "3.7.1", "github/wikimedia/jquery.i18n@1.0.10": "1.0.10"}


def test_what_cmake_scripts_below_the_root_fetch(tmp_path: Path) -> None:
    """ONNX Runtime has its CMake project in ``cmake/``, and one script for each library in ``cmake/external``."""
    files = {
        "cmake/CMakeLists.txt": "include(external/dnnl.cmake)",
        "cmake/external/dnnl.cmake": """
            set(DNNL_URL https://github.com/oneapi-src/onednn.git)
            set(DNNL_TAG v3.0.1)
            ExternalProject_Add(project_dnnl GIT_REPOSITORY ${DNNL_URL} GIT_TAG ${DNNL_TAG} UPDATE_COMMAND "")
            ExternalProject_Add(empty GIT_REPOSITORY "" UPDATE_COMMAND "")
        """,
        "cmake/fuzz.cmake": "ExternalProject_Add(libprotobuf-mutator GIT_REPOSITORY https://github.com/google/libprotobuf-mutator GIT_TAG v1.4)",
        "third_party/other/cmake/x.cmake": "ExternalProject_Add(x GIT_REPOSITORY https://github.com/fmtlib/fmt GIT_TAG 10.2.1)",
        "tests/CMakeLists.txt": "FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json GIT_TAG v3.11.3)",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    found = [c.purl for listing in read_formats(tmp_path) if listing.label == "CMake" for c in listing.components]
    assert found == ["pkg:github/oneapi-src/onednn@v3.0.1"]
