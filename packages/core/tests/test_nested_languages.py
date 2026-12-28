"""A repository's other languages, whose lockfiles are in subfolders, are part of the product too."""

from __future__ import annotations

from pathlib import Path

from sbombox_core.generate import detect_ecosystem, missing_lockfiles

from .test_package_sources import _write


def test_lockfiles_in_subfolders_add_their_language(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": "{}", "package-lock.json": "{}", "mobile/pubspec.lock": "", "mobile/ios/Podfile.lock": "",
        "machine-learning/uv.lock": "", "native/core/Cargo.lock": "", "server/Api/Api.csproj": "<Project/>",
        "jobs/build.gradle.kts": "",
    })  # fmt: skip
    found = detect_ecosystem(tmp_path)
    assert found[0] == "npm"
    assert sorted(found) == ["cargo", "cocoapods", "maven", "npm", "nuget", "pub", "pypi"]
    assert missing_lockfiles(tmp_path, found) == []


def test_tests_examples_and_copied_code_do_not(tmp_path: Path) -> None:
    _write(tmp_path, {
        "go.mod": "module a\n", "go.sum": "",
        **{f"{folder}/Cargo.lock": "" for folder in (
            "tests/x", "docs", "examples/rust", "vendor/a", "third_party/b", "node_modules/c", "e2e", "pkg/testdata", ".hidden",
        )},
    })  # fmt: skip
    assert detect_ecosystem(tmp_path) == ["golang"]


def test_a_missing_lockfile_is_still_reported_for_the_projects_own_language(tmp_path: Path) -> None:
    _write(tmp_path, {"package.json": "{}", "tool/Cargo.lock": ""})
    assert missing_lockfiles(tmp_path, detect_ecosystem(tmp_path)) == ["npm"]


def test_nothing_known_is_generic(tmp_path: Path) -> None:
    _write(tmp_path, {"README.md": ""})
    assert detect_ecosystem(tmp_path) == ["generic"]
