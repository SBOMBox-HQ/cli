"""A NuGet package that keeps its licence in a file: only that file is downloaded, and only a licence we recognise is used."""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import httpx
import pytest
from sbombox_core.enrich.client import RegistryClient
from sbombox_core.enrich.registries import lookup
from sbombox_core.generate.installed import InstalledPackages
from sbombox_core.generate.sources import ProjectFiles

MIT = (
    "MIT License\n\nCopyright (c) 2026 Someone\n\nPermission is hereby granted, free of charge, to any person obtaining a "
    'copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction'
)
MICROSOFT = "\ufeffMICROSOFT SOFTWARE LICENSE TERMS\r\nMICROSOFT VISUAL STUDIO ADD-ONs"


def _nuspec(license_: str) -> str:
    return f"<package><metadata><id>A</id><version>1.0.0</version><authors>Someone</authors>{license_}</metadata></package>"


def _package(name: str, text: str, padding: int = 0) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as packed:
        packed.writestr(name, text)
        packed.writestr("lib/a.dll", os.urandom(padding))
    return held.getvalue()


def _license(
    nuspec: str, package: bytes = b"", *, parts: bool = True, linked: str = ""
) -> tuple[list[str], int, list[str]]:
    """The licence found, how much of the package was downloaded, and the other hosts asked."""
    sent, others = [0], []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "raw.githubusercontent.com":
            others.append(str(request.url))
            return httpx.Response(200, text=linked)
        if request.url.path.endswith(".nuspec"):
            return httpx.Response(200, text=nuspec)
        if not request.url.path.endswith("/a.1.0.0.nupkg"):
            return httpx.Response(404)
        if not parts:
            return httpx.Response(200, content=package)
        first, _, last = request.headers["Range"].removeprefix("bytes=").partition("-")
        start = int(first) if first else max(0, len(package) - int(last))
        end = min(int(last), len(package) - 1) if first else len(package) - 1
        sent[0] += end + 1 - start
        place = {"Content-Range": f"bytes {start}-{end}/{len(package)}"}
        return httpx.Response(206, content=package[start : end + 1], headers=place)

    with RegistryClient(httpx.Client(transport=httpx.MockTransport(answer))) as client:
        return lookup("nuget", None, "A", "1.0.0", client, {"license"}).licenses, sent[0], others


def test_only_the_licence_of_a_large_package_is_downloaded() -> None:
    package = _package("docs/LICENSE.txt", MIT, padding=3_000_000)
    found, sent, _ = _license(_nuspec('<license type="file">docs\\License.txt</license>'), package)
    assert found == ["MIT"]
    assert sent < 200_000


@pytest.mark.parametrize(
    ("text", "expected"), [(MICROSOFT, ["Microsoft Software License Terms"]), ("Ask us about our terms.", [])]
)
def test_terms_without_an_id_are_named_only_if_they_are_known(text: str, expected: list[str]) -> None:
    assert _license(_nuspec('<license type="file">LICENSE</license>'), _package("LICENSE", text))[0] == expected


@pytest.mark.parametrize(
    "package",
    [b"", b"not a zip file", _package("other.txt", MIT), _package("LICENSE", MIT)[:-40]],
    ids=["empty", "not a zip file", "without the file", "cut short"],
)
def test_a_package_that_cannot_be_read_has_no_licence(package: bytes) -> None:
    assert _license(_nuspec('<license type="file">LICENSE</license>'), package or b"x")[0] == []


def test_a_server_that_only_sends_whole_files_is_not_waited_for() -> None:
    found = _license(_nuspec('<license type="file">LICENSE</license>'), _package("LICENSE", MIT), parts=False)
    assert found[0] == []


@pytest.mark.parametrize(
    ("url", "asked"),
    [
        (
            "https://github.com/acme/a/blob/master/LICENSE.TXT",
            ["https://raw.githubusercontent.com/acme/a/master/LICENSE.TXT"],
        ),
        (
            "https://raw.githubusercontent.com/acme/a/v1/License",
            ["https://raw.githubusercontent.com/acme/a/v1/License"],
        ),
        ("https://licences.acme.test/LICENSE", []),
    ],
)
def test_a_link_to_a_licence_file_on_github_is_read(url: str, asked: list[str]) -> None:
    found, _, others = _license(_nuspec(f"<licenseUrl>{url}</licenseUrl>"), linked=MIT)
    assert others == asked
    assert found == (["MIT"] if asked else [])


def test_the_licence_file_of_an_installed_package_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NUGET_PACKAGES", str(tmp_path / "packages"))
    folder = tmp_path / "packages" / "a" / "1.0.0"
    folder.mkdir(parents=True)
    (tmp_path / "secret.txt").write_text(MIT)
    (folder / "LICENSE.txt").write_text(MIT)
    for path, expected in (("LICENSE.txt", ["MIT"]), ("..\\..\\..\\secret.txt", []), ("missing", [])):
        (folder / "a.nuspec").write_text(_nuspec(f'<license type="file">{path}</license>'))
        found = InstalledPackages(ProjectFiles(tmp_path)).facts("nuget", None, "A", "1.0.0")
        assert found is not None and found[0].licenses == expected


def test_a_licence_file_the_description_does_not_mention_is_read() -> None:
    link = _nuspec("<licenseUrl>http://go.microsoft.com/fwlink/?LinkId=329770</licenseUrl>")
    terms = _package("dotnet_library_license.txt", MICROSOFT)
    assert _license(link, terms)[0] == ["Microsoft Software License Terms"]
    assert _license(link, _package("ThirdPartyNotices.txt", MIT))[0] == []
    assert _license(link, _package("lib/LICENSE", MIT))[0] == []


@pytest.mark.parametrize(
    ("url", "known"),
    [
        ("https://www.visualstudio.com/en-us/support/legal/mt736442", True),
        ("https://aka.ms/AA43ofb", True),
        ("http://go.microsoft.com/fwlink/?LinkId=529443", True),
        ("http://go.microsoft.com/fwlink/?LinkId=329770", False),
        ("https://evil.test/https://aka.ms/AA43ofb", False),
    ],
)
def test_links_to_microsofts_terms_are_known(url: str, known: bool) -> None:
    assert _license(_nuspec(f"<licenseUrl>{url}</licenseUrl>"))[0] == (
        ["Microsoft Software License Terms"] if known else []
    )


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("By accessing the Duende Products code here, you are agreeing to these terms", "Duende Software License"),
        ("SQLite is Public Domain\nhttps://sqlite.org/copyright.html", "Public Domain"),
        ("Nothing here is in the public domain. All rights reserved.", None),
    ],
)
def test_terms_that_have_no_spdx_id(text: str, name: str | None) -> None:
    found = _license(_nuspec('<license type="file">LICENSE</license>'), _package("LICENSE", text))[0]
    assert found == ([name] if name else [])


COMMIT = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("says", "asked"),
    [
        (f'<repository url="https://github.com/acme/a.git" commit="{COMMIT}"/>', [f"acme/a/{COMMIT}/LICENSE"]),
        ("<projectUrl>https://github.com/acme/a</projectUrl>", ["acme/a/v1.0.0/LICENSE"]),
        ("<licenseUrl>https://github.com/acme/a</licenseUrl>", ["acme/a/v1.0.0/LICENSE"]),
        # Terms of its own, or a licence file we do not recognise, are not overruled by the repository.
        ("<licenseUrl>https://acme.test/eula</licenseUrl><projectUrl>https://github.com/acme/a</projectUrl>", []),
        ('<license type="file">EULA.txt</license><projectUrl>https://github.com/acme/a</projectUrl>', []),
        ("<projectUrl>https://gitlab.com/acme/a</projectUrl>", []),
    ],
)
def test_the_licence_of_the_repository_at_that_release_comes_last(says: str, asked: list[str]) -> None:
    found, _, others = _license(_nuspec(says), linked=MIT)
    assert others == [f"https://raw.githubusercontent.com/{a}" for a in asked]
    assert found == (["MIT"] if asked else [])
