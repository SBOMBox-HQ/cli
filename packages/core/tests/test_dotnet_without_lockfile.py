"""A .NET project without packages.lock.json is followed to everything it brings, as NuGet would, without the SDK."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.generate.complete import SOURCE_PROPERTY, CompletionDetails, complete_sbom
from sbombox_core.generate.dotnet import Range, _framework, _nearest, _order, read_dotnet_project
from sbombox_core.generate.dotnet_frameworks import framework_version
from sbombox_core.generate.lockfiles import manifest_root
from sbombox_core.generate.sources import PackageSources, ProjectFiles

from .test_package_sources import _sbom, _write


def _nuspec(*dependencies: str, more: str = "", **groups: list[str]) -> str:
    """``"name version"`` for every framework, or by framework with ``net8_0=[...]``."""

    def items(wanted: Any) -> str:
        return "".join(f'<dependency id="{d.split(" ")[0]}" version="{d.partition(" ")[2]}"/>' for d in wanted)

    listed = "".join(
        f'<group targetFramework="{k.replace("_", ".")}">{items(v)}</group>' for k, v in groups.items()
    ) or items(dependencies)
    return (
        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
        f"<authors>Acme</authors>{more}<dependencies>{listed}</dependencies></metadata></package>"
    )


def _project(*items: str, framework: str = "net8.0", sdk: str = "Microsoft.NET.Sdk", more: str = "") -> str:
    tag = "TargetFrameworks" if ";" in framework else "TargetFramework"
    return (
        f'<Project Sdk="{sdk}"><PropertyGroup><{tag}>{framework}</{tag}>{more}</PropertyGroup>'
        f"<ItemGroup>{''.join(items)}</ItemGroup></Project>"
    )


def _uses(name: str, version: str | None = None, more: str = "") -> str:
    stated = f' Version="{version}"' if version else ""
    return f'<PackageReference Include="{name}"{stated} {more}/>'


def _resolve(
    root: Path, nuget: dict[str, str], *, private: tuple[str, ...] = (), registry: bool = True, purls: Any = ()
) -> tuple[dict[str, str], CompletionDetails, set[str], Any]:
    """Name -> version in the completed SBOM when nuget.org has ``nuget``, and which addresses were asked."""
    specs = {}
    versions: dict[str, list[str]] = {}
    for coordinates, text in nuget.items():
        name, version = coordinates.lower().split(" ")
        specs[f"/v3-flatcontainer/{name}/{version}/{name}.nuspec"] = text
        versions.setdefault(f"/v3-flatcontainer/{name}/index.json", []).append(version)
    asked: set[str] = set()

    def answer(request: httpx.Request) -> httpx.Response:
        asked.add(request.url.path)
        if request.url.path in specs:
            return httpx.Response(200, text=specs[request.url.path])
        if request.url.path in versions:
            return httpx.Response(200, json={"versions": versions[request.url.path]})
        return httpx.Response(404)

    sbom = _sbom(list(purls))
    files = ProjectFiles(root)
    sources = PackageSources(files, private=private)
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        details = complete_sbom(sbom, root, ["nuget"], registry=registry, client=client, files=files, sources=sources)
    found = {c.name: c.version for c in sbom.components if (c.purl or "").startswith("pkg:nuget/")}
    return found, details, asked, sbom


@pytest.fixture(autouse=True)
def _no_packages_on_this_machine(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NUGET_PACKAGES", str(tmp_path_factory.mktemp("packages")))


def test_the_lowest_version_that_fits_all_requests_is_used_and_the_projects_own_wins(tmp_path: Path) -> None:
    _write(tmp_path, {"App.csproj": _project(_uses("A", "1.0"), _uses("B", "2.0.0"), _uses("Pinned", "3.0.0"))})
    found, details, _, sbom = _resolve(tmp_path, {
        "A 1.0.0": _nuspec("Shared 1.1.0", "Pinned 1.0.0"), "B 2.0.0": _nuspec("Shared 1.3.0"),
        "Shared 1.1.0": _nuspec("OnlyOfTheOld 1.0.0"), "Shared 1.3.0": _nuspec("Deep [2.0.0, 3.0.0)"),
        "Shared 1.9.0": _nuspec(), "Deep 2.0.0": _nuspec(), "Pinned 3.0.0": _nuspec(), "OnlyOfTheOld 1.0.0": _nuspec(),
    })  # fmt: skip
    assert found == {"A": "1.0.0", "B": "2.0.0", "Pinned": "3.0.0", "Shared": "1.3.0", "Deep": "2.0.0"}
    assert (details.resolved, details.from_build_files, details.unread) == ([".NET"], 5, 0)
    links = {d.ref: d.depends_on for d in sbom.dependencies}
    assert links["pkg:nuget/Shared@1.3.0"] == ["pkg:nuget/Deep@2.0.0"]
    assert {c.properties[SOURCE_PROPERTY] for c in sbom.components if c.name in found} == {"App.csproj"}


def test_central_versions_shared_settings_and_referenced_projects_count(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Directory.Packages.props": "<Project><PropertyGroup><ManagePackageVersionsCentrally>true"
        "</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup>"
        '<PackageVersion Include="Log" Version="$(LogVersion)"/><PackageVersion Include="Json" Version="5.0.0"/>'
        '<GlobalPackageReference Include="Style" Version="1.0.0"/></ItemGroup></Project>',
        "Directory.Build.props": "<Project><PropertyGroup><LogVersion>4.2.0</LogVersion></PropertyGroup></Project>",
        "src/App/App.csproj": _project(_uses("Log"), '<ProjectReference Include="..\\Lib\\Lib.csproj"/>'),
        "src/Lib/Lib.csproj": _project(_uses("Json"), _uses("Tool", "1.0.0", 'PrivateAssets="all"'), framework="netstandard2.0"),
        "tests/App.Tests/App.Tests.csproj": _project(_uses("xunit", "2.0.0"), _uses("Mock", "1.0.0")),
    })  # fmt: skip
    found, _, asked, sbom = _resolve(tmp_path, {k: _nuspec() for k in (
        "Log 4.2.0", "Json 5.0.0", "Tool 1.0.0", "Style 1.0.0", "Mock 1.0.0", "xunit 2.0.0",
    )})  # fmt: skip
    assert found == {"Log": "4.2.0", "Json": "5.0.0", "Tool": "1.0.0", "Style": "1.0.0"}
    assert {c.name: c.scope for c in sbom.components if c.name in found} == {
        "Log": "required", "Json": "required", "Tool": "optional", "Style": "optional",
    }  # fmt: skip
    assert not any("mock" in path for path in asked)


def test_conditions_are_followed_for_each_framework(tmp_path: Path) -> None:
    old = '<ItemGroup Condition="\'$(TargetFramework)\' == \'net48\'"><PackageReference Include="Old" Version="1.0.0"/></ItemGroup>'
    debug = '<ItemGroup Condition=" \'$(Configuration)\' == \'Debug\' "><PackageReference Include="Debug" Version="1.0.0"/></ItemGroup>'
    new = (
        "<ItemGroup Condition=\"$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)', 'net8.0'))\">"
        '<PackageReference Include="New" Version="1.0.0"/></ItemGroup>'
    )
    text = _project(_uses("Both", "1.0.0"), framework="net48;net9.0").replace(
        "</Project>", old + debug + new + "</Project>"
    )
    _write(tmp_path, {"App.csproj": text})
    found, *_ = _resolve(tmp_path, {
        "Both 1.0.0": _nuspec(net462=["ForOld 1.0.0"], net8_0=["ForNew 1.0.0"], netstandard2_0=["ForNeither 1.0.0"]),
        **{k: _nuspec() for k in ("Old 1.0.0", "New 1.0.0", "ForOld 1.0.0", "ForNew 1.0.0", "Debug 1.0.0")},
    })  # fmt: skip
    assert set(found) == {"Both", "Old", "New", "ForOld", "ForNew"}


def test_what_the_framework_contains_is_left_out_from_dotnet_10_on(tmp_path: Path) -> None:
    nuget = {
        "A 1.0.0": _nuspec("System.Text.Json 8.0.0", "Microsoft.Extensions.Options 9.0.0"),
        "System.Text.Json 8.0.0": _nuspec(), "Microsoft.Extensions.Options 9.0.0": _nuspec(),
    }  # fmt: skip
    cases = [
        (_project(_uses("A", "1.0.0"), framework="net8.0"), {"A", "System.Text.Json", "Microsoft.Extensions.Options"}),
        (_project(_uses("A", "1.0.0"), framework="net10.0"), {"A", "Microsoft.Extensions.Options"}),
        (_project(_uses("A", "1.0.0"), framework="net10.0", sdk="Microsoft.NET.Sdk.Web"), {"A"}),
    ]
    for text, expected in cases:
        _write(tmp_path, {"App.csproj": text})
        assert set(_resolve(tmp_path, nuget)[0]) == expected


def test_private_packages_are_listed_but_never_asked_about(tmp_path: Path) -> None:
    _write(tmp_path, {
        "App.csproj": _project(_uses("Acme.Billing", "1.0.0"), _uses("Public", "1.0.0"), _uses("Listed", "1.0.0")),
        "nuget.config": "<configuration><packageSources><clear/>"
        '<add key="nuget.org" value="https://api.nuget.org/v3/index.json"/>'
        '<add key="acme" value="https://nuget.acme.test/v3/index.json"/></packageSources><packageSourceMapping>'
        '<packageSource key="nuget.org"><package pattern="*"/></packageSource>'
        '<packageSource key="acme"><package pattern="Acme.*"/></packageSource></packageSourceMapping></configuration>',
    })  # fmt: skip
    nuget = {
        "Public 1.0.0": _nuspec("Acme.Core 2.0.0"),
        "Acme.Billing 1.0.0": _nuspec("Wrong 1.0.0"),
        "Listed 1.0.0": _nuspec(),
    }
    found, _, asked, _ = _resolve(tmp_path, nuget, private=("listed",))
    assert found == {"Acme.Billing": "1.0.0", "Public": "1.0.0", "Listed": "1.0.0", "Acme.Core": "2.0.0"}
    assert not any("acme" in path or "listed" in path for path in asked)


def test_a_restored_copy_answers_for_private_packages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "packages", {"acme.billing/1.0.0/acme.billing.nuspec": _nuspec("Public 1.0.0")})
    _write(tmp_path / "app", {"App.csproj": _project(_uses("Acme.Billing", "1.0.0"))})
    monkeypatch.setenv("NUGET_PACKAGES", str(tmp_path / "packages"))
    found, _, asked, _ = _resolve(tmp_path / "app", {"Public 1.0.0": _nuspec()}, private=("acme.*",))
    assert found == {"Acme.Billing": "1.0.0", "Public": "1.0.0"}
    assert not any("acme" in path for path in asked)


def test_projects_with_a_lockfile_keep_it_and_others_are_resolved(tmp_path: Path) -> None:
    lock = {"version": 1, "dependencies": {"net8.0": {
        "Locked": {"type": "Direct", "requested": "[1.0.0, )", "resolved": "1.5.0"},
    }}}  # fmt: skip
    _write(tmp_path, {
        "a/A.csproj": _project(_uses("Locked", "1.0.0")), "a/packages.lock.json": json.dumps(lock),
        "b/B.csproj": _project(_uses("Free", "1.0.0")),
    })  # fmt: skip
    found, *_ = _resolve(
        tmp_path,
        {"Free 1.0.0": _nuspec(), "Locked 1.0.0": _nuspec()},
        purls=["pkg:nuget/Locked@1.5.0", "pkg:nuget/Free@0.0.0"],
    )
    assert found == {"Locked": "1.5.0", "Free": "1.0.0"}


def test_a_version_that_cannot_be_told_is_counted_and_not_guessed(tmp_path: Path) -> None:
    _write(tmp_path, {"App.csproj": _project(_uses("Known", "1.0.0"), _uses("Unknown", "$(FromTheBuildServer)"))})
    found, details, *_ = _resolve(tmp_path, {"Known 1.0.0": _nuspec()})
    assert (found, details.unread) == ({"Known": "1.0.0"}, 1)


def test_packages_config_lists_everything_itself(tmp_path: Path) -> None:
    _write(tmp_path, {
        "Old.csproj": '<Project ToolsVersion="15.0"><PropertyGroup><TargetFrameworkVersion>v4.8</TargetFrameworkVersion>'
        "</PropertyGroup></Project>",
        "packages.config": '<packages><package id="Json" version="12.0.0.0"/>'
        '<package id="Build" version="1.0" developmentDependency="true"/></packages>',
    })  # fmt: skip
    found, *_, sbom = _resolve(tmp_path, {})
    assert found == {"Json": "12.0.0", "Build": "1.0.0"}
    assert {c.name for c in sbom.components if c.scope == "optional"} == {"Build"}


def test_nothing_is_asked_without_lookups(tmp_path: Path) -> None:
    _write(tmp_path, {"App.csproj": _project(_uses("A", "1.0.0"))})
    _, details, asked, _ = _resolve(tmp_path, {}, registry=False)
    assert (details.resolved, asked) == ([], set())


def test_imports_outside_the_project_and_loops_are_not_followed(tmp_path: Path) -> None:
    outside = '<Project><ItemGroup><PackageReference Include="Outside" Version="1.0.0"/></ItemGroup></Project>'
    loop = '<Import Project="../secret.props"/><Import Project="again.props"/>'
    _write(tmp_path, {
        "secret.props": outside, "app/again.props": '<Project><Import Project="again.props"/></Project>',
        "app/App.csproj": _project(_uses("A", "1.0.0")).replace("</Project>", loop + "</Project>"),
    })  # fmt: skip
    project = read_dotnet_project(ProjectFiles(tmp_path / "app"))
    assert project is not None
    assert [list(t.packages) for t in project.targets] == [["a"]]


@pytest.mark.parametrize(("text", "inside", "outside"), [
    ("1.0", ["1.0.0", "2.0.0"], ["0.9.0", "1.0.0-beta"]),
    ("[1.0]", ["1.0.0"], ["1.0.1"]),
    ("(1.0,2.0]", ["1.0.1", "2.0.0"], ["1.0.0", "2.0.1"]),
    ("[1.0,2.0)", ["1.0.0", "1.9.9"], ["2.0.0"]),
    ("(,2.0]", ["0.1.0"], ["2.0.1"]),
])  # fmt: skip
def test_version_ranges(text: str, inside: list[str], outside: list[str]) -> None:
    wanted = Range.read(text)
    assert wanted is not None
    assert all(v in wanted for v in inside)
    assert not any(v in wanted for v in outside)


def test_versions_and_frameworks_are_ordered_as_nuget_does() -> None:
    versions = ["1.0.0-alpha", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.0.0.1", "1.0.1", "1.10.0"]
    assert sorted(reversed(versions), key=_order) == versions
    assert Range.read("$(Version)") is None
    offered = ["net462", "netstandard2.0", "net6.0", ".NETCoreApp3.1", "net9.0", "net8.0-windows7.0"]
    for target, expected in (
        ("net8.0", "net6.0"), ("net8.0-windows10.0", "net8.0-windows7.0"), ("net48", "net462"),
        ("netstandard2.1", "netstandard2.0"), ("netcoreapp3.1", ".NETCoreApp3.1"), ("netstandard1.6", None),
    ):  # fmt: skip
        framework = _framework(target)
        assert framework is not None
        assert _nearest(offered, framework) == expected


def test_what_frameworks_contain() -> None:
    assert framework_version("System.Text.Json", "core", (10, 0)) == "10.0.32767"
    assert framework_version("microsoft.extensions.http", "core", (10, 0)) is None
    assert framework_version("microsoft.extensions.http", "core", (10, 0), web=True) == "10.0.32767"
    assert framework_version("runtime.any.System.Runtime", "core", (8, 0)) == "4.3.32767"
    assert framework_version("runtime.osx.10.10-x64.CoreCompat.System.Drawing", "core", (8, 0)) is None
    assert framework_version("Newtonsoft.Json", "core", (10, 0), web=True) is None


def test_the_checksum_comes_from_nuget_orgs_catalogue(tmp_path: Path) -> None:
    from sbombox_core.enrich.client import RegistryClient
    from sbombox_core.enrich.registries import lookup

    entry = "https://api.nuget.org/v3/catalog0/data/2023.03.08.07.46.17/a.1.0.0.json"
    answers = {
        "https://api.nuget.org/v3-flatcontainer/a/1.0.0/a.nuspec": httpx.Response(200, text=_nuspec()),
        "https://api.nuget.org/v3/registration5-gz-semver2/a/1.0.0.json": httpx.Response(200, json={"catalogEntry": entry}),
        entry: httpx.Response(200, json={
            "packageHash": base64.b64encode(b"\x01" * 64).decode(), "packageHashAlgorithm": "SHA512",
        }),
    }  # fmt: skip
    transport = httpx.MockTransport(lambda r: answers.get(str(r.url), httpx.Response(404)))
    with httpx.Client(transport=transport) as client, RegistryClient(client) as http:
        assert lookup("nuget", None, "A", "1.0.0", http, {"hash"}).hash == ("SHA-512", "01" * 64)
        answers["https://api.nuget.org/v3/registration5-gz-semver2/b/1.0.0.json"] = httpx.Response(
            200, json={"catalogEntry": "https://elsewhere.test/v3/catalog0/data/1/b.json"}
        )
        assert lookup("nuget", None, "B", "1.0.0", http, {"hash"}).hash is None


def test_a_build_project_beside_the_solution_does_not_name_the_software(tmp_path: Path) -> None:
    _write(tmp_path, {"Build.csproj": _project(), "Product.slnx": "<Solution/>"})
    root = manifest_root(tmp_path, ["nuget"])
    assert root is not None
    assert root.name == "Product"
