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
        "https://api.nuget.org/v3-flatcontainer/a/1.0.0/a.1.0.0.nupkg": httpx.Response(200),
        "https://api.nuget.org/v3-flatcontainer/b/1.0.0/b.1.0.0.nupkg": httpx.Response(200),
        "https://api.nuget.org/v3-flatcontainer/c/1.0.0/c.1.0.0.nupkg": httpx.Response(
            200, headers={"x-ms-meta-SHA512": base64.b64encode(b"\x02" * 64).decode()}
        ),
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
        # Most files say it themselves, which takes one quick request.
        assert lookup("nuget", None, "C", "1.0.0", http, {"hash"}).hash == ("SHA-512", "02" * 64)


def test_a_build_project_beside_the_solution_does_not_name_the_software(tmp_path: Path) -> None:
    _write(tmp_path, {"Build.csproj": _project(), "Product.slnx": "<Solution/>"})
    root = manifest_root(tmp_path, ["nuget"])
    assert root is not None
    assert root.name == "Product"


def test_a_framework_that_a_build_tool_sets_does_not_hide_the_packages(tmp_path: Path) -> None:
    arcade = '<Project><Import Project="Sdk.props" Sdk="Microsoft.DotNet.Arcade.Sdk"/></Project>'
    _write(tmp_path, {
        "global.json": '{"sdk": {"version": "9.0.100"}, "msbuild-sdks": {"Microsoft.DotNet.Arcade.Sdk": "10.0.0-beta.1"}}',
        "Directory.Build.props": arcade,
        "src/A/MyA.csproj": _project(_uses("A", "1.0.0"), framework="$(NetCurrent)"),
        "src/B/MyB.csproj": _project(_uses("B", "1.0.0"), framework="$(NetFrameworkMinimum);$(NetMinimum)"),
        "src/C/MyC.csproj": _project(_uses("C", "1.0.0"), framework="$(SetElsewhere)"),
        "test/T/T.Tests.csproj": _project(_uses("Mock", "1.0.0"), framework="$(NetCurrent)"),
    })  # fmt: skip
    (tmp_path / "eng").mkdir()
    (tmp_path / "eng/Versions.props").write_text("<Project><PropertyGroup><DVersion>4.0.0</DVersion></PropertyGroup></Project>")
    _write(tmp_path, {"src/D/MyD.csproj": _project(_uses("D", "$(DVersion)"), framework="net462")})
    needs = _nuspec(net8_0=["Of8 1.0.0"], net9_0=["Of9 1.0.0"], net10_0=["Of10 1.0.0"], net462=["Of462 1.0.0"])
    found, _, _, _ = _resolve(tmp_path, {
        **{f"{n} 1.0.0": needs for n in "ABC"}, **{f"Of{n} 1.0.0": _nuspec() for n in ("8", "9", "10", "462")}, "D 4.0.0": _nuspec(),
    })  # fmt: skip
    assert found.keys() - {"Microsoft.DotNet.Arcade.Sdk"} == {"A", "B", "C", "D", "Of10", "Of8", "Of462", "Of9"}
    targets = {t.path.stem: t.framework.version for t in read_dotnet_project(ProjectFiles(tmp_path)).targets}
    assert targets["MyA"] == (10, 0) and targets["MyC"] == (9, 0)


def test_the_feeds_of_a_package_are_those_of_the_projects_that_use_it(tmp_path: Path) -> None:
    def feeds(address: str) -> str:
        return f'<configuration><packageSources><clear/><add key="f" value="{address}"/></packageSources></configuration>'

    _write(tmp_path, {
        "NuGet.config": feeds("https://pkgs.dev.azure.com/dnceng/public/_packaging/dotnet-public/nuget/v3/index.json"),
        "src/App/App.csproj": _project(_uses("Open", "1.0.0"), _uses("Both", "1.0.0")),
        "eng/internal/NuGet.config": feeds("https://pkgs.dev.azure.com/acme/_packaging/internal/nuget/v3/index.json"),
        "eng/internal/Tools.csproj": _project(_uses("Acme.Secret", "1.0.0"), _uses("Both", "1.0.0")),
    })  # fmt: skip
    found, _, asked, _ = _resolve(tmp_path, {
        "Open 1.0.0": _nuspec("Brought 1.0.0"), "Brought 1.0.0": _nuspec(), "Both 1.0.0": _nuspec(), "Acme.Secret 1.0.0": _nuspec(),
    })  # fmt: skip
    assert found.keys() == {"Open", "Brought", "Both", "Acme.Secret"}
    assert not any("secret" in path.lower() for path in asked)
    assert {n for n in ("open", "brought", "both") if f"/v3-flatcontainer/{n}/1.0.0/{n}.nuspec" in asked} == {"open", "brought", "both"}


def test_a_version_that_only_another_public_feed_has_is_kept_and_followed(tmp_path: Path) -> None:
    feed = "https://pkgs.dev.azure.com/dnceng/public/_packaging/tools/nuget/v3/index.json"
    _write(tmp_path, {
        "NuGet.config": f'<configuration><packageSources><clear/><add key="f" value="{feed}"/></packageSources></configuration>',
        "App.csproj": _project(_uses("Early", "2.0.0-preview.1"), _uses("Gone", "1.0.0")),
    })  # fmt: skip

    def answer(request: httpx.Request) -> httpx.Response:
        if str(request.url) == feed:
            return httpx.Response(200, json={"resources": [{"@type": "PackageBaseAddress/3.0.0", "@id": "https://pkgs.dev.azure.com/dnceng/public/flat/"}]})  # noqa: E501
        return {
            "/dnceng/public/flat/early/2.0.0-preview.1/early.nuspec": httpx.Response(200, text=_nuspec("Brought 1.0.0")),
            "/v3-flatcontainer/early/index.json": httpx.Response(200, json={"versions": ["1.0.0", "3.0.0"]}),
            "/v3-flatcontainer/gone/index.json": httpx.Response(200, json={"versions": ["1.5.0"]}),
            "/v3-flatcontainer/brought/1.0.0/brought.nuspec": httpx.Response(200, text=_nuspec()),
        }.get(request.url.path, httpx.Response(404))

    sbom = _sbom([])
    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        complete_sbom(sbom, tmp_path, ["nuget"], registry=True, client=client)
    assert {(c.name, c.version) for c in sbom.components if c.name != "app"} == {("Early", "2.0.0-preview.1"), ("Gone", "1.5.0"), ("Brought", "1.0.0")}  # noqa: E501


def test_one_reference_can_name_several_packages(tmp_path: Path) -> None:
    _write(tmp_path, {"App.csproj": _project(_uses("One; Two", "1.0.0"))})
    assert _resolve(tmp_path, {"One 1.0.0": _nuspec(), "Two 1.0.0": _nuspec()})[0].keys() == {"One", "Two"}


def test_a_feed_that_had_the_version_is_asked_first(tmp_path: Path) -> None:
    feeds = [f"https://pkgs.dev.azure.com/dnceng/public/_packaging/{n}/nuget/v3/index.json" for n in ("a", "dotnet9", "dotnet12", "z")]
    listed = "".join(f'<add key="{i}" value="{f}"/>' for i, f in enumerate(feeds))
    _write(tmp_path, {"NuGet.config": f"<configuration><packageSources><clear/>{listed}</packageSources></configuration>"})
    sources = PackageSources(ProjectFiles(tmp_path))
    assert sources.nuget_feeds("X", None, "12.0.0-alpha.1")[0] == feeds[2]
    sources.nuget_found("Y", "12.0.0-alpha.1", feeds[3])
    assert sources.nuget_feeds("X", "pkg:nuget/X@12.0.0-alpha.1")[:2] == [feeds[3], feeds[2]]
    sources.nuget_found("Z", "1.0.0", feeds[0])
    sources.nuget_found("Z", "1.0.1", feeds[0])
    assert sources.nuget_feeds("X", None, "5.0.0")[:2] == [feeds[0], feeds[3]]
    sources.nuget_found("X", "5.0.0", None)
    assert sources.nuget_feeds("x", None, "5.0.0") == []


@pytest.mark.parametrize(("sdk", "named"), [("Aspire.AppHost.Sdk/9.5.0", ["Aspire.AppHost.Sdk"]), ("Microsoft.NET.Sdk;Godot.NET.Sdk", ["Godot.NET.Sdk"]),
                                            ("Microsoft.NET.Sdk.Web", []), ("Microsoft.NET.Sdk.Razor", [])])  # fmt: skip
def test_an_sdk_that_can_bring_packages_is_named(tmp_path: Path, sdk: str, named: list[str]) -> None:
    _write(tmp_path, {"App.csproj": _project(_uses("A", "1.0.0"), sdk=sdk), "tests/App.Tests.csproj": _project(_uses("B", "1.0.0"), sdk="Other.Sdk/1.0.0")})
    found, details, _, _ = _resolve(tmp_path, {"A 1.0.0": _nuspec()})
    assert found == {"A": "1.0.0"}
    assert details.other_sdks == named
