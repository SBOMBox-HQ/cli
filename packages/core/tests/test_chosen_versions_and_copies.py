"""Versions that no file states: picked from a range, read from a branch, or told by comparing copied files."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_core.enrich.client import RegistryClient
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.ranges import RANGE
from sbombox_core.generate.sources import ProjectFiles
from sbombox_core.generate.upstream import COMPARED, _search, closest, public_library
from sbombox_core.generate.versions import Release, choose

from .test_java_without_lockfile import _dep, _pom
from .test_package_sources import _sbom, _write

C1, C2 = "1" * 40, "2" * 40


def _web(pages: dict[str, Any], asked: list[str]) -> httpx.Client:
    """A web with ``pages`` by address without its query, and nothing else."""

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        page = pages.get(str(request.url).partition("?")[0].removeprefix("https://"))
        if isinstance(page, httpx.Response):
            return page
        if isinstance(page, bytes | str):
            return httpx.Response(200, content=page)
        return httpx.Response(200, json=page) if page is not None else httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(answer))


def _complete(root: Path, ecosystems: list[str], pages: dict[str, Any], *, dev: bool = False, **more: Any) -> tuple[dict[str, Any], list[str]]:
    asked: list[str] = []
    files = ProjectFiles(root)
    files.include_dev = dev
    sbom = _sbom([])
    complete_sbom(sbom, root, ecosystems, registry=True, client=_web(pages, asked), files=files, **more)
    return {c.purl or c.name: c for c in sbom.components}, asked


# ------------------------------------------------------------------ ranges


@pytest.mark.parametrize(("kind", "wanted", "published", "taken"), [
    ("npm", "^1.2.0", ["1.1.0", "1.9.0", "2.0.0"], "1.9.0"),
    ("npm", "*", ["1.0.0", "2.0.0-beta.1"], "1.0.0"),
    ("pypi", ">=1,<2", ["0.9", "1.5", "2.0"], "1.5"),
    ("pypi", "~=1.4.2", ["1.4.9", "1.5.0"], "1.4.9"),
    ("cargo", "1.2", ["1.1.0", "1.9.0", "2.0.0"], "1.9.0"),
    ("gem", "~> 2.1", ["2.0.0", "2.9.0", "3.0.0"], "2.9.0"),
    ("hex", "~> 1.0", ["0.9.0", "1.7.0", "2.0.0"], "1.7.0"),
    ("composer", "^7.0|^8.0", ["7.5.0", "8.2.0", "9.0.0"], "8.2.0"),
    ("npm", "^5.0.0", ["1.0.0"], None),
])  # fmt: skip
def test_the_newest_release_a_range_admits_is_taken(kind: str, wanted: str, published: list[str], taken: str | None) -> None:
    assert choose(kind, wanted, [Release(v) for v in published]) == taken


def test_terraform_modules_and_helm_charts_get_a_release(tmp_path: Path) -> None:
    chart = [{"name": name, "version": "^1.0.0", "repository": f"https://{host}"}
             for name, host in (("web", "grafana.github.io/helm-charts"), ("inner", "charts.acme.internal"))]  # fmt: skip
    _write(tmp_path, {
        "main.tf": 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n      version = "~> 5.0"\n    }\n  }\n}\n'
                   'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "~> 5.1"\n}\n',
        "chart/Chart.yaml": json.dumps({"apiVersion": "v2", "name": "mine", "version": "1.0.0", "dependencies": chart}),
    })  # fmt: skip
    index = """apiVersion: v1
entries:
  other:
  - created: "2026-01-01T00:00:00.123456789Z"
    version: 1.9.0
  web:
  - apiVersion: v2
    created: "2026-01-01T00:00:00Z"
    dependencies:
    - name: other
      version: 1.8.0
    version: 1.4.0
  - created: "2026-02-01T00:00:00Z"
    version: 2.0.0
generated: "2026-02-01T00:00:00Z"
"""
    registry = "registry.terraform.io/v1"
    found, asked = _complete(tmp_path, [], {
        f"{registry}/providers/hashicorp/aws/versions": {"versions": [{"version": "5.9.0"}, {"version": "6.0.0"}]},
        f"{registry}/modules/terraform-aws-modules/vpc/aws/versions": {"modules": [{"versions": [{"version": "5.1.2"}, {"version": "6.0.0"}]}]},
        "grafana.github.io/helm-charts/index.yaml": index,
    })  # fmt: skip
    assert sorted((c.name, c.version or "") for c in found.values()) == [("aws", "5.1.2"), ("aws", "5.9.0"), ("inner", ""), ("web", "1.4.0")]
    assert not [a for a in asked if "acme" in a]


def test_a_day_in_the_past_has_the_releases_of_that_day() -> None:
    published = [Release("1.0.0", datetime(2024, 1, 1, tzinfo=UTC)), Release("1.1.0", datetime(2025, 1, 1, tzinfo=UTC))]
    assert choose("npm", "^1.0.0", published, datetime(2024, 6, 1, tzinfo=UTC)) == "1.0.0"


def test_a_repository_taken_from_a_branch_is_listed_at_the_commit_the_branch_ends_at(tmp_path: Path) -> None:
    _write(tmp_path, {"CMakeLists.txt": """
        project(mine)
        set(web-version "1.9.6")
        FetchContent_Declare(tool GIT_REPOSITORY https://github.com/brendangregg/FlameGraph.git GIT_TAG main)
        FetchContent_Declare(secret GIT_REPOSITORY https://github.com/acme/secret.git GIT_TAG main)
        FetchContent_Declare(web GIT_REPOSITORY https://github.com/acme/web.git GIT_TAG ${web-version})
    """})  # fmt: skip
    refs = f"0000{C2} HEAD\0symref\n003f{C1} refs/heads/main\n003f{C2} refs/heads/next\n"
    found, asked = _complete(tmp_path, [], {"github.com/brendangregg/FlameGraph/info/refs": refs, "github.com/brendangregg/flamegraph/info/refs": refs})
    assert found[f"pkg:github/brendangregg/flamegraph@{C1}"].properties[RANGE] == "main"
    assert found["pkg:github/acme/secret"].properties[RANGE] == "main"
    assert not [a for a in asked if "secret" in a]
    assert "pkg:github/acme/web@1.9.6" in found


# ------------------------------------------------------------------ copied libraries

LINES = [f"static int step_{i}(int value) {{ return value + {i}; }}" for i in range(40)]


def _release(n: int) -> str:
    """Every release adds two functions and changes one."""
    return "\n".join([*LINES[: 20 + 2 * n], f"/* changed in release number {n} */"])


def _upstream(count: int = 9) -> dict[str, Any]:
    tags = "".join(f"003f{C1} refs/tags/v1.{n}.0\n" for n in range(count)) + f"003f{C1} refs/tags/v2.0.0-rc1\n"
    return {"github.com/orlp/pdqsort/info/refs": tags,
            **{f"raw.githubusercontent.com/orlp/pdqsort/v1.{n}.0/pdqsort.h": _release(n) for n in range(count)}}  # fmt: skip


def _copy(root: Path, name: str, text: str) -> None:
    _write(root, {"CMakeLists.txt": "project(mine C)\n", f"deps/{name}/LICENSE": "MIT License", f"deps/{name}/pdqsort.h": text})


def test_a_copied_library_without_a_version_is_the_release_it_is_most_like(tmp_path: Path) -> None:
    _copy(tmp_path, "pdqsort", _release(5).replace("step_3(", "duckdb_step_3("))
    found, asked = _complete(tmp_path, [], _upstream())
    component = found["pkg:generic/pdqsort@1.5.0"]
    assert "as in v1.5.0" in component.properties[COMPARED]
    assert RANGE not in component.properties
    assert not [a for a in asked if "deps" in a or "duckdb" in a]


def test_only_libraries_known_to_be_public_are_asked_for(tmp_path: Path) -> None:
    _copy(tmp_path, "acme-secret-sauce", _release(5))
    found, asked = _complete(tmp_path, [], _upstream())
    assert found["pkg:generic/acme-secret-sauce"].version is None
    assert not [a for a in asked if "secret" in a or "sauce" in a or "pdqsort" in a]


def test_a_library_without_releases_is_told_by_its_commits_and_a_stranger_by_nothing(tmp_path: Path) -> None:
    pages = {
        "github.com/orlp/pdqsort/info/refs": f"003f{C1} refs/heads/master\n",
        "github.com/orlp/pdqsort/commits/HEAD/pdqsort.h.atom": f"<id>tag:github.com,2008:Grit::Commit/{C2}</id><id>tag:github.com,2008:Grit::Commit/{C1}</id>",
        f"raw.githubusercontent.com/orlp/pdqsort/{C1}/pdqsort.h": _release(1),
        f"raw.githubusercontent.com/orlp/pdqsort/{C2}/pdqsort.h": _release(8),
    }
    repository, paths = public_library("pdqsort") or ("", ())
    for text, version in ((_release(1), C1), ("\n".join(f"int unlike_{i};" for i in range(50)), None)):
        (tmp_path / "pdqsort.h").write_text(text)
        with RegistryClient(_web(pages, [])) as http:
            match = closest(tmp_path, repository, paths, http)
        assert (match.version if match else None) == version


@pytest.mark.parametrize("best", [0, 7, 58, 199])
def test_the_best_release_is_found_without_asking_for_each(best: int) -> None:
    asked: list[str] = []

    def ask(refs: list[str]) -> list[float]:
        asked.extend(refs)
        return [1 - min(abs(int(r) - best), abs(int(r) - best - 2)) / 1000 if not best <= int(r) <= best + 2 else 1.0 for r in refs]

    first, last, score = _search([str(i) for i in range(200)], ask)
    assert (first, last, score) == (best, min(best + 2, 199), 1.0)
    assert len(asked) < 60


# ------------------------------------------------------------------ Eclipse

P2 = "download.eclipse.org/tools/1.0/"
CONTENT = """<repository><units>
<unit id="org.acme.core" version="1.2.0">
  <properties><property name="org.eclipse.equinox.p2.provider" value="Eclipse.org"/></properties>
  <provides><provided namespace="osgi.bundle" name="org.acme.core" version="1.2.0"/><provided namespace="java.package" name="org.acme.api" version="1.0.0"/></provides>
  <requires><required namespace="osgi.bundle" name="org.acme.deep" range="[2.0.0,3.0.0)"/></requires>
  <artifacts><artifact classifier="osgi.bundle" id="org.acme.core" version="1.2.0"/></artifacts>
  <licenses><license uri="https://www.eclipse.org/legal/epl-2.0/">Eclipse Public License - v 2.0</license></licenses>
</unit>
<unit id="org.acme.deep" version="2.5.0"><provides><provided namespace="osgi.bundle" name="org.acme.deep" version="2.5.0"/></provides>
  <artifacts><artifact classifier="osgi.bundle" id="org.acme.deep" version="2.5.0"/></artifacts></unit>
<unit id="org.acme.deep" version="3.5.0"><provides><provided namespace="osgi.bundle" name="org.acme.deep" version="3.5.0"/></provides>
  <artifacts><artifact classifier="osgi.bundle" id="org.acme.deep" version="3.5.0"/></artifacts></unit>
</units></repository>"""


def _eclipse(root: Path, repository: str) -> None:
    _write(root, {
        "pom.xml": _pom("acme:parent:1", more="<packaging>pom</packaging><modules><module>plugin</module></modules><repositories><repository><id>r</id>"
                        f"<layout>p2</layout><url>https://{repository}</url></repository></repositories>"),
        "plugin/META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-ManifestVersion: 2\nBundle-SymbolicName: org.acme.mine;singleton:=true\n"
                                       "Bundle-Version: 1.0.0.qualifier\nRequire-Bundle: org.acme.core;bundle-version=\"1.0.0\"\n",
    })  # fmt: skip


def _bundles(found: dict[str, Any]) -> dict[str, str | None]:
    return {c.name: c.version for purl, c in found.items() if purl.startswith("pkg:p2/")}


def test_an_eclipse_plug_in_has_the_bundles_its_repository_gives_it(tmp_path: Path) -> None:
    _eclipse(tmp_path, P2)
    found, _ = _complete(tmp_path, ["maven"], {f"{P2}content.xml": CONTENT})
    assert _bundles(found) == {"org.acme.core": "1.2.0", "org.acme.deep": "2.5.0"}
    core = next(c for c in found.values() if c.name == "org.acme.core")
    assert core.licenses and core.supplier.name == "Eclipse.org"


@pytest.mark.parametrize("moved", [False, True])
def test_a_private_eclipse_repository_is_not_asked_even_when_a_public_one_points_to_it(tmp_path: Path, moved: bool) -> None:
    _eclipse(tmp_path, P2 if moved else "p2.acme.internal/tools/")
    pages = {f"{P2}{name}": httpx.Response(302, headers={"location": f"https://p2.acme.internal/{name}"}) for name in ("p2.index", "content.jar", "content.xml")}
    found, asked = _complete(tmp_path, ["maven"], pages if moved else {})
    assert _bundles(found).get("org.acme.core", "missing") is None
    assert not [a for a in asked if "acme" in a.replace("eclipse", "")]


# ------------------------------------------------------------------ what tests pull in


def test_what_test_packages_need_is_listed_with_include_dev(tmp_path: Path) -> None:
    _write(tmp_path, {"pom.xml": _pom("acme:app:1", _dep("g:a:1"), _dep("org.junit:junit:4", scope="test"))})
    maven = "repo1.maven.org/maven2/"
    pages = {f"{maven}g/a/1/a-1.pom": _pom("g:a:1"), f"{maven}org/junit/junit/4/junit-4.pom": _pom("org.junit:junit:4", _dep("org.hamcrest:core:1")),
             f"{maven}org/hamcrest/core/1/core-1.pom": _pom("org.hamcrest:core:1")}  # fmt: skip
    with_dev, _ = _complete(tmp_path, ["maven"], pages, dev=True)
    assert with_dev["pkg:maven/org.hamcrest/core@1"].scope == with_dev["pkg:maven/org.junit/junit@4"].scope == "excluded"
    without, _ = _complete(tmp_path, ["maven"], pages)
    assert "pkg:maven/g/a@1" in without and "pkg:maven/org.hamcrest/core@1" not in without


# ------------------------------------------------------------------ private registries


@pytest.mark.parametrize(("name", "text", "purl_type"), [
    ("Gemfile", 'source "https://gems.acme.internal"\ngem "acme-billing", "~> 1.0"\n', "gem"),
    ("Podfile", "source 'https://git.acme.internal/specs.git'\npod 'AcmeBilling', '~> 1.0'\n", "cocoapods"),
    ("Cargo.toml", '[package]\nname = "mine"\nversion = "1.0.0"\n[dependencies]\nacme-billing = { version = "1", registry = "acme" }\n', "cargo"),
    ("pubspec.yaml", "name: mine\ndependencies:\n  acme_billing:\n    hosted: https://pub.acme.internal\n    version: ^1.0.0\n", "pub"),
    ("mix.exs", 'defmodule M do\n  defp deps do\n    [\n      {:acme_billing, "~> 1.0", organization: "acme"}\n    ]\n  end\nend\n', "hex"),
    ("composer.json", json.dumps({"require": {"acme/billing": "^1.0"}, "repositories": [{"type": "composer", "url": "https://php.acme.internal"},
                                                                                       {"packagist.org": False}]}), "composer"),
])  # fmt: skip
def test_a_package_of_a_private_registry_named_in_a_manifest_is_not_asked_for(tmp_path: Path, name: str, text: str, purl_type: str) -> None:
    (tmp_path / name).write_text(text)
    found, asked = _complete(tmp_path, [purl_type], {})
    assert any(p.startswith(f"pkg:{purl_type}/") and "billing" in p.lower() for p in found)
    assert not [a for a in asked if "billing" in a.lower()]
