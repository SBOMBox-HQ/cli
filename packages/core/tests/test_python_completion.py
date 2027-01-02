"""Python SBOMs completed from the lockfile and package metadata (sbombox_core.generate.python)."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sbombox_core import load
from sbombox_core.enrich.pypi_metadata import metadata_license, metadata_people, sdist_sha256
from sbombox_core.generate import generate_with_report, missing_lockfiles, plan_generators
from sbombox_core.generate import python as py
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.python import (
    complete_python_sbom,
    find_uv_project,
    read_requirements,
    read_uv_lock,
)
from sbombox_core.serialize import serialize_sbom

A, B, C, D = "a" * 64, "b" * 64, "c" * 64, "d" * 64

_LOCK = f"""version = 1
revision = 3

[manifest]
members = ["app", "lib"]

[[package]]
name = "app"
version = "1.2.0"
source = {{ editable = "packages/app" }}
dependencies = [{{ name = "lib" }}, {{ name = "httpx" }}]

[[package]]
name = "lib"
version = "0.3.0"
source = {{ editable = "packages/lib" }}

[[package]]
name = "httpx"
version = "0.28.1"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://files.example/httpx-0.28.1.tar.gz", hash = "sha256:{A}" }}
wheels = [{{ url = "https://files.example/httpx-0.28.1-py3-none-any.whl", hash = "sha256:{B}" }}]

[[package]]
name = "internal-thing"
version = "2.0"
source = {{ registry = "https://pypi.corp.example/simple" }}
wheels = [{{ url = "https://pypi.corp.example/internal_thing-2.0-py3-none-any.whl", hash = "sha256:{C}" }}]
"""


def _workspace(tmp_path: Path) -> Path:
    """A git repository holding a uv workspace with members app and lib."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text('[tool.uv.workspace]\nmembers = ["packages/*"]\n')
    (tmp_path / "uv.lock").write_text(_LOCK)
    for name, version in (("app", "1.2.0"), ("lib", "0.3.0")):
        member = tmp_path / "packages" / name
        member.mkdir(parents=True)
        (member / "pyproject.toml").write_text(
            f'[project]\nname = "{name}"\nversion = "{version}"\nlicense = "Apache-2.0"\n'
            'authors = [{ name = "Acme Ltd", email = "dev@acme.example" }]\n'
        )
    return tmp_path


def _sbom(components: list[dict], root: dict | None = None):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
    if root:
        doc["metadata"] = {"component": root}
    return load(json.dumps(doc))


def _pypi(info: dict, urls: list[dict] | None = None) -> dict:
    return {"info": info, "urls": urls or []}


def _client(responses: dict[str, dict], seen: list[str] | None = None) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        body = responses.get(str(request.url))
        return httpx.Response(200, json=body) if body is not None else httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


# --------------------------------------------------------------- discovery


def test_workspace_member_finds_the_root_lock(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    found = find_uv_project(root / "packages" / "app")
    assert found is not None
    assert found.root == root.resolve()
    assert found.package == "app"


def test_project_with_its_own_lock_is_its_own_root(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    found = find_uv_project(root)
    assert found is not None and found.root == root.resolve() and found.package is None


def test_directory_the_lock_does_not_list_is_not_a_member(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    stray = root / "tools" / "other"
    stray.mkdir(parents=True)
    (stray / "pyproject.toml").write_text('[project]\nname = "app"\n')  # same name, other directory
    assert find_uv_project(stray) is None


def test_search_stops_at_the_repository_root(tmp_path: Path) -> None:
    outer = _workspace(tmp_path)
    repo = outer / "vendor" / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "repo"\n')
    assert find_uv_project(repo) is None


def test_a_lock_without_a_workspace_is_not_used_for_a_subdirectory(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "top"\n')
    (tmp_path / "uv.lock").write_text(_LOCK)
    sub = tmp_path / "packages" / "app"
    sub.mkdir(parents=True)
    (sub / "pyproject.toml").write_text('[project]\nname = "app"\n')
    assert find_uv_project(sub) is None


def test_symlinked_lockfile_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n')
    target = tmp_path.parent / f"{tmp_path.name}-elsewhere.lock"
    target.write_text(_LOCK)
    (tmp_path / "uv.lock").symlink_to(target)
    assert find_uv_project(tmp_path) is None


def test_workspace_member_is_planned_for_uv_export_and_has_a_lockfile(tmp_path: Path) -> None:
    member = _workspace(tmp_path) / "packages" / "app"
    assert plan_generators(["pypi"], member)[0] == "uv-cyclonedx"
    assert missing_lockfiles(member, ["pypi"]) == []


# --------------------------------------------------------------- lockfiles


def test_uv_lock_records_versions_hashes_sources_and_members(tmp_path: Path) -> None:
    locked = read_uv_lock(_workspace(tmp_path) / "uv.lock")
    httpx_release = locked["httpx"][0]
    assert httpx_release.version == "0.28.1"
    assert httpx_release.sha256 == A  # the sdist, not the wheel
    assert httpx_release.hashes == {A, B}
    assert httpx_release.registry == "https://pypi.org/simple"
    assert locked["internal-thing"][0].sha256 == C  # lone wheel
    assert locked["app"][0].local_path == (tmp_path / "packages" / "app").resolve()


def test_requirements_pins_hashes_extras_and_continuations(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# comment\n"
        f"httpx==0.28.1 \\\n    --hash=sha256:{A}\n"
        f"Ruamel.YAML[jinja2]==0.18.6 --hash=sha256:{B} --hash=sha256:{C}  # two files\n"
        "rich>=13\n"
        "-r other.txt\n"
    )
    pinned = read_requirements(req)
    assert set(pinned) == {"httpx", "ruamel-yaml"}
    assert pinned["httpx"].version == "0.28.1" and pinned["httpx"].sha256 == A
    assert pinned["ruamel-yaml"].hashes == {B, C}
    assert pinned["ruamel-yaml"].sha256 is None  # which file is the sdist is not known offline


def test_requirements_fill_versions_purls_and_hashes(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(f"httpx==0.28.1 --hash=sha256:{A}\n")
    sbom = _sbom([{"type": "library", "name": "httpx", "purl": "pkg:pypi/httpx"}])
    details = complete_python_sbom(sbom, tmp_path)
    component = sbom.components[0]
    assert component.version == "0.28.1"
    assert component.purl == "pkg:pypi/httpx@0.28.1"
    assert [h.content for h in component.hashes] == [A]
    assert details.from_lockfile == 1 and details.with_hash == 1


def test_lockfile_never_overrides_a_different_version(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    sbom = _sbom([{"type": "library", "name": "httpx", "version": "0.27.0", "purl": "pkg:pypi/httpx@0.27.0"}])
    complete_python_sbom(sbom, root)
    assert sbom.components[0].hashes == []


# --------------------------------------------------------------- local metadata


def test_workspace_members_and_root_get_licence_and_supplier_from_pyproject(tmp_path: Path) -> None:
    member = _workspace(tmp_path) / "packages" / "app"
    sbom = _sbom(
        [
            {"type": "library", "name": "lib", "version": "0.3.0", "bom-ref": "lib-2@0.3.0"},
            {"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1"},
        ],
        root={"type": "library", "name": "app", "version": "1.2.0"},
    )
    complete_python_sbom(sbom, member)
    lib, dep = sbom.components
    root = sbom.metadata.component
    for component in (root, lib):
        assert component.licenses[0].expression == "Apache-2.0"
        assert component.supplier.name == "Acme Ltd"
        assert component.properties["sbombox:supplier:source"] == "package-metadata"
        assert component.author == "Acme Ltd"
    assert [h.content for h in dep.hashes] == [A]


def test_installed_environment_metadata_is_used_when_the_version_matches(tmp_path: Path) -> None:
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    for name, version, extra in (
        ("httpx", "0.28.1", "License-Expression: BSD-3-Clause\nAuthor-email: Tom Christie <tom@example.com>\n"),
        ("rich", "15.0.0", "Classifier: License :: OSI Approved :: MIT License\nAuthor: Will McGugan\n"),
        ("idna", "9.9", "License-Expression: BSD-3-Clause\nAuthor: Someone\n"),
    ):
        dist = site / f"{name}-{version}.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n{extra}\nBody\n")
    sbom = _sbom([
        {"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1"},
        {"type": "library", "name": "rich", "version": "15.0.0", "purl": "pkg:pypi/rich@15.0.0"},
        {"type": "library", "name": "idna", "version": "3.10", "purl": "pkg:pypi/idna@3.10"},
    ])
    details = complete_python_sbom(sbom, tmp_path)
    httpx_c, rich_c, idna_c = sbom.components
    assert httpx_c.licenses[0].expression == "BSD-3-Clause"
    assert httpx_c.supplier.name == "Tom Christie"
    assert httpx_c.properties["sbombox:supplier:source"] == "package-metadata"
    assert rich_c.licenses[0].expression == "MIT"
    assert idna_c.licenses == []  # installed idna is another version
    assert details.from_environment == 2


# --------------------------------------------------------------- PyPI


def test_pypi_fills_what_local_files_do_not(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(f"httpx==0.28.1 --hash=sha256:{A} --hash=sha256:{B}\n")
    sbom = _sbom([{"type": "library", "name": "httpx", "purl": "pkg:pypi/httpx"}])
    files = [
        {"packagetype": "bdist_wheel", "digests": {"sha256": B}},
        {"packagetype": "sdist", "digests": {"sha256": A}},
    ]
    info = {"license_expression": "BSD-3-Clause", "author_email": "Tom Christie <tom@example.com>",
            "summary": "The next generation HTTP client."}
    client = _client({"https://pypi.org/pypi/httpx/0.28.1/json": _pypi(info, files)})
    details = complete_python_sbom(sbom, tmp_path, registry=True, client=client)
    component = sbom.components[0]
    assert component.licenses[0].expression == "BSD-3-Clause"
    assert component.supplier.name == "Tom Christie"
    assert component.properties["sbombox:supplier:source"] == "registry"
    assert [h.content for h in component.hashes] == [A]
    assert component.description == "The next generation HTTP client."
    assert details.from_registry == 1


def test_pypi_hash_must_be_one_the_requirements_pin(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(f"httpx==0.28.1 --hash=sha256:{A} --hash=sha256:{B}\n")
    sbom = _sbom([{"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1"}])
    files = [{"packagetype": "sdist", "digests": {"sha256": D}}]
    client = _client({"https://pypi.org/pypi/httpx/0.28.1/json": _pypi({"license": "MIT"}, files)})
    details = complete_python_sbom(sbom, tmp_path, registry=True, client=client)
    assert sbom.components[0].hashes == []
    assert sbom.components[0].licenses == []  # none of the pinned files is on PyPI: this is another package
    assert details.mismatched == ["httpx 0.28.1"]


def test_pypi_is_not_asked_about_private_or_workspace_packages(tmp_path: Path) -> None:
    member = _workspace(tmp_path) / "packages" / "app"
    sbom = _sbom([
        {"type": "library", "name": "lib", "version": "0.3.0"},
        {"type": "library", "name": "internal-thing", "version": "2.0", "purl": "pkg:pypi/internal-thing@2.0"},
        {"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1"},
    ])
    seen: list[str] = []
    complete_python_sbom(sbom, member, registry=True, client=_client({}, seen))
    assert seen == ["https://pypi.org/pypi/httpx/0.28.1/json"]


def test_pypi_names_are_escaped(tmp_path: Path) -> None:
    sbom = _sbom([{"type": "library", "name": "../../x?y=1", "version": "1#f", "purl": "pkg:pypi/x@1"}])
    seen: list[str] = []
    complete_python_sbom(sbom, tmp_path, registry=True, client=_client({}, seen))
    assert seen == ["https://pypi.org/pypi/..%2F..%2Fx%3Fy%3D1/1%23f/json"]


def test_an_unreachable_pypi_stops_after_the_first_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sbombox_core.enrich.client.DEFAULT_HOST_LIMIT", 1)
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        raise httpx.ConnectError("no route", request=request)

    sbom = _sbom([
        {"type": "library", "name": f"p{i}", "version": "1", "purl": f"pkg:pypi/p{i}@1"} for i in range(5)
    ])
    client = httpx.Client(transport=httpx.MockTransport(handler))
    details = complete_python_sbom(sbom, tmp_path, registry=True, client=client)
    assert len(calls) == 1
    assert details.registry_error and "PyPI unreachable" in details.registry_error


def test_without_registry_nothing_is_fetched(tmp_path: Path) -> None:
    sbom = _sbom([{"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1"}])
    with patch("httpx.Client") as client_cls:
        complete_python_sbom(sbom, tmp_path)
    client_cls.assert_not_called()


# --------------------------------------------------------------- metadata mapping


@pytest.mark.parametrize(
    ("meta", "expression", "name"),
    [
        ({"license_expression": "Apache-2.0 OR BSD-3-Clause"}, "Apache-2.0 OR BSD-3-Clause", None),
        ({"license": "BSD-2-Clause"}, "BSD-2-Clause", None),
        ({"license": "MIT License"}, "MIT", None),
        ({"classifiers": ["License :: OSI Approved :: ISC License (ISCL)"]}, "ISC", None),
        ({"classifiers": ["License :: OSI Approved :: Boost Software License 1.0 (BSL-1.0)"]}, "BSL-1.0", None),
        ({"license": "BSD", "classifiers": ["License :: OSI Approved :: BSD License"]}, None, "BSD License"),
        ({"license": "Copyright (c) 2013, Someone\nAll rights reserved."}, None, None),
        ({"license": "Copyright (c) 2013, Someone"}, None, None),
        ({"license": "Dual License"}, None, "Dual License"),
        ({}, None, None),
    ],
)
def test_licence_mapping(meta: dict, expression: str | None, name: str | None) -> None:
    choice = metadata_license(meta)
    if expression is None and name is None:
        assert choice is None
        return
    assert choice is not None
    assert choice.expression == expression
    assert (choice.license.name if choice.license else None) == name


def test_maintainers_supply_and_authors_author() -> None:
    meta = {"author": "Kang Zhang", "maintainer_email": '"Jason R. Coombs" <j@example.com>'}
    supplier, author = metadata_people(meta)
    assert supplier.name == "Jason R. Coombs"
    assert author == "Kang Zhang"
    supplier, author = metadata_people({"author_email": "info@example.com"})
    assert supplier.name == "info@example.com" and author == "info@example.com"
    assert metadata_people({}) == (None, None)


def test_sdist_digest_is_preferred_and_ambiguity_gives_none() -> None:
    wheel = {"packagetype": "bdist_wheel", "digests": {"sha256": B}}
    assert sdist_sha256([wheel, {"packagetype": "sdist", "digests": {"sha256": A}}]).content == A
    assert sdist_sha256([wheel]).content == B
    assert sdist_sha256([wheel, dict(wheel, digests={"sha256": C})]) is None
    assert sdist_sha256([{"digests": {"sha256": "not-hex"}}]) is None


# --------------------------------------------------------------- end to end


def test_workspace_member_is_exported_from_the_workspace_root(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    body = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "library", "name": "app", "version": "1.2.0", "bom-ref": "app-1@1.2.0"}},
        "components": [
            {"type": "library", "name": "lib", "version": "0.3.0", "bom-ref": "lib-2@0.3.0"},
            {"type": "library", "name": "httpx", "version": "0.28.1", "purl": "pkg:pypi/httpx@0.28.1",
             "bom-ref": "httpx-3@0.28.1"},
        ],
    }
    seen: dict = {}

    def run(cmd, **kwargs):
        seen["cmd"], seen["cwd"] = cmd, kwargs.get("cwd")
        Path(cmd[cmd.index("--output-file") + 1]).write_text(json.dumps(body))
        return MagicMock(returncode=0, stdout=b"")

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=lambda c, *_: "/usr/bin/uv" if c == "uv" else None),
        patch("sbombox_core.generate._tool_version", return_value=(0, 12, 23)),
    ):
        result = generate_with_report(root / "packages" / "app", ["pypi"])

    assert seen["cwd"] == root.resolve()
    assert "--package" in seen["cmd"] and seen["cmd"][seen["cmd"].index("--package") + 1] == "app"
    assert "--all-packages" not in seen["cmd"]
    assert result.missing_lockfiles == []
    assert result.python is not None and result.python.packages == 2
    doc = json.loads(serialize_sbom(result.sbom, "cyclonedx-1.6"))
    assert doc["metadata"]["component"]["name"] == "app"
    lib = next(c for c in doc["components"] if c["name"] == "lib")
    assert lib["licenses"] == [{"expression": "Apache-2.0", "acknowledgement": "declared"}]
    assert lib["supplier"] == {"name": "Acme Ltd"}
    assert lib["author"] == "Acme Ltd"
    dep = next(c for c in doc["components"] if c["name"] == "httpx")
    assert dep["hashes"] == [{"alg": "SHA-256", "content": A}]


def test_uv_fallback_export_keeps_hashes_and_targets_the_member(tmp_path: Path) -> None:
    root = _workspace(tmp_path)
    from sbombox_core.generate import _uv_export

    seen: dict = {}

    def run(cmd, **kwargs):
        seen["cmd"], seen["cwd"] = cmd, kwargs.get("cwd")
        Path(cmd[cmd.index("-o") + 1]).write_text(f"httpx==0.28.1 --hash=sha256:{A}\n")
        return MagicMock(returncode=0)

    target = tmp_path / "out.txt"
    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=lambda c, *_: "/usr/bin/uv"),
    ):
        lines = _uv_export(find_uv_project(root / "packages" / "app"), target)
    assert lines and "--hash" in lines[0]
    assert "--no-hashes" not in seen["cmd"]
    assert seen["cmd"][seen["cmd"].index("--package") + 1] == "app"
    assert seen["cwd"] == root.resolve()


def _member_that_needs_more(root: Path) -> Path:
    """A workspace member whose ``uv.lock`` is two folders up and has older versions than PyPI."""
    package = lambda name, version, source, more="": f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {{ {source} }}\n{more}\n'  # noqa: E731
    public = 'registry = "https://pypi.org/simple"'
    (root / "pyproject.toml").write_text('[tool.uv.workspace]\nmembers = ["packages/*"]\n')
    (root / "uv.lock").write_text("version = 1\n" + "".join([
        package("app", "1.0", 'editable = "packages/app"', 'dependencies = [{ name = "secret-lib" }, { name = "web" }]'),
        package("secret-lib", "1.0", 'editable = "packages/lib"'),
        package("web", "1.0", public, 'dependencies = [{ name = "inner" }]'), package("inner", "1.0", public),
    ]))  # fmt: skip
    for folder, name, needs in (("app", "app", '"web>=1", "secret-lib>=1"'), ("lib", "secret-lib", "")):
        member = root / "packages" / folder
        member.mkdir(parents=True)
        (member / "pyproject.toml").write_text(
            f'[project]\nname = "{name}"\nversion = "1.0"\ndependencies = [{needs}]\noptional-dependencies.dev = ["tester"]\n'
            '[tool.uv.sources]\nsecret-lib = { workspace = true }\n'
        )
    return root / "packages" / "app"


_NEWER = {
    "https://pypi.org/pypi/web/json": _pypi({"name": "web", "version": "1.5", "requires_dist": ["inner"]}),
    "https://pypi.org/pypi/inner/json": _pypi({"name": "inner", "version": "1.9"}),
}


@pytest.mark.parametrize("root", [
    {"type": "library", "name": "app", "version": "1.0", "properties": [{"name": "uv:package:is_project_root", "value": "true"}]},  # uv export
    None,  # cyclonedx-py, from what uv exported
])  # fmt: skip
def test_a_member_is_listed_in_the_versions_of_the_lock_above_it_only(tmp_path: Path, root: dict | None) -> None:
    member, seen = _member_that_needs_more(tmp_path), []
    purls = [{"type": "library", "name": n, "version": "1.0", "purl": f"pkg:pypi/{n}@1.0"} for n in ("web", "inner")]
    sbom = _sbom([*purls, {"type": "library", "name": "secret-lib", "version": "1.0"}], root)
    complete_sbom(sbom, member, ["pypi"], registry=True, client=_client(_NEWER, seen))
    assert sorted((c.name, c.version) for c in sbom.components) == [("inner", "1.0"), ("secret-lib", "1.0"), ("web", "1.0")]
    assert not any("secret" in url for url in seen)


def test_a_member_is_read_from_its_manifest_when_nothing_read_the_lock_above_it(tmp_path: Path) -> None:
    member, seen = _member_that_needs_more(tmp_path), []
    sbom = _sbom([])
    complete_sbom(sbom, member, ["pypi"], registry=True, client=_client(_NEWER, seen))
    listed = {c.name for c in sbom.components}
    assert "web" in listed and "tester" not in listed
    assert not any("secret" in url for url in seen)
