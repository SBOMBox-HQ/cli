"""``npm sbom`` for projects whose package.json has no usable ``version``."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from sbombox_core.generate import _tool_version, generate_with_report
from sbombox_core.generate.complete import complete_sbom
from sbombox_core.generate.npm import copy_with_versions
from sbombox_core.model.component import Component, ComponentType
from sbombox_core.model.sbom import Sbom

real_npm = pytest.mark.skipif(
    (_tool_version("npm") or (0,)) < (10, 2, 0), reason="needs npm 10.2 or later, for `npm sbom`"
)
_NO_VERSION = (
    b'npm error code EINVALIDPURLTYPE\nnpm error Invalid type "range" of package "demo@": '
    b'Purl can only be generated for "version" types.\n'
)


@pytest.fixture(autouse=True)
def _npm_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """No fallback generator may hide an npm failure."""
    monkeypatch.setenv("SBOMBOX_GENERATOR", "npm-sbom")


def _package(name: str, version: str = "1.0.0", **extra: Any) -> dict[str, Any]:
    url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
    return {"version": version, "resolved": url, "license": "MIT", **extra}


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def _project(root: Path, version: str | None = None, **extra: Any) -> Path:
    manifest = {"name": "demo", "private": True, "dependencies": {"ms": "^2.1.0"},
                "devDependencies": {"linter": "^1.0.0"}, **extra}
    if version is not None:
        manifest["version"] = version
    _write(root / "package.json", manifest)
    _write(root / "package-lock.json", {
        "name": "demo", "lockfileVersion": 3, "requires": True,
        "packages": {
            "": manifest,
            "node_modules/ms": _package("ms", "2.1.3"),
            "node_modules/linter": _package("linter", dev=True),
        },
    })
    return root


def _workspace(root: Path, version: str | None = None) -> Path:
    """A root and two members; without ``version``, the root and member a have none."""
    versioned = {} if version is None else {"version": version}
    manifest = {"name": "mono", "private": True, "workspaces": ["packages/*"], **versioned}
    a = {"name": "@mono/a", "dependencies": {"@mono/b": "*", "ms": "^2.1.0"},
         "devDependencies": {"linter": "^1.0.0"}, **versioned}
    b = {"name": "@mono/b", "version": "2.0.0"}
    _write(root / "package.json", manifest)
    _write(root / "packages/a/package.json", a)
    _write(root / "packages/b/package.json", b)
    _write(root / "package-lock.json", {
        "name": "mono", "lockfileVersion": 3, "requires": True,
        "packages": {
            "": manifest,
            "node_modules/@mono/a": {"resolved": "packages/a", "link": True},
            "node_modules/@mono/b": {"resolved": "packages/b", "link": True},
            "node_modules/ms": _package("ms", "2.1.3"),
            "node_modules/linter": _package("linter", dev=True),
            "packages/a": a,
            "packages/b": b,
        },
    })
    return root


def _files(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _graph(sbom: Sbom) -> dict[str, list[str]]:
    return {d.ref: sorted(d.depends_on) for d in sbom.dependencies}


def _run(outcomes: list[Any], calls: list[Path]) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> Any:
        calls.append(Path(kwargs["cwd"]))
        outcome = outcomes[len(calls) - 1]
        if isinstance(outcome, bytes):
            raise subprocess.CalledProcessError(1, cmd, stderr=outcome)
        return MagicMock(returncode=0, stdout=json.dumps(outcome(kwargs["cwd"])).encode())

    return run


def _generate_with(tmp_path: Path, outcomes: list[Any]) -> tuple[Any, list[Path]]:
    calls: list[Path] = []
    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=_run(outcomes, calls)),
        patch("sbombox_core.generate._resolve_command", return_value="/usr/bin/npm"),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
    ):
        return generate_with_report(tmp_path, ["npm"]), calls


def _npm_document(cwd: Path) -> dict[str, Any]:
    """What npm prints for the project in ``cwd``."""
    root = json.loads((Path(cwd) / "package.json").read_text())
    ref = f"{root['name']}@{root['version']}"
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": root["name"], "version": root["version"],
                                   "bom-ref": ref, "purl": f"pkg:npm/{ref}"}},
        "components": [{"type": "library", "name": "ms", "version": "2.1.3", "bom-ref": "ms@2.1.3",
                        "purl": "pkg:npm/ms@2.1.3"}],
        "dependencies": [{"ref": ref, "dependsOn": ["ms@2.1.3"]}, {"ref": "ms@2.1.3", "dependsOn": []}],
    }


# ---------------------------------------------------------- without npm


def test_a_project_with_a_version_runs_in_place(tmp_path: Path) -> None:
    result, calls = _generate_with(_project(tmp_path, "1.4.0"), [_npm_document])
    assert calls == [tmp_path]
    assert result.sbom.metadata.component.version == "1.4.0"
    assert result.unversioned_manifest is None


def test_a_project_without_a_version_is_retried_on_a_copy(tmp_path: Path) -> None:
    before = _files(_project(tmp_path))
    result, calls = _generate_with(tmp_path, [_NO_VERSION, _npm_document])

    assert calls[0] == tmp_path and tmp_path not in (calls[1], *calls[1].parents)
    assert not calls[1].exists()
    root = result.sbom.metadata.component
    assert (root.version, root.purl, root.bom_ref) == (None, "pkg:npm/demo", "demo")
    assert _graph(result.sbom)["demo"] == ["ms@2.1.3"]
    assert result.unversioned_manifest == "package.json"
    assert _files(tmp_path) == before


def test_other_npm_errors_are_not_retried(tmp_path: Path) -> None:
    calls: list[Path] = []
    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=_run([b"npm error code ESBOMPROBLEMS"], calls)),
        patch("sbombox_core.generate._resolve_command", return_value="/usr/bin/npm"),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
        pytest.raises(RuntimeError, match="Run `npm install`"),
    ):
        generate_with_report(_project(tmp_path), ["npm"])
    assert len(calls) == 1


def test_a_failed_retry_says_what_to_change(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError) as error:
        _generate_with(_project(tmp_path), [_NO_VERSION, b"npm error something else"])
    message = str(error.value)
    assert 'these have none or an invalid one: package.json. Add a "version"' in message
    assert "something else" in message and "EINVALIDPURLTYPE" not in message


def test_an_unreadable_lockfile_is_explained(tmp_path: Path) -> None:
    _project(tmp_path)
    (tmp_path / "package-lock.json").write_text("not json")
    with pytest.raises(RuntimeError, match="package-lock.json is not valid JSON"):
        _generate_with(tmp_path, [_NO_VERSION])


def test_the_copy_keeps_npm_settings_but_not_credentials(tmp_path: Path) -> None:
    project = _project(tmp_path / "project")
    (project / ".npmrc").write_text(
        "legacy-peer-deps=true\n//registry.npmjs.org/:_authToken=secret\n_auth = secret\n_password=secret\n"
    )
    copied = (copy_with_versions(project, tmp_path / "work").path / ".npmrc").read_text()
    assert "legacy-peer-deps=true" in copied
    assert "secret" not in copied


def test_a_lockfile_cannot_write_outside_the_copy(tmp_path: Path) -> None:
    project = _project(tmp_path / "project")
    outside = {"name": "outside", "marker": True}
    for location in ("../outside", str(tmp_path / "absolute")):
        _write(Path(project / location) / "package.json", outside)
    lock = json.loads((project / "package-lock.json").read_text())
    lock["packages"] |= {"../outside": {"name": "outside"}, str(tmp_path / "absolute"): {"name": "outside"}}
    _write(project / "package-lock.json", lock)

    copy = copy_with_versions(project, tmp_path / "work")
    written = {p.relative_to(copy.path).as_posix() for p in (tmp_path / "work").rglob("*") if p.is_file()}
    assert written == {"package.json", "package-lock.json"}
    assert json.loads((tmp_path / "absolute" / "package.json").read_text()) == outside


def test_a_dependency_named_like_the_root_does_not_lend_it_a_version(tmp_path: Path) -> None:
    dependency = Component(type=ComponentType.LIBRARY, name="demo", version="9.9.9",
                           purl="pkg:npm/demo@9.9.9", bom_ref="demo@9.9.9")
    sbom = Sbom(format="CycloneDX", spec_version="1.5", components=[dependency])
    sbom.metadata.component = Component(type=ComponentType.APPLICATION, name="demo", purl="pkg:npm/demo",
                                        bom_ref="demo")
    complete_sbom(sbom, _project(tmp_path), ["npm"])
    assert sbom.metadata.component.version is None
    assert [c.version for c in sbom.components if c.name == "demo"] == ["9.9.9"]


# ------------------------------------------------------------- real npm


@real_npm
@pytest.mark.parametrize("declared", [None, "", "1.0"])
def test_npm_matches_the_same_project_with_a_version(tmp_path: Path, declared: str | None) -> None:
    project = _project(tmp_path / "without" / "demo", declared)
    before = _files(project)
    result = generate_with_report(project, ["npm"])
    expected = generate_with_report(_project(tmp_path / "with" / "demo", "1.4.0"), ["npm"])

    suffix = f"@{declared}" if declared else ""
    root = result.sbom.metadata.component
    assert (root.name, root.version, root.purl) == ("demo", declared or None, f"pkg:npm/demo{suffix}")
    assert (result.unversioned_manifest is None) == bool(declared)
    assert expected.sbom.metadata.component.version == "1.4.0"
    assert expected.unversioned_manifest is None
    assert [c.purl for c in result.sbom.components] == ["pkg:npm/ms@2.1.3"]  # no dev dependency
    assert [c.purl for c in result.sbom.components] == [c.purl for c in expected.sbom.components]
    assert _graph(result.sbom)[f"demo{suffix}"] == _graph(expected.sbom)["demo@1.4.0"] == ["ms@2.1.3"]
    assert _files(project) == before


@real_npm
def test_npm_workspaces_match_the_same_project_with_versions(tmp_path: Path) -> None:
    project = _workspace(tmp_path / "without" / "mono")
    before = _files(project)
    result = generate_with_report(project, ["npm"]).sbom
    expected = generate_with_report(_workspace(tmp_path / "with" / "mono", "1.4.0"), ["npm"]).sbom

    # linter, a dev dependency of a member, stays out.
    assert {c.purl: c.version for c in result.components} == {
        "pkg:npm/%40mono/a": None, "pkg:npm/%40mono/b@2.0.0": "2.0.0", "pkg:npm/ms@2.1.3": "2.1.3"
    }
    graph = {ref.replace("@1.4.0", ""): [t.replace("@1.4.0", "") for t in targets]
             for ref, targets in _graph(expected).items()}
    assert _graph(result) == graph
    assert _files(project) == before


@real_npm
def test_npm_still_reports_a_member_missing_from_the_lockfile(tmp_path: Path) -> None:
    project = _workspace(tmp_path)
    _write(project / "packages/new/package.json", {"name": "@mono/new", "dependencies": {"left": "1.0.0"}})
    with pytest.raises(RuntimeError, match="Run `npm install`, commit package-lock.json"):
        generate_with_report(project, ["npm"])
