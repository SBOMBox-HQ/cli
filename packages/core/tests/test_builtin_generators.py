"""Package managers' own SBOM commands: npm sbom, pnpm sbom, uv export."""
from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from sbombox_core.generate import GENERATORS, _new_enough, _run_generator, generate_with_report, plan_generators

_NPM_CDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "demo", "version": "1.0.0"}},
    "components": [
        {
            "type": "library",
            "name": "ms",
            "version": "2.1.3",
            "purl": "pkg:npm/ms@2.1.3",
            "bom-ref": "ms@2.1.3",
        }
    ],
}

_PNPM_LOCK = """lockfileVersion: '9.0'

packages:

  '@scope/pkg@1.0.0':
    resolution: {integrity: sha512-%s}

  ms@2.1.3:
    resolution: {integrity: sha512-%s}
"""


def _sha512_b64(seed: bytes) -> str:
    import hashlib

    return base64.b64encode(hashlib.sha512(seed).digest()).decode()


def _npm_project(tmp_path: Path) -> Path:
    (tmp_path / "package.json").write_text('{"name": "demo", "version": "1.0.0"}')
    (tmp_path / "package-lock.json").write_text("{}")
    return tmp_path


def _available(*commands: str):
    return lambda c, *_: f"/usr/bin/{c}" if c in commands else None

def _out(cmd) -> Path:
    """Where a generator's argv tells it to write its SBOM."""
    for flag in ("--output-file", "--out", "--file", "-output"):
        if flag in cmd:
            return Path(cmd[cmd.index(flag) + 1])
    if "-fn" in cmd:
        return Path(cmd[cmd.index("-o") + 1]) / cmd[cmd.index("-fn") + 1]
    return Path(cmd[cmd.index("-o") + 1])



# --------------------------------------------------------------- planning


def test_npm_lockfile_puts_npm_sbom_first(tmp_path: Path) -> None:
    _npm_project(tmp_path)
    assert plan_generators(["npm"], tmp_path)[:2] == ["npm-sbom", "npm"]


def test_pnpm_lockfile_uses_pnpm_not_npm(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    plan = plan_generators(["npm"], tmp_path)
    assert plan[:2] == ["pnpm-sbom", "pnpm-sbom-lockfile"]
    assert "npm-sbom" not in plan


def test_uv_lock_puts_uv_export_first(tmp_path: Path) -> None:
    (tmp_path / "uv.lock").write_text("version = 1\n")
    assert plan_generators(["pypi"], tmp_path)[:2] == ["uv-cyclonedx", "pypi"]


def test_without_a_path_the_plan_is_unchanged() -> None:
    assert plan_generators(["npm"]) == ["npm", "cdxgen", "syft"]


def test_polyglot_still_prefers_universal_tools(tmp_path: Path) -> None:
    _npm_project(tmp_path)
    (tmp_path / "uv.lock").write_text("version = 1\n")
    assert plan_generators(["npm", "pypi"], tmp_path)[:2] == ["cdxgen", "syft"]


def test_env_override_sets_the_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBOMBOX_GENERATOR", "cyclonedx-npm, syft")
    assert plan_generators(["npm"], tmp_path) == ["cyclonedx-npm", "syft"]


def test_env_override_rejects_unknown_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBOMBOX_GENERATOR", "npm-sbom,nope")
    with pytest.raises(RuntimeError, match="unknown generator.*nope"):
        plan_generators(["npm"])


def test_builtin_generators_leave_dev_dependencies_out() -> None:
    assert "--omit" in GENERATORS["npm-sbom"]["args"]
    assert "--prod" in GENERATORS["pnpm-sbom"]["args"]
    assert "--no-dev" in GENERATORS["uv-cyclonedx"]["args"]
    # A project can name more groups than ``dev`` that uv installs by default.
    assert "--no-default-groups" in GENERATORS["uv-cyclonedx"]["args"]


def test_cdxgen_is_told_to_leave_out_what_maven_tests_need(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text("<project/>")
    seen: list[dict[str, str] | None] = []

    def run(cmd, **kwargs):
        seen.append(kwargs.get("env"))
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(_NPM_CDX))
        return MagicMock(returncode=0)

    for include_dev in (False, True):
        with patch("sbombox_core.generate.subprocess.run", side_effect=run), patch("sbombox_core.generate._resolve_command", side_effect=_available("cdxgen")):
            _run_generator(GENERATORS["cdxgen"], tmp_path, "cyclonedx-1.6", include_dev=include_dev)
    assert (seen[0] or {}).get("CDX_MAVEN_INCLUDE_TEST_SCOPE") == "false"
    assert "CDX_MAVEN_INCLUDE_TEST_SCOPE" not in (seen[1] or {})


@pytest.mark.parametrize(("file", "installs"), [("package.json", False), ("requirements.txt", False), ("composer.json", False), ("pom.xml", True),
                                                 ("app/build.gradle.kts", True), ("src/A/A.csproj", True), ("node_modules/x/pom.xml", False)])  # fmt: skip
def test_cdxgen_installs_nothing_into_the_project(tmp_path: Path, file: str, installs: bool) -> None:
    """The option also stops it running Maven, Gradle and MSBuild, which know the packages of their projects."""
    (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / file).write_text("{}")
    seen: list[str] = []

    def run(cmd, **_):
        seen.extend(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(_NPM_CDX))
        return MagicMock(returncode=0)

    with patch("sbombox_core.generate.subprocess.run", side_effect=run), patch("sbombox_core.generate._resolve_command", side_effect=_available("cdxgen")):
        _run_generator(GENERATORS["cdxgen"], tmp_path, "cyclonedx-1.6")
    assert ("--no-install-deps" not in seen) is installs


# --------------------------------------------------------------- running


def test_npm_sbom_output_is_read_from_stdout(tmp_path: Path) -> None:
    _npm_project(tmp_path)
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        return MagicMock(returncode=0, stdout=json.dumps(_NPM_CDX).encode())

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("npm")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
    ):
        result = generate_with_report(tmp_path, ["npm"])

    assert result.generator == "npm sbom"
    assert calls[0][:2] == ["npm", "sbom"] and "--package-lock-only" in calls[0]
    assert [c.name for c in result.sbom.components] == ["ms"]
    assert not (tmp_path / ".sbombox-output.json").exists()


@pytest.mark.parametrize(
    ("version", "has_sbom"),
    [
        ((8, 19, 4), False),
        ((9, 5, 0), False),
        ((9, 8, 1), False),
        ((9, 9, 0), True),
        ((9, 9, 4), True),
        ((10, 0, 0), False),
        ((10, 1, 0), False),
        ((10, 2, 0), True),
        ((12, 2, 0), True),
        (None, False),
    ],
)
def test_npm_sbom_runs_only_on_releases_that_have_it(version: tuple[int, ...] | None, has_sbom: bool) -> None:
    with patch("sbombox_core.generate._tool_version", return_value=version):
        assert _new_enough(GENERATORS["npm-sbom"]) is has_sbom


@pytest.mark.parametrize("version", [(8, 19, 4), (9, 5, 0), (10, 1, 0)])
def test_npm_without_sbom_falls_back_to_cyclonedx_npm(tmp_path: Path, version: tuple[int, ...]) -> None:
    _npm_project(tmp_path)
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        _out(cmd).write_text(json.dumps(_NPM_CDX))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("npm", "cyclonedx-npm")),
        patch("sbombox_core.generate._tool_version", return_value=version),
    ):
        result = generate_with_report(tmp_path, ["npm"])

    assert result.generator == "cyclonedx-npm"
    assert [c[0] for c in calls] == ["cyclonedx-npm"]


def test_stale_lockfile_error_is_explained(tmp_path: Path) -> None:
    _npm_project(tmp_path)

    def run(cmd, **kwargs):
        raise subprocess.CalledProcessError(1, cmd, stderr=b"npm error code ESBOMPROBLEMS\nmissing: x@1")

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("npm")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
        pytest.raises(RuntimeError, match=r"Run `npm install`, commit package-lock.json"),
    ):
        generate_with_report(tmp_path, ["npm"])


#: What npm prints on stdout, with exit code 0, for a command it does not have.
_UNKNOWN_COMMAND = b'Unknown command: "sbom"\n\nTo see a list of supported npm commands, run:\n  npm help\n'


@pytest.mark.parametrize(
    "output",
    [_UNKNOWN_COMMAND, b'{"bomFormat": "CycloneDX", "comp', b"\n", b'{"ok": true}'],
    ids=["unknown-command", "truncated", "blank", "not-an-sbom"],
)
def test_unreadable_output_falls_through(tmp_path: Path, output: bytes) -> None:
    _npm_project(tmp_path)
    calls: list[str] = []

    def run(cmd, **kwargs):
        calls.append(cmd[0])
        if cmd[0] == "npm":
            return MagicMock(returncode=0, stdout=output)
        _out(cmd).write_bytes(output if cmd[0] == "cyclonedx-npm" else json.dumps(_NPM_CDX).encode())
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("npm", "cyclonedx-npm", "syft")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
    ):
        result = generate_with_report(tmp_path, ["npm"])

    assert calls == ["npm", "cyclonedx-npm", "syft"]
    assert result.generator == "syft"


def test_unreadable_output_from_every_generator_names_each(tmp_path: Path) -> None:
    _npm_project(tmp_path)

    def run(cmd, **kwargs):
        if cmd[0] != "npm":
            _out(cmd).write_bytes(_UNKNOWN_COMMAND)
        return MagicMock(returncode=0, stdout=_UNKNOWN_COMMAND)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("npm", "syft")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 2, 0)),
        pytest.raises(RuntimeError) as caught,
    ):
        generate_with_report(tmp_path, ["npm"])

    assert "Generator npm sbom did not produce a readable SBOM: " in str(caught.value)
    assert "Generator syft did not produce a readable SBOM: " in str(caught.value)


def test_empty_builtin_sbom_falls_through(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1"\n')
    (tmp_path / "uv.lock").write_text("version = 1\n")
    (tmp_path / "requirements.txt").write_text("ms==1\n")
    empty = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        body = empty if cmd[0] == "uv" else _NPM_CDX
        _out(cmd).write_text(json.dumps(body))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("uv", "cyclonedx-py")),
        patch("sbombox_core.generate._tool_version", return_value=(0, 12, 0)),
    ):
        result = generate_with_report(tmp_path, ["pypi"])

    assert [c[0] for c in calls] == ["uv", "cyclonedx-py"]
    assert result.generator == "cyclonedx-py"


def test_pnpm_hashes_are_filled_from_the_lockfile(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "demo", "version": "1.0.0"}')
    scoped, plain = _sha512_b64(b"scoped"), _sha512_b64(b"ms")
    (tmp_path / "pnpm-lock.yaml").write_text(_PNPM_LOCK % (scoped, plain))
    body = dict(_NPM_CDX)
    body["components"] = [
        {"type": "library", "name": "ms", "version": "2.1.3", "purl": "pkg:npm/ms@2.1.3"},
        {"type": "library", "name": "pkg", "group": "@scope", "version": "1.0.0",
         "purl": "pkg:npm/%40scope/pkg@1.0.0"},
    ]
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        Path(cmd[cmd.index("--out") + 1]).write_text(json.dumps(body))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm")),
        patch("sbombox_core.generate._tool_version", return_value=(11, 28, 12)),
    ):
        result = generate_with_report(tmp_path, ["npm"], fmt="cyclonedx-1.6")

    assert calls[0][calls[0].index("--sbom-spec-version") + 1] == "1.6"
    digests = {c.name: c.hashes[0].content for c in result.sbom.components}
    assert digests["ms"] == base64.b64decode(plain).hex()
    assert digests["pkg"] == base64.b64decode(scoped).hex()


_SYFT_CDX = {**_NPM_CDX, "metadata": {"component": {"type": "file", "name": "/work/demo"}}}


def _generate_with_syft(root: Path, version: tuple[int, ...] | None, *tools: str, error: bytes = b"") -> list[str]:
    """Generate with ``tools`` and syft installed, the first at ``version``; what was passed over."""

    def run(cmd, **kwargs):
        if cmd[0] != "syft":
            raise subprocess.CalledProcessError(1, cmd, stderr=error)
        _out(cmd).write_text(json.dumps(_SYFT_CDX))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("syft", *tools)),
        patch("sbombox_core.generate._tool_version", return_value=version),
    ):
        result = generate_with_report(root, ["npm"])
    assert result.generator == "syft"
    return result.passed_over


def _pnpm_project(root: Path, manifest: str = '{"name": "demo"}') -> Path:
    (root / "package.json").write_text(manifest)
    (root / "pnpm-lock.yaml").write_text(_PNPM_LOCK % (_sha512_b64(b"a"), _sha512_b64(b"b")))
    return root


@pytest.mark.parametrize(
    ("manifest", "version", "tools", "sentence"),
    [
        ('{"packageManager": "pnpm@10.33.4+sha512.abc"}', (10, 33, 4), ["pnpm"],
         "pnpm sbom was not used: it needs pnpm 11.1 or later, and package.json pins pnpm 10.33.4."),
        ('{"packageManager": "pnpm@11.2.0"}', (10, 0, 0), ["pnpm"],
         "pnpm sbom was not used: it needs pnpm 11.1 or later, and pnpm 10.0.0 is installed."),
        ("[" * 100_000, None, ["pnpm"],
         "pnpm sbom was not used: it needs pnpm 11.1 or later, "
         "and the installed version could not be read."),
        ("{}", None, [], "pnpm sbom was not used: pnpm is not installed."),
    ],
)
def test_a_passed_over_builtin_command_is_explained(
    tmp_path: Path, manifest: str, version: tuple[int, ...] | None, tools: list[str], sentence: str
) -> None:
    # One sentence, although two forms of the command were in the plan.
    assert _generate_with_syft(_pnpm_project(tmp_path, manifest), version, *tools) == [sentence]


def test_a_failed_builtin_command_is_explained(tmp_path: Path) -> None:
    error = b"npm error code EDEMO\nnpm error The demo is broken.\nnpm error log"
    assert _generate_with_syft(_npm_project(tmp_path), (12, 2, 0), "npm", error=error) == [
        "npm sbom was not used because it failed: The demo is broken."
    ]


def test_a_package_without_a_version_is_named_when_npm_fails_even_so(tmp_path: Path) -> None:
    error = b"npm error code EINVALIDPURLTYPE\nnpm error Invalid type \"range\" of package \"demo@\".\nnpm error log"
    [said] = _generate_with_syft(_npm_project(tmp_path), (12, 2, 0), "npm", error=error)
    assert "none or an invalid one: package.json." in said and said.endswith("and try again.")


def test_an_empty_builtin_sbom_is_explained(tmp_path: Path) -> None:
    empty = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}

    def run(cmd, **kwargs):
        _out(cmd).write_text(json.dumps(_SYFT_CDX if cmd[0] == "syft" else empty))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm", "syft")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 0, 0)),
    ):
        result = generate_with_report(_pnpm_project(tmp_path), ["npm"])
    assert result.passed_over == ["pnpm sbom was not used because it produced an SBOM with no components."]


def test_nothing_is_passed_over_when_another_form_of_the_command_works(tmp_path: Path) -> None:
    def run(cmd, **kwargs):
        if "--lockfile-only" not in cmd:
            raise subprocess.CalledProcessError(1, cmd, stderr=b"store is empty")
        _out(cmd).write_text(json.dumps(_NPM_CDX))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm", "syft")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 0, 0)),
    ):
        result = generate_with_report(_pnpm_project(tmp_path), ["npm"])
    assert result.generator == "pnpm sbom --lockfile-only" and result.passed_over == []


@pytest.mark.parametrize(
    ("pin", "generator", "passed_over"),
    [
        ("pnpm@11.13.1", "pnpm sbom", []),
        ("pnpm@10.33.4", "syft",
         ["pnpm sbom was not used: it needs pnpm 11.1 or later, and package.json pins pnpm 10.33.4."]),
        (None, "syft",
         ["pnpm sbom was not used: it needs pnpm 11.1 or later, and the installed version could not be read."]),
    ],
)
def test_a_slow_version_check_uses_the_pinned_version(
    tmp_path: Path, pin: str | None, generator: str, passed_over: list[str]
) -> None:
    """pnpm downloads the pinned version before it answers; a slow network must not change the generator."""
    from sbombox_core.generate import _version_of

    checks = 0

    def run(cmd, *, timeout=None, **kwargs):
        nonlocal checks
        if cmd[1] == "--version":
            checks += 1
            raise subprocess.TimeoutExpired(cmd, timeout)
        _out(cmd).write_text(json.dumps(_SYFT_CDX if cmd[0] == "syft" else _NPM_CDX))
        return MagicMock(returncode=0)

    project = _pnpm_project(tmp_path, json.dumps({"name": "demo", **({"packageManager": pin} if pin else {})}))
    _version_of.cache_clear()
    try:
        with (
            patch("sbombox_core.generate.subprocess.run", side_effect=run),
            patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm", "syft")),
        ):
            result = generate_with_report(project, ["npm"])
    finally:
        _version_of.cache_clear()
    assert (result.generator, result.passed_over) == (generator, passed_over)
    assert checks == 1


def test_a_command_that_hangs_is_not_tried_in_another_form(tmp_path: Path) -> None:
    ran: list[str] = []

    def run(cmd, *, timeout=None, **kwargs):
        ran.append(cmd[0])
        if cmd[0] == "pnpm":
            raise subprocess.TimeoutExpired(cmd, timeout)
        _out(cmd).write_text(json.dumps(_SYFT_CDX))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm", "syft")),
        patch("sbombox_core.generate._tool_version", return_value=(12, 0, 0)),
    ):
        result = generate_with_report(_pnpm_project(tmp_path), ["npm"])
    assert ran == ["pnpm", "syft"]
    assert result.generator == "syft" and result.passed_over[0].startswith("pnpm sbom was not used because it failed:")


def test_the_version_is_asked_in_the_project(tmp_path: Path) -> None:
    """pnpm answers with the version package.json pins, but only inside the project."""
    from sbombox_core.generate import _tool_version, _version_of

    seen: list[Any] = []

    def run(cmd, *, cwd=None, **kwargs):
        seen.append(cwd)
        return MagicMock(stdout=b"10.33.4\n" if cwd == tmp_path else b"12.31.0\n")

    _version_of.cache_clear()
    try:
        with (
            patch("sbombox_core.generate.subprocess.run", side_effect=run),
            patch("sbombox_core.generate._resolve_command", side_effect=_available("pnpm")),
        ):
            assert _tool_version("pnpm") == (12, 31, 0)
            assert _tool_version("pnpm", tmp_path) == (10, 33, 4)
    finally:
        _version_of.cache_clear()
    assert seen == [None, tmp_path]


def test_uv_sdist_hashes_are_promoted(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1"\n')
    (tmp_path / "uv.lock").write_text("version = 1\n")
    sdist = {"type": "distribution", "url": "https://files.example/amqp-5.4.0.tar.gz",
             "hashes": [{"alg": "SHA-256", "content": "a" * 64}]}
    wheel = {"type": "distribution", "url": "https://files.example/amqp-5.4.0-py3-none-any.whl",
             "hashes": [{"alg": "SHA-256", "content": "b" * 64}]}
    only_wheels = [dict(wheel), dict(wheel, url="https://files.example/x-1-cp312-macosx.whl")]
    body = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "components": [
            {"type": "library", "name": "amqp", "version": "5.4.0", "purl": "pkg:pypi/amqp@5.4.0",
             "externalReferences": [wheel, sdist]},
            {"type": "library", "name": "x", "version": "1", "purl": "pkg:pypi/x@1",
             "externalReferences": only_wheels},
        ],
    }

    def run(cmd, **kwargs):
        Path(cmd[cmd.index("--output-file") + 1]).write_text(json.dumps(body))
        return MagicMock(returncode=0, stdout=b"")

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("uv")),
        patch("sbombox_core.generate._tool_version", return_value=(0, 12, 23)),
    ):
        result = generate_with_report(tmp_path, ["pypi"])

    hashes = {c.name: [h.content for h in c.hashes] for c in result.sbom.components}
    assert hashes["amqp"] == ["a" * 64]  # the sdist, not the wheel
    assert hashes["x"] == []  # several platform wheels: no single right answer


def test_go_and_rust_tools_get_their_real_flags() -> None:
    assert GENERATORS["golang"]["args"][:2] == ["mod", "-json"]
    assert "--format" in GENERATORS["cargo"]["args"] and "--output-format" not in GENERATORS["cargo"]["args"]


def test_cargo_member_copies_are_cleaned_up(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text("[workspace]\n")
    (tmp_path / "Cargo.lock").write_text("")
    member = tmp_path / "crates" / "core"
    member.mkdir(parents=True)
    seen: list[str] = []

    def run(cmd, **kwargs):
        # cargo-cyclonedx writes <override>.json beside every Cargo.toml.
        name = cmd[cmd.index("--override-filename") + 1] + ".json"
        seen.append(name)
        for d in (tmp_path, member):
            (d / name).write_text(json.dumps(_NPM_CDX))
        return MagicMock(returncode=0)

    with (
        patch("sbombox_core.generate.subprocess.run", side_effect=run),
        patch("sbombox_core.generate._resolve_command", side_effect=_available("cargo-cyclonedx")),
    ):
        result = generate_with_report(tmp_path, ["cargo"])

    assert result.generator == "cargo-cyclonedx"
    assert seen[0].startswith(".sbombox-") and seen[0] != ".sbombox-output.json"  # unpredictable name
    assert not list(tmp_path.rglob(seen[0]))
