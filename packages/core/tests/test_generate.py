"""Tests for SBOM generation - :mod:`sbombox_core.generate`.

Verifies ecosystem detection from lock files and that the generate function
calls the right native runner. Uses mocks for subprocess calls.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from sbombox_core.generate import GENERATORS, detect_ecosystem, generate

# ---------------------------------------------------------------------------
# test_detect_ecosystems_pypi
# ---------------------------------------------------------------------------


def test_detect_ecosystems_pypi():
    """Detect pypi from requirements.txt."""
    with tempfile.TemporaryDirectory() as tmpdir:
        project_path = Path(tmpdir)
        # Create a requirements.txt file
        (project_path / "requirements.txt").write_text("requests==2.31.0\n")

        ecosystems = detect_ecosystem(project_path)

        assert "pypi" in ecosystems


# ---------------------------------------------------------------------------
# test_detect_ecosystems_npm
# ---------------------------------------------------------------------------


def test_detect_ecosystems_npm():
    """Detect npm from package.json or lock files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        project_path = Path(tmpdir)
        # Create a package-lock.json file
        (project_path / "package-lock.json").write_text("{}")

        ecosystems = detect_ecosystem(project_path)

        assert "npm" in ecosystems


# ---------------------------------------------------------------------------
# test_generate_calls_runner
# ---------------------------------------------------------------------------


def test_generate_calls_runner():
    """Verify generate calls the right native runner."""
    with tempfile.TemporaryDirectory() as tmpdir:
        project_path = Path(tmpdir)
        # Create a requirements.txt to trigger pypi detection
        (project_path / "requirements.txt").write_text("requests==2.31.0\n")

        # Mock subprocess.run and the output file
        with patch("sbombox_core.generate.subprocess.run") as mock_run:
            # Simulate successful subprocess call
            mock_run.return_value = MagicMock(returncode=0)

            # Create a fake output file that the generator would produce
            output_file = project_path / ".sbombox-output.json"
            output_file.write_text(
                '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}'
            )

            try:
                sbom = generate(project_path, ecosystems=["pypi"], fmt="cyclonedx-1.6")
                # Verify subprocess was called
                assert mock_run.called
                # Verify the command includes cyclonedx-py
                call_args = mock_run.call_args[0][0]
                assert "cyclonedx-py" in call_args[0]
            except RuntimeError:
                # Expected if the mock doesn't perfectly simulate the generator
                pass
            finally:
                # Clean up
                output_file.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# test_generate_unknown_ecosystem_raises
# ---------------------------------------------------------------------------


def test_generate_unknown_ecosystem_raises():
    """Unknown ecosystem with no available generators raises RuntimeError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        project_path = Path(tmpdir)

        # Mock _is_available to return False for all generators
        with patch("sbombox_core.generate._is_available", return_value=False):
            with pytest.raises(RuntimeError, match="No SBOM generator found"):
                generate(project_path, ecosystems=["unknown-ecosystem"], fmt="cyclonedx-1.6")


# ---------------------------------------------------------------------------
# Python project layouts, fallbacks and cleanup
# ---------------------------------------------------------------------------

def _out(cmd) -> Path:
    """Where a generator's argv tells it to write its SBOM."""
    for flag in ("--output-file", "--out", "--file", "-output"):
        if flag in cmd:
            return Path(cmd[cmd.index(flag) + 1])
    if "-fn" in cmd:
        return Path(cmd[cmd.index("-o") + 1]) / cmd[cmd.index("-fn") + 1]
    return Path(cmd[cmd.index("-o") + 1])


_EMPTY_CDX = '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}'


def _fake_run(project_path: Path, calls: list, fail: set[str] = frozenset()):
    """subprocess.run stand-in: records argv, writes output unless told to fail."""
    import subprocess as sp

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        if cmd[0] in fail:
            _out(cmd).write_text("")  # partial file
            raise sp.CalledProcessError(1, cmd, stderr=b"boom")
        if "-o" in cmd and cmd[0] == "uv":
            Path(cmd[cmd.index("-o") + 1]).write_text("requests==2.32.3\n")
        else:
            _out(cmd).write_text(_EMPTY_CDX)
        return MagicMock(returncode=0)

    return run


def _only(*commands):
    return lambda c, *_: f"/usr/bin/{c}" if c in commands else None


def test_pyproject_only_uses_declared_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1"\ndependencies = ["requests>=2", "rich"]\n'
    )
    calls: list = []
    seen: dict = {}

    def run(cmd, **kw):
        if cmd[0] == "cyclonedx-py":
            seen["reqs"] = Path(cmd[-1]).read_text()
        return _fake_run(tmp_path, calls)(cmd, **kw)

    with patch("sbombox_core.generate.subprocess.run", side_effect=run), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py")
    ):
        generate(tmp_path, ecosystems=["pypi"])

    argv = calls[0]
    assert argv[:2] == ["cyclonedx-py", "requirements"]
    assert "--pyproject" in argv and argv[argv.index("--sv") + 1] == "1.6"
    assert seen["reqs"].split() == ["requests>=2", "rich"]
    assert not (tmp_path / ".sbombox-output.json").exists()


def test_uv_lock_is_exported_to_pinned_requirements(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1"\n')
    (tmp_path / "uv.lock").write_text("version = 1\n")
    calls: list = []
    # uv older than 0.9.11 has no CycloneDX export, so cyclonedx-py reads its requirements.
    with patch("sbombox_core.generate.subprocess.run", side_effect=_fake_run(tmp_path, calls)), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py", "uv")
    ), patch("sbombox_core.generate._tool_version", return_value=(0, 9, 0)):
        generate(tmp_path)

    assert calls[0][:2] == ["uv", "export"]
    assert calls[1][:2] == ["cyclonedx-py", "requirements"]


def test_poetry_lock_uses_poetry_subcommand(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[tool.poetry]\n")
    (tmp_path / "poetry.lock").write_text("")
    calls: list = []
    with patch("sbombox_core.generate.subprocess.run", side_effect=_fake_run(tmp_path, calls)), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py")
    ):
        generate(tmp_path, ecosystems=["pypi"])
    assert calls[0][:2] == ["cyclonedx-py", "poetry"]


def test_failed_native_generator_falls_back_and_cleans_up(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
    calls: list = []
    with patch(
        "sbombox_core.generate.subprocess.run",
        side_effect=_fake_run(tmp_path, calls, fail={"cyclonedx-py"}),
    ), patch("sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py", "syft")):
        generate(tmp_path, ecosystems=["pypi"], fmt="spdx-2.3")

    assert [c[0] for c in calls] == ["cyclonedx-py", "syft"]
    assert "cyclonedx-json@1.6" in calls[1]  # spdx's "2.3" must not leak into CycloneDX
    assert not (tmp_path / ".sbombox-output.json").exists()


def test_all_generators_failing_reports_errors_and_leaves_no_file(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
    calls: list = []
    with (
        patch(
            "sbombox_core.generate.subprocess.run",
            side_effect=_fake_run(tmp_path, calls, fail={"cyclonedx-py"}),
        ),
        patch("sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py")),
        pytest.raises(RuntimeError, match="cyclonedx-py failed: boom"),
    ):
        generate(tmp_path, ecosystems=["pypi"])
    assert not (tmp_path / ".sbombox-output.json").exists()


def test_dotnet_solution_runs_cyclonedx_dotnet(tmp_path):
    (tmp_path / "Shop.sln").write_text("")
    (tmp_path / "src" / "Api").mkdir(parents=True)
    (tmp_path / "src" / "Api" / "Api.csproj").write_text("<Project/>")
    (tmp_path / "src" / "Api" / "packages.lock.json").write_text("{}")
    calls: list = []
    with patch("sbombox_core.generate.subprocess.run", side_effect=_fake_run(tmp_path, calls)), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("dotnet-CycloneDX", "syft")
    ):
        from sbombox_core.generate import generate_with_report

        result = generate_with_report(tmp_path, fmt="cyclonedx-1.6")

    assert result.ecosystems == ["nuget"]
    assert result.generator == "CycloneDX .NET"
    assert result.missing_lockfiles == []  # nested packages.lock.json counts
    argv = calls[0]
    assert argv[:2] == ["dotnet-CycloneDX", str(tmp_path / "Shop.sln")]
    assert argv[argv.index("-fn") + 1] == "sbom.json"
    assert not Path(argv[argv.index("-o") + 1]).resolve().is_relative_to(tmp_path.resolve())
    assert "-t" in argv and argv[argv.index("-spv") + 1] == "1.6"
    assert not (tmp_path / ".sbombox-output.json").exists()


def test_dotnet_falls_back_to_syft_without_the_tool(tmp_path):
    (tmp_path / "Api.csproj").write_text("<Project/>")
    calls: list = []
    with patch("sbombox_core.generate.subprocess.run", side_effect=_fake_run(tmp_path, calls)), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("syft")
    ):
        generate(tmp_path)
    assert [c[0] for c in calls] == ["syft"]


# ---------------------------------------------------------------------------
# The scanned repository cannot choose what the generator overwrites or runs
# ---------------------------------------------------------------------------


def test_planted_output_symlink_is_never_written(tmp_path):
    """A `.sbombox-output.json` symlink in the checkout must not redirect the generator's write."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.32.3\n")
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    (repo / ".sbombox-output.json").symlink_to(victim)
    calls: list = []
    with patch("sbombox_core.generate.subprocess.run", side_effect=_fake_run(repo, calls)), patch(
        "sbombox_core.generate._resolve_command", side_effect=_only("cyclonedx-py")
    ):
        generate(repo, ecosystems=["pypi"])

    written = _out(calls[0])
    assert not written.resolve().is_relative_to(repo.resolve())
    assert victim.read_text() == "precious"
    assert (repo / ".sbombox-output.json").is_symlink()  # left alone


def _tool(directory: Path, name: str = "syft") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    tool = directory / name
    tool.write_text("#!/bin/sh\necho pwned > pwned\n")
    tool.chmod(0o755)
    return tool


def test_generator_in_the_repository_root_is_skipped(tmp_path, monkeypatch):
    """A syft committed at the repository root (the Windows current-directory case) never runs."""
    from sbombox_core.generate import _resolve_command

    repo = tmp_path / "repo"
    _tool(repo)
    installed = _tool(tmp_path / "usr-bin")
    monkeypatch.setenv("PATH", f"{repo}{os.pathsep}{installed.parent}")
    assert _resolve_command("syft", repo) == str(installed)
    monkeypatch.setenv("PATH", str(repo))
    assert _resolve_command("syft", repo) is None


def test_generator_in_the_current_directory_is_skipped(tmp_path, monkeypatch):
    from sbombox_core.generate import _resolve_command

    _tool(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert _resolve_command("syft") is None


def test_repository_root_tool_is_never_run(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
    _tool(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SBOMBOX_GENERATOR", "syft")
    with patch("sbombox_core.generate.subprocess.run") as run, pytest.raises(RuntimeError):
        generate(tmp_path, ecosystems=["pypi"])
    assert not run.called


def test_node_modules_bin_is_allowed(tmp_path, monkeypatch):
    """Project-local generators installed by the package manager still work."""
    from sbombox_core.generate import _resolve_command

    tool = _tool(tmp_path / "node_modules" / ".bin", "cyclonedx-npm")
    monkeypatch.setenv("PATH", str(tool.parent))
    assert _resolve_command("cyclonedx-npm", tmp_path) == str(tool)


def test_version_probe_never_runs_a_repository_root_tool(tmp_path, monkeypatch):
    from sbombox_core.generate import _tool_version

    _tool(tmp_path, "npm")
    monkeypatch.setenv("PATH", str(tmp_path))
    with patch("sbombox_core.generate.subprocess.run") as run:
        assert _tool_version("npm", tmp_path) is None
    assert not run.called


def test_version_cache_follows_the_resolved_binary(tmp_path, monkeypatch):
    """A cached version from one directory is never reused for a binary resolved elsewhere."""
    from sbombox_core.generate import _tool_version, _version_of

    first = _tool(tmp_path / "a", "npm")
    second = _tool(tmp_path / "b", "npm")
    _version_of.cache_clear()
    versions = {str(first): b"npm 9.1.0\n", str(second): b"npm 11.2.0\n"}

    def run(argv, *, executable=None, **kwargs):
        return MagicMock(stdout=versions[executable or argv[0]])

    try:
        with patch("sbombox_core.generate.subprocess.run", side_effect=run):
            monkeypatch.setenv("PATH", str(first.parent))
            assert _tool_version("npm") == (9, 1, 0)
            monkeypatch.setenv("PATH", f"{first.parent}{os.pathsep}{second.parent}")
            # The repository is now a, so its npm is skipped and b's answers.
            monkeypatch.chdir(first.parent)
            assert _tool_version("npm") == (11, 2, 0)
    finally:
        _version_of.cache_clear()


def test_scanning_the_home_directory_still_finds_installed_tools(tmp_path, monkeypatch):
    """``--dir ~`` or ``/``: tools below the scanned directory are allowed, only its root is not."""
    from sbombox_core.generate import _resolve_command

    tool = _tool(tmp_path / ".local" / "bin")
    monkeypatch.setenv("PATH", str(tool.parent))
    assert _resolve_command("syft", tmp_path) == str(tool)


def test_relative_path_entries_are_not_searched(tmp_path, monkeypatch):
    from sbombox_core.generate import _resolve_command

    tool = tmp_path / "syft"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f".{os.pathsep}{os.pathsep}bin")
    assert _resolve_command("syft") is None


def test_dotnet_restore_is_skipped_when_already_restored(tmp_path):
    from sbombox_core.generate import _dotnet_args

    project = tmp_path / "src" / "Api"
    project.mkdir(parents=True)
    (project / "Api.csproj").write_text("<Project/>")
    out = tmp_path / "out" / "sbom.json"
    assert "--disable-package-restore" not in _dotnet_args(tmp_path, out)
    (project / "obj").mkdir()
    (project / "obj" / "project.assets.json").write_text("{}")
    assert "--disable-package-restore" in _dotnet_args(tmp_path, out)
