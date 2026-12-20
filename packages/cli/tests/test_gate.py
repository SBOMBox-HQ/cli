"""`sbombox push --wait / --fail-on-gate`: wait for the server's verdict and fail CI on it."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sbombox_cli.api_client import ApiClient, ApiError
from sbombox_cli.config import CliConfig
from sbombox_cli.main import app
from typer.testing import CliRunner

PROJECT = "018f2f7c-7d6a-7c9e-9a7a-4f2e3f6b9a01"
FAIL = {
    "status": "fail",
    "summary": "Gates failed: no_kev.",
    "policies": [{"name": "Release", "status": "fail", "failures": ["2 banned licenses"]}],
    "gates": [{"rule": "no_kev", "required": 0, "actual": 1, "passed": False}],
}


@pytest.fixture
def sbom(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for var in ("GITHUB_ACTIONS", "GITLAB_CI", "SBOMBOX_FAIL_ON_GATE", "SBOMBOX_WAIT_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SBOMBOX_TOKEN", "token")
    monkeypatch.setattr(ApiClient, "resolve_project", lambda self, identifier: PROJECT)
    monkeypatch.setattr(
        ApiClient, "upload_sbom", lambda self, project_id, path, **kw: {"id": "sbom-1", "provenance_level": "P1"}
    )
    path = tmp_path / "sbom.json"
    path.write_text("{}")
    return path


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: dict[str, Any]) -> list[str]:
    calls: list[str] = []
    queue = list(answers)

    def fake_gate(self: Any, project_id: str, sbom_id: str) -> dict[str, Any]:
        calls.append(sbom_id)
        return queue.pop(0) if len(queue) > 1 else queue[0]

    monkeypatch.setattr(ApiClient, "get_gate", fake_gate)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    return calls


def _push(sbom: Path, *args: str):
    return CliRunner().invoke(app, ["push", str(sbom), "--project", PROJECT, *args])


def test_push_without_flags_does_not_ask_for_the_gate(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    calls = _answers(monkeypatch, FAIL)
    result = _push(sbom)
    assert result.exit_code == 0, result.output
    assert calls == []


def test_fail_on_gate_exits_1_and_names_the_failed_rules(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    calls = _answers(monkeypatch, {"status": "pending"}, {"status": "pending"}, FAIL)
    result = _push(sbom, "--fail-on-gate")
    assert result.exit_code == 1, result.output
    assert calls == ["sbom-1"] * 3
    assert "Gate fail" in result.output
    assert "no_kev: required 0, actual 1" in result.output
    assert "2 banned licenses" in result.output


def test_fail_on_gate_passes(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    _answers(monkeypatch, {"status": "pass", "summary": "Passed 1 policies and 2 gates."})
    result = _push(sbom, "--fail-on-gate")
    assert result.exit_code == 0, result.output
    assert "Gate pass" in result.output


def test_rejected_sbom_fails_the_gate(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    _answers(monkeypatch, {"status": "error", "summary": "Not a CycloneDX or SPDX document."})
    assert _push(sbom, "--fail-on-gate").exit_code == 1


def test_wait_reports_but_never_fails(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    _answers(monkeypatch, FAIL)
    result = _push(sbom, "--wait")
    assert result.exit_code == 0, result.output
    assert "Gate fail" in result.output


def test_env_var_turns_it_on_and_json_includes_the_gate(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    _answers(monkeypatch, FAIL)
    monkeypatch.setenv("SBOMBOX_FAIL_ON_GATE", "true")
    result = _push(sbom, "--json")
    assert result.exit_code == 1
    assert json.loads(result.stdout.strip().splitlines()[-1])["gate"]["status"] == "fail"


def test_still_pending_at_timeout_exits_3(monkeypatch: pytest.MonkeyPatch, sbom: Path) -> None:
    _answers(monkeypatch, {"status": "pending"})
    result = _push(sbom, "--fail-on-gate", "--wait-timeout", "0")
    assert result.exit_code == 3, result.output
    assert "No result after 0 seconds" in result.output


def test_wait_for_gate_backs_off_and_stops_at_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    slept: list[float] = []
    client = ApiClient(CliConfig(api_url="https://api.example.test", token="t"))
    monkeypatch.setattr(ApiClient, "get_gate", lambda self, p, s: {"status": "pending"})

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    gate = client.wait_for_gate("p", "s", timeout=20, interval=3, sleep=sleep, clock=lambda: now[0])
    client.close()
    assert gate["status"] == "pending"
    assert sum(slept) == pytest.approx(20)
    assert slept[:3] == [3, 4.5, 6.75]


def test_old_server_without_the_endpoint_is_explained(monkeypatch: pytest.MonkeyPatch) -> None:
    client = ApiClient(CliConfig(api_url="https://api.example.test", token="t"))

    def not_found(self: Any, method: str, path: str, **kw: Any) -> None:
        raise ApiError("API error 404: Not found.")

    monkeypatch.setattr(ApiClient, "_request", not_found)
    with pytest.raises(ApiError, match="does not report gate results"):
        client.get_gate("p", "s")
    client.close()
