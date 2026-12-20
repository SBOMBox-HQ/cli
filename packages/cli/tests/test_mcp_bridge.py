"""``sbombox mcp`` stdio bridge."""

from __future__ import annotations

import io
import json

import httpx
from typer.testing import CliRunner

from sbombox_cli.commands.mcp import bridge
from sbombox_cli.main import app


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), headers={"Authorization": "Bearer sbxa_x"})


def test_forwards_requests_and_skips_notifications():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((request.headers["Authorization"], body["method"]))
        if "id" not in body:
            return httpx.Response(202)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"ok": True}})

    stdin = io.StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        "\n"
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    )
    stdout = io.StringIO()
    bridge(_client(handler), "https://api.example/mcp", stdin, stdout)
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert [r["id"] for r in replies] == [1, 2]
    assert [m for _, m in seen] == ["initialize", "notifications/initialized", "tools/list"]
    assert all(auth == "Bearer sbxa_x" for auth, _ in seen)


def test_problem_responses_become_jsonrpc_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(402, json={"detail": "Upgrade"}, headers={"content-type": "application/problem+json"})

    stdout = io.StringIO()
    bridge(_client(handler), "https://api.example/mcp", io.StringIO('{"jsonrpc":"2.0","id":7,"method":"ping"}\nnot json\n'), stdout)
    first, second = (json.loads(line) for line in stdout.getvalue().splitlines())
    assert first["id"] == 7 and "402" in first["error"]["message"] and "Upgrade" in first["error"]["message"]
    assert second["error"]["code"] == -32700


def test_requires_agent_token(monkeypatch):
    monkeypatch.delenv("SBOMBOX_AGENT_TOKEN", raising=False)
    result = CliRunner().invoke(app, ["mcp"])
    assert result.exit_code == 2
