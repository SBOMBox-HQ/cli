"""``sbombox mcp`` - connect a stdio-only MCP client to SBOMBox.

Most MCP clients can talk to ``https://api.sbombox.com/mcp`` directly. This
command bridges the ones that only launch local (stdio) servers: it reads
JSON-RPC messages from stdin, forwards each to the API with the agent token,
and writes the replies to stdout. Nothing else is ever written to stdout.

Environment:
  SBOMBOX_AGENT_TOKEN  Agent token from Settings → AI agents (required).
  SBOMBOX_API_URL      API origin (default https://api.sbombox.com; https only).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

import httpx
import typer

from sbombox_cli.config import load_config, refuse_credentials_on_conflict

EXIT_CONFIG = 2


def _error(rid: Any, message: str, code: int = -32603) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def bridge(client: httpx.Client, url: str, stdin: TextIO, stdout: TextIO) -> None:
    """Forward newline-delimited JSON-RPC from ``stdin`` to ``url`` until EOF."""
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            stdout.write(json.dumps(_error(None, "Parse error", -32700)) + "\n")
            stdout.flush()
            continue
        rid = message.get("id") if isinstance(message, dict) else None
        try:
            resp = client.post(url, content=line.encode(), headers={"Content-Type": "application/json",
                                                                   "Accept": "application/json, text/event-stream"})
        except httpx.HTTPError as exc:
            reply: Any = _error(rid, f"SBOMBox is unreachable: {exc.__class__.__name__}")
        else:
            if resp.status_code == 202:
                continue
            if resp.headers.get("content-type", "").startswith("application/problem+json"):
                detail = resp.json().get("detail", resp.reason_phrase)
                reply = _error(rid, f"SBOMBox refused the request ({resp.status_code}): {detail}")
            else:
                try:
                    reply = resp.json()
                except ValueError:
                    reply = _error(rid, f"Unexpected response from SBOMBox ({resp.status_code}).")
        if rid is None and isinstance(reply, dict) and "error" in reply and not isinstance(message, list):
            # Never answer a notification, even with an error.
            continue
        stdout.write(json.dumps(reply) + "\n")
        stdout.flush()


def mcp() -> None:
    """Run a stdio MCP server that proxies to SBOMBox (for local-only MCP clients)."""
    token = os.environ.get("SBOMBOX_AGENT_TOKEN", "").strip()
    if not token.startswith("sbxa_"):
        sys.stderr.write(
            "sbombox mcp: set SBOMBOX_AGENT_TOKEN to an agent token (Settings → AI agents in SBOMBox).\n"
        )
        raise typer.Exit(EXIT_CONFIG)
    config = load_config()
    refuse_credentials_on_conflict(config)
    api_url = config.api_url.rstrip("/")
    # SBOMBOX_API_URL / ~/.sbombox/config.yml only (never a repository's .sbombox.yml), and https.
    with httpx.Client(headers={"Authorization": f"Bearer {token}", "User-Agent": "sbombox-cli-mcp"},
                      timeout=60.0, follow_redirects=False) as client:
        bridge(client, f"{api_url}/mcp", sys.stdin, sys.stdout)
