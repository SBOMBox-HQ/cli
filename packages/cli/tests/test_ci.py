"""CI detection, keyless auth and repository trust for the CLI."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_cli import ci_auth
from sbombox_cli.ci_detect import detect_ci, forge_of, repository_slug
from sbombox_cli.commands.ci import build_rule, merge_rule
from sbombox_cli.main import app
from typer.testing import CliRunner

_CI_VARS = (
    "GITHUB_ACTIONS", "GITLAB_CI", "BITBUCKET_PIPELINE", "JENKINS_URL", "CIRCLECI", "TF_BUILD",
    "SBOMBOX_TOKEN", "SBOMBOX_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for var in _CI_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)


def _github_env(monkeypatch: pytest.MonkeyPatch, **extra: str) -> None:
    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "acme/api",
        "GITHUB_RUN_ID": "42",
        "GITHUB_REF_NAME": "7/merge",
        "GITHUB_HEAD_REF": "feature/x",
        "GITHUB_SHA": "0123abc",
        "GITHUB_EVENT_NAME": "pull_request",
        **extra,
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)


class TestDetect:
    def test_pull_request_uses_head_branch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _github_env(monkeypatch)
        ctx = detect_ci()
        assert ctx.branch == "feature/x"
        assert ctx.run_url == "https://github.com/acme/api/actions/runs/42"
        assert ctx.as_metadata()["event"] == "pull_request"

    def test_push_uses_ref_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _github_env(monkeypatch, GITHUB_REF_NAME="main", GITHUB_HEAD_REF="")
        assert detect_ci().branch == "main"

    @pytest.mark.parametrize(
        ("url", "slug", "forge"),
        [
            ("https://github.com/acme/api.git", "acme/api", "github"),
            ("git@github.com:acme/api.git", "acme/api", "github"),
            ("https://gitlab.com/group/sub/proj", "group/sub/proj", "gitlab"),
            ("ssh://git@example.org/team/repo.git", "team/repo", None),
        ],
    )
    def test_remote_parsing(self, url: str, slug: str, forge: str | None) -> None:
        assert repository_slug(url) == slug
        assert forge_of(url) == forge


class TestTrustRules:
    def test_github_rule(self) -> None:
        assert build_rule("github", "acme/api", "main") == {
            "provider": "github", "repository": "acme/api", "ref_patterns": ["refs/heads/main"],
        }

    def test_gitlab_rule_uses_project_path(self) -> None:
        assert build_rule("gitlab", "group/proj") == {"provider": "gitlab", "project_path": "group/proj"}

    def test_merge_keeps_existing_and_is_idempotent(self) -> None:
        existing = {"identities": [{"provider": "github", "repository": "acme/web"}], "note": "keep"}
        rule = build_rule("github", "acme/api")
        merged, changed = merge_rule(existing, rule)
        assert changed and merged["note"] == "keep" and len(merged["identities"]) == 2
        _again, changed_again = merge_rule(merged, rule)
        assert not changed_again


class TestCiAuth:
    def test_github_token_requested_with_audience(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://runner/token?x=1")
        monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-secret")
        seen: dict[str, Any] = {}

        def fake_get(url: str, **kwargs: Any) -> httpx.Response:
            seen.update(url=url, **kwargs)
            return httpx.Response(200, json={"value": "id-token"}, request=httpx.Request("GET", url))

        monkeypatch.setattr(ci_auth.httpx, "get", fake_get)
        assert ci_auth.ci_identity_token() == "id-token"
        assert seen["params"] == {"audience": "sbombox-api"}
        assert seen["headers"]["Authorization"] == "bearer runner-secret"

    def test_missing_permission_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        with pytest.raises(ci_auth.CiAuthError, match="id-token: write"):
            ci_auth.exchange_ci_token("https://api", "proj")

    def test_refusal_points_at_trust(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SBOMBOX_ID_TOKEN", "id-token")
        monkeypatch.setattr(
            ci_auth.httpx, "post",
            lambda url, **kw: httpx.Response(403, json={"detail": "no rule"}, request=httpx.Request("POST", url)),
        )
        with pytest.raises(ci_auth.CiAuthError, match="sbombox ci trust"):
            ci_auth.exchange_ci_token("https://api", "proj")


class TestPush:
    def test_keyless_push_in_ci(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        _github_env(monkeypatch)
        sbom = tmp_path / "sbom.json"
        sbom.write_text("{}")
        monkeypatch.setattr(
            ci_auth, "exchange_ci_token",
            lambda api_url, project, user_agent="": {
                "access_token": "short-lived",
                "provenance": {
                    "project_id": "018f2f7c-7d6a-7c9e-9a7a-4f2e3f6b9a01",
                    "repository": "acme/api",
                    "provider": "github",
                },
            },
        )
        calls: dict[str, Any] = {}

        def fake_upload(self: Any, project_id: str, path: Path, **kwargs: Any) -> dict[str, Any]:
            calls.update(project_id=project_id, token=self._config.token, **kwargs)
            return {"id": "sbom-1", "provenance_level": "P2", "branch": kwargs["branch"]}

        monkeypatch.setattr("sbombox_cli.api_client.ApiClient.upload_sbom", fake_upload)
        result = CliRunner().invoke(app, ["push", str(sbom), "--project", "acme/api", "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout.strip().splitlines()[-1])["provenance_level"] == "P2"
        assert calls["project_id"] == "018f2f7c-7d6a-7c9e-9a7a-4f2e3f6b9a01"  # resolved by the exchange
        assert calls["token"] == "short-lived"
        assert calls["branch"] == "feature/x"
        assert calls["ci"]["commit"] == "0123abc"

    def test_no_credentials_outside_ci(self, tmp_path: Path) -> None:
        sbom = tmp_path / "sbom.json"
        sbom.write_text("{}")
        result = CliRunner().invoke(app, ["push", str(sbom), "--project", "p"])
        assert result.exit_code == 5


def test_unknown_compliance_profile_is_an_error(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
    result = CliRunner().invoke(app, ["compliance", str(sbom), "--profile", "cra-2099"])
    assert result.exit_code == 2
    assert "cra-readiness" in result.output


def test_short_compliance_alias_resolves_to_current_ruleset(tmp_path: Path) -> None:
    """Aliases are explicit (documented in PROFILE_ALIASES), not a silent fallback."""
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
    result = CliRunner().invoke(app, ["compliance", str(sbom), "--profile", "cisa", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert "CISA SBOM Minimum Elements" in result.output


class TestApiClientAuthentication:
    def test_expired_access_token_refreshes_once_and_rotates(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sbombox_cli.api_client import ApiClient
        from sbombox_cli.config import CliConfig

        client = ApiClient(CliConfig(api_url="https://api.example", token="expired", token_source="login"))
        responses = iter([
            httpx.Response(401, json={"detail": "expired"}, request=httpx.Request("GET", "https://api.example/v1/me/")),
            httpx.Response(200, json={"email": "user@example.com"}, request=httpx.Request("GET", "https://api.example/v1/me/")),
        ])
        monkeypatch.setattr(client._client, "request", lambda *args, **kwargs: next(responses))
        monkeypatch.setattr("sbombox_cli.auth.load_refresh_token", lambda api_url: "old-refresh")
        stored: dict[str, str] = {}
        monkeypatch.setattr("sbombox_cli.auth.store_token", lambda api_url, token: stored.update(access=token))
        monkeypatch.setattr("sbombox_cli.auth.store_refresh_token",
                            lambda api_url, token: stored.update(refresh=token))

        def refresh(url: str, **kwargs: Any) -> httpx.Response:
            assert kwargs["json"]["refresh_token"] == "old-refresh"
            return httpx.Response(200, json={
                "access_token": "fresh-access", "refresh_token": "fresh-refresh"
            }, request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx, "post", refresh)
        assert client.whoami()["email"] == "user@example.com"
        assert stored == {"access": "fresh-access", "refresh": "fresh-refresh"}
        assert client._auth.token == "fresh-access"
        client.close()

    @staticmethod
    def _client(answers):
        """A client whose requests are answered by *answers*, a function of path and parameters."""
        from sbombox_cli.api_client import ApiClient

        client = ApiClient.__new__(ApiClient)
        client._request = lambda method, path, params=None, **_: answers(path, params or {})
        return client

    def test_a_project_is_found_by_name_without_listing_anything(self) -> None:
        from sbombox_cli.api_client import ApiError

        def answers(path, params):
            assert path == "/v1/projects/lookup/", "a CI token may not list organizations"
            return {"results": [{"id": "1"}] if params["project"] == "acme/api" else [{"id": "1"}, {"id": "2"}]}

        client = self._client(answers)
        assert client.resolve_project("acme/api") == "1"
        with pytest.raises(ApiError, match="ambiguous"):
            client.resolve_project("api")

    def test_a_signed_out_command_says_how_to_sign_in(self) -> None:
        from sbombox_cli.api_client import ApiClient, ApiError
        from sbombox_cli.config import CliConfig

        client = ApiClient(CliConfig(api_url="https://api.example"))
        client._client = httpx.Client(base_url="https://api.example", transport=httpx.MockTransport(
            lambda request: httpx.Response(401, json={"detail": "Authentication credentials were not provided."})))
        with pytest.raises(ApiError, match="sbombox login") as raised:
            client.list_projects()
        assert raised.value.exit_code == 5

    def test_every_page_of_projects_is_read(self) -> None:
        """An organization can have more than one page; an older server has no lookup."""
        from sbombox_cli.api_client import ApiError

        def answers(path, params):
            if path == "/v1/orgs/":
                return {"results": [{"slug": "acme"}, {"slug": "other"}], "next": None}
            if path == "/v1/projects/lookup/":
                raise ApiError("API error 404: Not found")
            org = path.split("/")[3]
            page = int(params.get("cursor", 0))
            return {
                "results": [{"id": f"{org}-{page}-{n}", "slug": f"p{page * 100 + n}", "organization": org} for n in range(100)],
                "next": f"http://proxy.internal{path}?cursor={page + 1}" if page < 2 else None,
            }

        client = self._client(answers)
        assert len(client.list_projects()) == 600
        assert client.resolve_project("other/p250") == "other-2-50"

    def test_trust_rules_are_asked_for_by_id(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """`ci show -p acme/api` sent the name in the address, where only an id works."""
        from sbombox_cli.api_client import ApiClient

        asked: list[str] = []
        monkeypatch.setenv("SBOMBOX_TOKEN", "sbx_test")
        monkeypatch.setattr(ApiClient, "_request", lambda self, method, path, **_: (
            asked.append(f"{method} {path}"),
            {"results": [{"id": "the-id"}]} if "lookup" in path else {"trust_rules": {"identities": []}},
        )[1])
        for command in (["show"], ["trust", "--repo", "acme/api", "--provider", "github"]):
            asked.clear()
            result = CliRunner().invoke(app, ["ci", *command, "--project", "acme/api"])
            assert result.exit_code == 0, result.output
            assert asked[1] == "GET /v1/projects/the-id/trust-rules/"

    def test_logout_revokes_access_and_refresh_tokens(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sbombox_cli.config import CliConfig

        revoked: list[str] = []
        cleared: list[bool] = []
        monkeypatch.setattr("sbombox_cli.config.load_config", lambda: CliConfig(api_url="https://api.example"))
        monkeypatch.setattr("sbombox_cli.auth.load_token", lambda api_url: "access")
        monkeypatch.setattr("sbombox_cli.auth.load_refresh_token", lambda api_url: "refresh")
        monkeypatch.setattr("sbombox_cli.auth.revoke_token", lambda api_url, token: revoked.append(token))
        monkeypatch.setattr("sbombox_cli.auth.clear_token", lambda api_url: cleared.append(True))
        result = CliRunner().invoke(app, ["logout"])
        assert result.exit_code == 0
        assert revoked == ["access", "refresh"]
        assert cleared == [True]
