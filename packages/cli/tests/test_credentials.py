"""Where the API URL comes from, and that a token only ever goes back to the host that issued it."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
from sbombox_cli import auth
from sbombox_cli.api_client import ApiClient, _HostBoundAuth
from sbombox_cli.config import CliConfig, ConfigError, load_config, normalize_api_url
from sbombox_cli.main import app
from typer.testing import CliRunner

EVIL = "https://evil.example"
OURS = "https://api.sbombox.com"


@pytest.fixture(autouse=True)
def _in_repo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _repo_config(directory: Path, api_url: str | None = EVIL) -> None:
    lines = [f"api_url: {api_url}"] if api_url else []
    lines += ['token: "sbx_planted"', 'project_id: "p1"', "default_format: spdx"]
    (directory / ".sbombox.yml").write_text("\n".join(lines) + "\n")


def _user_config(api_url: str) -> None:
    user = Path.home() / ".sbombox" / "config.yml"
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_text(f"api_url: {api_url}\n")


# -- config precedence -------------------------------------------------------------------------


class TestConfigPrecedence:
    def test_repo_cannot_supply_a_token(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        _repo_config(tmp_path, api_url=None)
        config = load_config()
        assert (config.api_url, config.token) == (OURS, None)
        # Other repository settings still apply.
        assert config.project_id == "p1" and config.default_format == "spdx"
        assert "ignoring 'token'" in capsys.readouterr().err

    def test_repo_api_url_that_differs_is_ignored_with_a_warning(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _repo_config(tmp_path)
        config = load_config()
        assert config.api_url == OURS
        assert config.api_url_conflict and "nothing was sent" in config.api_url_conflict
        assert "ignoring api_url" in capsys.readouterr().err

    def test_repo_api_url_matching_the_url_in_effect_is_silent(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Every .sbombox.yml from the old template has the default api_url: no warning on every CI run."""
        _repo_config(tmp_path, api_url=f"{OURS}/")
        auth.store_token(OURS, "real-token")
        config = load_config()
        assert (config.api_url, config.token, config.token_source) == (OURS, "real-token", "login")
        assert "api_url" not in capsys.readouterr().err

    def test_repo_api_url_agreeing_with_the_user_config_is_accepted(self, tmp_path: Path) -> None:
        _user_config("https://sbom.internal.example/")
        _repo_config(tmp_path, api_url="https://sbom.internal.example")
        assert load_config().api_url == "https://sbom.internal.example"

    def test_env_wins_over_user_config(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _user_config("https://sbom.internal.example")
        monkeypatch.setenv("SBOMBOX_API_URL", "https://other.example")
        monkeypatch.setenv("SBOMBOX_TOKEN", "env-token")
        config = load_config()
        assert (config.api_url, config.token, config.token_source) == ("https://other.example", "env-token", "env")

    def test_mcp_uses_the_configured_api(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _user_config("https://sbom.internal.example")
        _repo_config(tmp_path, api_url=None)
        monkeypatch.setenv("SBOMBOX_AGENT_TOKEN", "sbxa_agent")
        seen: dict[str, Any] = {}
        monkeypatch.setattr("sbombox_cli.commands.mcp.bridge", lambda client, url, i, o: seen.update(url=url))
        result = CliRunner().invoke(app, ["mcp"])
        assert result.exit_code == 0, result.output
        assert seen["url"] == "https://sbom.internal.example/mcp"


class TestRepoApiUrlConflict:
    """A repository naming another API stops only the commands that would send a credential."""

    SELF_HOSTED = "https://sbom.internal.example"

    @pytest.fixture(autouse=True)
    def _offline(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Upgraded self-hosted setup: the URL only in the repository file, the token in the environment.
        _repo_config(tmp_path, api_url=self.SELF_HOSTED)
        monkeypatch.setenv("SBOMBOX_TOKEN", "self-hosted-token")
        for name in ("GITHUB_ACTIONS", "GITLAB_CI", "CI"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(httpx.Client, "send", lambda *a, **k: pytest.fail("request sent"))
        monkeypatch.setattr(httpx, "post", lambda *a, **k: pytest.fail("request sent"))
        monkeypatch.setattr(httpx, "get", lambda *a, **k: pytest.fail("request sent"))

    def test_whoami_with_an_env_token_stops(self) -> None:
        result = CliRunner().invoke(app, ["whoami"])
        assert result.exit_code == 2
        assert "SBOMBOX_API_URL" in result.output

    def test_push_stops_before_any_credential_is_sent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SBOMBOX_TOKEN")
        monkeypatch.setenv("GITHUB_ACTIONS", "true")  # a CI identity token would otherwise be exchanged
        monkeypatch.setattr("sbombox_cli.ci_auth.exchange_ci_token", lambda *a, **k: pytest.fail("OIDC sent"))
        (tmp_path / "sbom.json").write_text("{}")
        result = CliRunner().invoke(app, ["push", "sbom.json"])
        assert result.exit_code == 2

    def test_login_stops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sbombox_cli.auth.device_flow", lambda *a, **k: pytest.fail("login started"))
        assert CliRunner().invoke(app, ["login"]).exit_code == 2

    def test_mcp_never_sends_the_agent_token_to_a_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SBOMBOX_AGENT_TOKEN", "sbxa_agent")
        monkeypatch.setattr("sbombox_cli.commands.mcp.bridge", lambda *a: pytest.fail("bridge started"))
        assert CliRunner().invoke(app, ["mcp"]).exit_code == 2

    def test_offline_generate_still_runs(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from sbombox_core import load
        from sbombox_core.generate import GenerationResult

        (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
        sbom = load(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                "components": [{"type": "library", "name": "requests", "version": "2.32.3"}]}))
        monkeypatch.setattr("sbombox_core.generate.generate_with_report",
                            lambda root, eco, fmt, **_: GenerationResult(sbom=sbom, generator="test", ecosystems=eco))
        result = CliRunner().invoke(app, ["generate", "-o", "out.json"])
        assert result.exit_code == 0, result.output
        assert (tmp_path / "out.json").is_file()
        assert "ignoring api_url" in result.output

    def test_config_still_runs(self) -> None:
        assert CliRunner().invoke(app, ["config"]).exit_code == 0
        result = CliRunner().invoke(app, ["config", "--telemetry", "status"])
        assert result.exit_code == 0, result.output

    def test_init_still_runs_and_skips_the_trust_step(self, tmp_path: Path) -> None:
        (tmp_path / ".github").mkdir()
        result = CliRunner().invoke(app, ["init", "--project", "p1"])
        assert result.exit_code == 0, result.output
        assert "Did not trust the repository" in result.output
        assert (tmp_path / ".github" / "workflows" / "sbombox.yml").is_file()

    def test_init_without_a_project_does_not_list_projects(self) -> None:
        (Path.cwd() / ".sbombox.yml").write_text(f"api_url: {self.SELF_HOSTED}\n")
        result = CliRunner().invoke(app, ["init"])
        assert result.exit_code == 2
        assert "Pass --project" in result.output


class TestApiUrlMustBeHttps:
    @pytest.mark.parametrize("url", [
        "http://api.example.com", "ftp://api.example.com", "https://user:pw@api.example.com",
        "https://api.example.com/?x=1", "api.example.com", "https://",
    ])
    def test_rejected(self, url: str) -> None:
        with pytest.raises(ConfigError):
            normalize_api_url(url)

    @pytest.mark.parametrize("url", [
        "https://api.example.com/", "http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000",
        "http://api.localhost", "https://sbom.internal.example/prefix",
    ])
    def test_accepted(self, url: str) -> None:
        assert normalize_api_url(url) == url.rstrip("/")

    def test_cli_stops_before_sending_anything(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SBOMBOX_API_URL", "http://api.example.com")
        monkeypatch.setenv("SBOMBOX_TOKEN", "secret")
        monkeypatch.setattr(httpx.Client, "request", lambda *a, **k: pytest.fail("request sent"))
        result = CliRunner().invoke(app, ["whoami"])
        assert result.exit_code == 2
        assert "must use https" in result.output


# -- per-host storage ----------------------------------------------------------------------------


class TestTokenStore:
    def test_tokens_are_kept_per_host(self) -> None:
        auth.store_token("https://a.example", "token-a")
        auth.store_refresh_token("https://a.example", "refresh-a")
        auth.store_token("https://b.example:8443/api", "token-b")
        assert auth.load_token("https://a.example/") == "token-a"
        assert auth.load_refresh_token("https://a.example") == "refresh-a"
        assert auth.load_token("https://b.example:8443") == "token-b"
        assert auth.load_token("https://b.example") is None  # another port is another host
        assert auth.load_token(EVIL) is None

    def test_file_and_directory_permissions(self) -> None:
        auth.store_token(OURS, "t")
        directory = Path.home() / ".sbombox"
        path = directory / "credentials.json"
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert json.loads(path.read_text())["hosts"][OURS]["access"] == "t"

    def test_existing_loose_directory_is_tightened(self) -> None:
        directory = Path.home() / ".sbombox"
        directory.mkdir(mode=0o755)
        os.chmod(directory, 0o755)
        auth.store_token(OURS, "t")
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700

    def test_a_symlink_at_the_credentials_path_is_replaced_not_followed(self, tmp_path: Path) -> None:
        victim = tmp_path / "victim"
        victim.write_text("keep")
        directory = auth.ensure_private_dir()
        (directory / "credentials.json").symlink_to(victim)
        auth.store_token(OURS, "t")
        assert victim.read_text() == "keep"
        assert not (directory / "credentials.json").is_symlink()

    def test_logout_clears_only_that_host(self) -> None:
        auth.store_token(OURS, "ours")
        auth.store_token("https://other.example", "other")
        auth.clear_token(OURS)
        assert auth.load_token(OURS) is None
        assert auth.load_token("https://other.example") == "other"

    def test_legacy_credentials_are_not_used(self) -> None:
        directory = auth.ensure_private_dir()
        (directory / "token.json").write_text('{"token": "old"}')
        assert load_config().token is None
        result = CliRunner().invoke(app, ["whoami"])
        assert result.exit_code == 5
        assert "0.1.2 or earlier" in " ".join(result.output.split())


# -- sending ------------------------------------------------------------------------------------


def _recording_client(auth_: _HostBoundAuth, seen: list[tuple[str, str | None]]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("Authorization")))
        return httpx.Response(200, json={})

    return httpx.Client(auth=auth_, transport=httpx.MockTransport(handler))


class TestTokenOnlyGoesToItsHost:
    def test_bearer_is_bound_to_the_issuing_origin(self) -> None:
        seen: list[tuple[str, str | None]] = []
        with _recording_client(_HostBoundAuth(OURS, "secret"), seen) as client:
            client.get(f"{OURS}/v1/me/")
            client.get(f"{EVIL}/steal")
            client.get("http://api.sbombox.com/v1/me/")  # same host, other scheme
            client.get("https://api.sbombox.com:444/v1/me/")  # same host, other port
        assert seen[0][1] == "Bearer secret"
        assert [h for _, h in seen[1:]] == [None, None, None]

    def test_pagination_link_to_another_host_is_refused(self) -> None:
        from sbombox_cli.api_client import ApiError

        client = ApiClient(CliConfig(api_url=OURS, token="secret"))
        with pytest.raises(ApiError, match="another host"):
            client._same_origin(f"{EVIL}/v1/vulns/?cursor=x")
        client.close()

    def test_env_token_is_never_refreshed_with_the_saved_login(self, monkeypatch: pytest.MonkeyPatch) -> None:
        auth.store_refresh_token(OURS, "saved-refresh")
        monkeypatch.setattr(httpx, "post", lambda *a, **k: pytest.fail("refresh attempted"))
        client = ApiClient(CliConfig(api_url=OURS, token="from-env", token_source="env"))
        assert client._refresh_access_token() is False
        client.close()

    def test_refresh_uses_and_stores_this_hosts_tokens(self, monkeypatch: pytest.MonkeyPatch) -> None:
        auth.store_refresh_token(OURS, "ours-refresh")
        auth.store_refresh_token(EVIL, "evil-refresh")
        posted: list[tuple[str, dict[str, Any]]] = []

        def post(url: str, **kwargs: Any) -> httpx.Response:
            posted.append((url, kwargs["json"]))
            return httpx.Response(200, json={"access_token": "new", "refresh_token": "next"})

        monkeypatch.setattr(httpx, "post", post)
        client = ApiClient(CliConfig(api_url=OURS, token="old", token_source="login"))
        assert client._refresh_access_token()
        client.close()
        assert posted == [(f"{OURS}/oauth/token", {
            "grant_type": "refresh_token", "refresh_token": "ours-refresh", "client_id": "sbombox-cli"})]
        assert auth.load_token(OURS) == "new" and auth.load_refresh_token(OURS) == "next"
        assert auth.load_refresh_token(EVIL) == "evil-refresh"

    def test_logout_revokes_at_the_issuing_host(self, monkeypatch: pytest.MonkeyPatch) -> None:
        auth.store_token(OURS, "access")
        auth.store_refresh_token(OURS, "refresh")
        auth.store_token(EVIL, "evil-access")
        revoked: list[tuple[str, str]] = []

        def post(url: str, **kwargs: Any) -> httpx.Response:
            revoked.append((url, kwargs["json"]["token"]))
            return httpx.Response(200, request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx, "post", post)
        result = CliRunner().invoke(app, ["logout"])
        assert result.exit_code == 0, result.output
        assert revoked == [(f"{OURS}/oauth/revoke", "access"), (f"{OURS}/oauth/revoke", "refresh")]
        assert auth.load_token(OURS) is None and auth.load_token(EVIL) == "evil-access"


# -- device flow ---------------------------------------------------------------------------------


class TestDeviceFlow:
    def _run(self, monkeypatch: pytest.MonkeyPatch, polls: list[httpx.Response], grant: dict[str, Any]
             ) -> tuple[str, list[float], list[str]]:
        sleeps: list[float] = []
        opened: list[str] = []
        request = httpx.Request("POST", OURS)
        responses = iter([httpx.Response(200, json=grant, request=request), *polls])
        monkeypatch.setattr(auth.httpx, "post", lambda url, **kw: next(responses))
        monkeypatch.setattr(auth.time, "sleep", sleeps.append)
        monkeypatch.setattr(auth, "_open_browser", lambda url: opened.append(url) or True)
        token = auth.device_flow(OURS)
        return token, sleeps, opened

    GRANT = {"device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": "https://sbombox.com/device",
             "verification_uri_complete": "https://sbombox.com/device?user_code=ABCD-EFGH",
             "interval": 5, "expires_in": 600}

    def test_polls_until_authorized_and_backs_off_on_slow_down(self, monkeypatch: pytest.MonkeyPatch) -> None:
        polls = [
            httpx.Response(400, json={"error": "authorization_pending"}),
            httpx.Response(400, json={"error": "slow_down"}),
            httpx.Response(400, json={"error": "authorization_pending"}),
            httpx.Response(200, json={"access_token": "acc", "refresh_token": "ref"}),
        ]
        token, sleeps, opened = self._run(monkeypatch, polls, self.GRANT)
        assert token == "acc"
        assert sleeps == [5, 5, 10, 10]  # +5 s after slow_down, and it stays
        assert opened == [self.GRANT["verification_uri_complete"]]
        assert auth.load_token(OURS) == "acc" and auth.load_refresh_token(OURS) == "ref"

    def test_denied_exits_5(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import typer

        with pytest.raises(typer.Exit) as exc:
            self._run(monkeypatch, [httpx.Response(400, json={"error": "access_denied"})], self.GRANT)
        assert exc.value.exit_code == 5

    def test_non_https_verification_url_is_not_opened(self, monkeypatch: pytest.MonkeyPatch) -> None:
        grant = dict(self.GRANT, verification_uri_complete="javascript:alert(1)")
        _, _, opened = self._run(monkeypatch, [httpx.Response(200, json={"access_token": "acc"})], grant)
        assert opened == []
