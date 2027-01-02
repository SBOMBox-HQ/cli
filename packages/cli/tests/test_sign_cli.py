"""``sbombox sign`` / ``verify`` and bundle upload on ``push``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sbombox_cli.main import app

pytest.importorskip("sigstore")


def _sbom(tmp_path: Path) -> Path:
    path = tmp_path / "sbom.json"
    path.write_text('{"bomFormat":"CycloneDX"}')
    return path


def test_verify_requires_bundle(tmp_path):
    result = CliRunner().invoke(app, ["verify", str(_sbom(tmp_path))])
    assert result.exit_code == 2 and "No bundle" in result.output


def test_verify_reports_identity(tmp_path, monkeypatch):
    from sbombox_core.sign import SignatureIdentity

    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text("{}")
    captured = {}

    def fake_verify(artifact, bundle, **kwargs):
        captured.update(kwargs)
        return SignatureIdentity(subject="https://github.com/acme/api/.github/workflows/sbom.yml@refs/heads/main",
                                 issuer="https://token.actions.githubusercontent.com", log_index=42)

    monkeypatch.setattr("sbombox_core.sign.verify_bundle", fake_verify)
    result = CliRunner().invoke(app, ["verify", str(sbom), "--json", "--identity", "x", "--issuer", "https://i"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout.strip().splitlines()[-1])["log_index"] == 42
    assert captured["identity"] == "x"
    assert captured["issuers"] == ("https://i",)


GITLAB_SIGNER = "https://gitlab.com/acme/api//.gitlab-ci.yml@refs/heads/main"


def _bundle_claims(monkeypatch, subject: str, issuer: str) -> None:
    monkeypatch.setattr("sbombox_core.sign.claimed_identity", lambda bundle: (subject, issuer))


def test_verify_requires_an_identity(tmp_path, monkeypatch):
    """Without --identity any GitHub user's valid signature would pass."""
    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text("{}")
    _bundle_claims(monkeypatch, GITLAB_SIGNER, "https://gitlab.com")
    monkeypatch.setattr("sbombox_core.sign.verify_bundle", lambda *a, **k: pytest.fail("verified without identity"))
    result = CliRunner().invoke(app, ["verify", str(sbom)])
    assert result.exit_code == 2
    assert "--identity" in result.output and GITLAB_SIGNER in result.output


def test_verify_takes_a_known_issuer_from_the_bundle(tmp_path, monkeypatch):
    """A GitLab-signed SBOM verifies without --issuer."""
    from sbombox_core.sign import SignatureIdentity

    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text("{}")
    _bundle_claims(monkeypatch, GITLAB_SIGNER, "https://gitlab.com")
    captured = {}

    def fake_verify(artifact, bundle, **kwargs):
        captured.update(kwargs)
        return SignatureIdentity(subject=GITLAB_SIGNER, issuer="https://gitlab.com")

    monkeypatch.setattr("sbombox_core.sign.verify_bundle", fake_verify)
    result = CliRunner().invoke(app, ["verify", str(sbom), "--identity", GITLAB_SIGNER])
    assert result.exit_code == 0, result.output
    assert captured["issuers"] == ("https://gitlab.com",)


def test_verify_refuses_an_unknown_issuer_unless_named(tmp_path, monkeypatch):
    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text("{}")
    _bundle_claims(monkeypatch, "x", "https://evil.example")
    result = CliRunner().invoke(app, ["verify", str(sbom), "--identity", "x"])
    assert result.exit_code == 2 and "--issuer" in result.output


def test_verify_failure_exit_code(tmp_path, monkeypatch):
    from sbombox_core.sign import VerificationFailed

    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text("{}")

    def boom(*a, **k):
        raise VerificationFailed("certificate identity mismatch")

    monkeypatch.setattr("sbombox_core.sign.verify_bundle", boom)
    result = CliRunner().invoke(app, ["verify", str(sbom)])
    assert result.exit_code == 7 and "does not verify" in result.output


def test_sign_without_identity(tmp_path, monkeypatch):
    monkeypatch.delenv("SIGSTORE_ID_TOKEN", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.setattr("sigstore.oidc.detect_credential", lambda *a, **k: None)
    result = CliRunner().invoke(app, ["sign", str(_sbom(tmp_path))])
    assert result.exit_code == 5 and "Cannot sign" in result.output


def test_push_attaches_bundle(tmp_path, monkeypatch):
    sbom = _sbom(tmp_path)
    (tmp_path / "sbom.json.sigstore.json").write_text('{"bundle": true}')
    monkeypatch.setenv("SBOMBOX_TOKEN", "sbx_prj_test")
    calls = {}

    def fake_upload(self, project_id, path, **kwargs):
        calls.update(kwargs)
        return {"id": "s1", "provenance_level": "P3", "branch": "main"}

    monkeypatch.setattr("sbombox_cli.api_client.ApiClient.upload_sbom", fake_upload)
    result = CliRunner().invoke(
        app,
        ["push", str(sbom), "--project", "018f2f7c-7d6a-7c9e-9a7a-4f2e3f6b9a01", "--json"],
    )
    assert result.exit_code == 0, result.output
    assert calls["bundle"] == '{"bundle": true}'


def test_push_uploads_yocto_archive_as_file(tmp_path, monkeypatch):
    import io
    import tarfile

    import httpx

    data = b'{"spdxVersion":"SPDX-2.2"}'
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("busybox.spdx.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    archive = tmp_path / "core-image.spdx.tar"
    archive.write_bytes(buf.getvalue())
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["type"] = request.headers["content-type"]
        return httpx.Response(201, json={"id": "s1", "provenance_level": "P1", "branch": "main"})

    from sbombox_cli.api_client import ApiClient
    from sbombox_cli.config import CliConfig

    client = ApiClient(CliConfig(api_url="https://api.example", token="sbx_prj_x"))
    client._client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.example")
    assert client.upload_sbom("p1", archive)["id"] == "s1"
    assert seen["type"].startswith("multipart/form-data")


def test_an_error_keeps_what_is_in_square_brackets(tmp_path, monkeypatch):
    from sbombox_core import sign as core_sign

    def unavailable(*_, **__):
        raise core_sign.SigningUnavailable("Signing needs the sigstore extra: pip install 'sbombox-core[sigstore]' [/red]")

    monkeypatch.setattr(core_sign, "sign_file", unavailable)
    (tmp_path / "sbom.json").write_text("{}")
    result = CliRunner().invoke(app, ["sign", str(tmp_path / "sbom.json")])
    assert result.exit_code == 5
    assert "sbombox-core[sigstore]" in " ".join(result.output.split())
