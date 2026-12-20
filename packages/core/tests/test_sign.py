"""Sigstore signing helpers: identity extraction and verification plumbing."""

from __future__ import annotations

import pytest

pytest.importorskip("sigstore")

from sbombox_core.sign import (  # noqa: E402
    VerificationFailed,
    _der_utf8,
    bundle_path_for,
    sign_file,
    verify_bundle,
    SigningUnavailable,
)

from .sign_fixtures import StubVerifier, make_bundle  # noqa: E402

SBOM = b'{"bomFormat":"CycloneDX","specVersion":"1.6"}'


def test_der_utf8_short_and_long_form():
    assert _der_utf8(b"\x0c\x03abc") == "abc"
    long = "x" * 200
    assert _der_utf8(b"\x0c\x81\xc8" + long.encode()) == long
    assert _der_utf8(b"raw") == "raw"


def test_bundle_path():
    assert str(bundle_path_for("out/sbom.cdx.json")).endswith("sbom.cdx.json.sigstore.json")


def test_verify_returns_ci_identity():
    stub = StubVerifier()
    who = verify_bundle(SBOM, make_bundle(SBOM), verifier=stub)
    assert stub.calls == 1
    assert who.issuer == "https://token.actions.githubusercontent.com"
    assert who.subject.endswith("sbom.yml@refs/heads/main")
    assert who.extensions["source_repository_uri"] == "https://github.com/acme/api"
    assert who.extensions["source_repository_ref"] == "refs/heads/main"
    assert who.log_index == 123456789 and "logIndex=123456789" in who.rekor_url


def test_verification_failure_is_reported():
    with pytest.raises(VerificationFailed, match="bad signature"):
        verify_bundle(SBOM, make_bundle(SBOM), verifier=StubVerifier(fail="bad signature"))


def test_garbage_bundle_rejected():
    with pytest.raises(VerificationFailed, match="Not a valid Sigstore bundle"):
        verify_bundle(SBOM, "{}", verifier=StubVerifier())


def test_sign_without_identity_explains(monkeypatch, tmp_path):
    monkeypatch.setattr("sigstore.oidc.detect_credential", lambda *a, **k: None)
    path = tmp_path / "sbom.json"
    path.write_bytes(SBOM)
    with pytest.raises(SigningUnavailable, match="id-token: write"):
        sign_file(path)
