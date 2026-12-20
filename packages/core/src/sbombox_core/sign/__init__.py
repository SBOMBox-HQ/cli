"""Keyless SBOM signing and verification with Sigstore.

``sign_file`` signs an SBOM with a short-lived Fulcio certificate bound to the
CI job's OIDC identity and records it in the Rekor transparency log, writing a
``<file>.sigstore.json`` bundle next to the SBOM. ``verify_bundle`` checks a
bundle against the SBOM bytes and returns *who* signed it (the CI identity
read from the certificate), so callers can apply their own trust policy.

Requires the optional extra: ``pip install 'sbombox-core[sigstore]'``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "BUNDLE_SUFFIX",
    "SignatureIdentity",
    "SigningUnavailable",
    "VerificationFailed",
    "bundle_path_for",
    "identity_from_certificate",
    "sign_file",
    "claimed_identity",
    "verify_bundle",
]

BUNDLE_SUFFIX = ".sigstore.json"

#: OIDC issuers whose identities SBOMBox accepts by default.
DEFAULT_ISSUERS = (
    "https://token.actions.githubusercontent.com",
    "https://gitlab.com",
)

# Fulcio certificate extensions (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md).
_OID_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"
_OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
_V2_EXTENSIONS = {
    "1.3.6.1.4.1.57264.1.9": "build_signer_uri",
    "1.3.6.1.4.1.57264.1.11": "runner_environment",
    "1.3.6.1.4.1.57264.1.12": "source_repository_uri",
    "1.3.6.1.4.1.57264.1.13": "source_repository_digest",
    "1.3.6.1.4.1.57264.1.14": "source_repository_ref",
    "1.3.6.1.4.1.57264.1.17": "source_repository_owner_uri",
    "1.3.6.1.4.1.57264.1.18": "build_config_uri",
    "1.3.6.1.4.1.57264.1.20": "build_trigger",
    "1.3.6.1.4.1.57264.1.21": "run_invocation_uri",
}


class SigningUnavailable(RuntimeError):
    """The sigstore extra is not installed, or no OIDC identity is available."""


class VerificationFailed(ValueError):
    """The bundle does not verify against the artifact or the trust root."""


@dataclass(frozen=True)
class SignatureIdentity:
    """Who signed an artifact, as attested by its Fulcio certificate."""

    subject: str
    issuer: str
    extensions: dict[str, str] = field(default_factory=dict)
    log_index: int | None = None
    integrated_time: int | None = None
    artifact_sha256: str = ""

    @property
    def rekor_url(self) -> str:
        return f"https://search.sigstore.dev/?logIndex={self.log_index}" if self.log_index is not None else ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "extensions": dict(self.extensions),
            "log_index": self.log_index,
            "integrated_time": self.integrated_time,
            "artifact_sha256": self.artifact_sha256,
            "rekor_url": self.rekor_url,
        }


def bundle_path_for(path: str | Path) -> Path:
    path = Path(path)
    return path.with_name(path.name + BUNDLE_SUFFIX)


def _require_sigstore() -> None:
    try:
        import sigstore  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise SigningUnavailable(
            "Signing needs the sigstore extra: pip install 'sbombox-core[sigstore]'"
        ) from exc


def _der_utf8(raw: bytes) -> str:
    """Decode a DER UTF8String (Fulcio v2 extensions); fall back to raw text."""
    if len(raw) >= 2 and raw[0] == 0x0C:
        length, offset = raw[1], 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(raw[2 : 2 + count], "big")
            offset = 2 + count
        return raw[offset : offset + length].decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def identity_from_certificate(cert: Any) -> tuple[str, str, dict[str, str]]:
    """Return ``(subject, issuer, extensions)`` from a Fulcio certificate."""
    from cryptography import x509

    subject = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        emails = san.get_values_for_type(x509.RFC822Name)
        subject = (uris or emails or [""])[0]
    except x509.ExtensionNotFound:
        pass
    issuer, extensions = "", {}
    for ext in cert.extensions:
        oid = ext.oid.dotted_string
        value = getattr(ext.value, "value", None)
        if not isinstance(value, bytes):
            continue
        if oid == _OID_ISSUER_V2:
            issuer = _der_utf8(value)
        elif oid == _OID_ISSUER_V1 and not issuer:
            issuer = value.decode("utf-8", errors="replace")
        elif oid in _V2_EXTENSIONS:
            extensions[_V2_EXTENSIONS[oid]] = _der_utf8(value)
    return subject, issuer, extensions


def _tlog_fields(bundle_json: dict[str, Any]) -> tuple[int | None, int | None]:
    entries = (bundle_json.get("verificationMaterial") or {}).get("tlogEntries") or []
    if not entries:
        return None, None
    entry = entries[0]
    try:
        log_index = int(entry.get("logIndex")) if entry.get("logIndex") is not None else None
        integrated = int(entry.get("integratedTime")) if entry.get("integratedTime") is not None else None
    except (TypeError, ValueError):
        return None, None
    return log_index, integrated


def sign_file(path: str | Path, identity_token: str | None = None, *, staging: bool = False) -> Path:
    """Sign ``path`` keylessly and write the Sigstore bundle next to it.

    ``identity_token`` is an OIDC token with audience ``sigstore``. When omitted
    the ambient CI credential is used (GitHub Actions with ``id-token: write``,
    GitLab ``id_tokens``, or ``SIGSTORE_ID_TOKEN``).
    """
    _require_sigstore()
    from sigstore.models import ClientTrustConfig
    from sigstore.oidc import IdentityToken, detect_credential
    from sigstore.sign import SigningContext

    path = Path(path)
    raw = identity_token or detect_credential()
    if not raw:
        raise SigningUnavailable(
            "No OIDC identity for signing. In GitHub Actions grant `id-token: write`; in GitLab add an "
            "`id_tokens` entry with `aud: sigstore`; elsewhere set SIGSTORE_ID_TOKEN."
        )
    trust = ClientTrustConfig.staging() if staging else ClientTrustConfig.production()
    context = SigningContext.from_trust_config(trust)
    with context.signer(IdentityToken(raw), cache=True) as signer:
        bundle = signer.sign_artifact(path.read_bytes())
    out = bundle_path_for(path)
    out.write_text(bundle.to_json())
    return out


def claimed_identity(bundle: str | bytes) -> tuple[str, str]:
    """``(subject, issuer)`` the bundle's certificate *claims*, without verifying anything.

    For choosing defaults and hints only (``sbombox verify`` takes the issuer
    from here when none is given); :func:`verify_bundle` checks the claim.
    """
    _require_sigstore()
    from sigstore.models import Bundle

    try:
        text = bundle.decode() if isinstance(bundle, bytes) else bundle
        subject, issuer, _ = identity_from_certificate(Bundle.from_json(text).signing_certificate)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a bad bundle
        raise VerificationFailed(f"Not a valid Sigstore bundle: {exc}") from exc
    return subject, issuer


def verify_bundle(
    artifact: bytes,
    bundle: str | bytes,
    *,
    issuers: tuple[str, ...] = DEFAULT_ISSUERS,
    identity: str | None = None,
    staging: bool = False,
    verifier: Any = None,
) -> SignatureIdentity:
    """Verify ``bundle`` for ``artifact`` and return the signer's identity.

    The signature, certificate chain and transparency-log inclusion are always
    checked. ``issuers`` limits which OIDC issuers are accepted; ``identity``,
    when given, must equal the certificate subject exactly. Anything finer
    (repository, branch, workflow) is the caller's policy, applied to the
    returned :class:`SignatureIdentity`.
    """
    _require_sigstore()
    from sigstore.errors import VerificationError
    from sigstore.models import Bundle
    from sigstore.verify import Verifier
    from sigstore.verify.policy import AnyOf, Identity, OIDCIssuer, OIDCIssuerV2

    try:
        text = bundle.decode() if isinstance(bundle, bytes) else bundle
        parsed = Bundle.from_json(text)
        bundle_json = json.loads(text)
    except Exception as exc:  # noqa: BLE001 - any parse failure is a bad bundle
        raise VerificationFailed(f"Not a valid Sigstore bundle: {exc}") from exc

    if identity:
        policy: Any = AnyOf([Identity(identity=identity, issuer=iss) for iss in issuers])
    else:
        policy = AnyOf([*(OIDCIssuerV2(iss) for iss in issuers), *(OIDCIssuer(iss) for iss in issuers)])
    verifier = verifier or (Verifier.staging() if staging else Verifier.production())
    try:
        verifier.verify_artifact(artifact, parsed, policy)
    except VerificationError as exc:
        raise VerificationFailed(str(exc)) from exc

    subject, issuer, extensions = identity_from_certificate(parsed.signing_certificate)
    log_index, integrated = _tlog_fields(bundle_json)
    return SignatureIdentity(
        subject=subject,
        issuer=issuer,
        extensions=extensions,
        log_index=log_index,
        integrated_time=integrated,
        artifact_sha256=hashlib.sha256(artifact).hexdigest(),
    )
