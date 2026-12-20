"""Build a structurally valid Sigstore bundle offline, for tests.

The certificate is self-signed (so a real Verifier would reject it), but it
carries the Fulcio extensions SBOMBox reads. Tests inject a stub verifier so
only SBOMBox's own logic is exercised.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

GITHUB = "https://token.actions.githubusercontent.com"


def _utf8(value: str) -> bytes:
    data = value.encode()
    assert len(data) < 128
    return bytes([0x0C, len(data)]) + data


def make_cert(
    *,
    repo: str = "https://github.com/acme/api",
    ref: str = "refs/heads/main",
    workflow: str = "https://github.com/acme/api/.github/workflows/sbom.yml@refs/heads/main",
    issuer: str = GITHUB,
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "sigstore-test")])
    now = dt.datetime.now(dt.UTC)
    ext = lambda oid, value: x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), value)  # noqa: E731
    builder = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(minutes=10))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(workflow)]), critical=True)
        .add_extension(ext("1.3.6.1.4.1.57264.1.8", _utf8(issuer)), critical=False)
        .add_extension(ext("1.3.6.1.4.1.57264.1.12", _utf8(repo)), critical=False)
        .add_extension(ext("1.3.6.1.4.1.57264.1.14", _utf8(ref)), critical=False)
        .add_extension(ext("1.3.6.1.4.1.57264.1.13", _utf8("a" * 40)), critical=False)
        .add_extension(ext("1.3.6.1.4.1.57264.1.18", _utf8(workflow)), critical=False)
    )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def make_bundle(artifact: bytes, **cert_kwargs) -> str:
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return json.dumps({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": b64(make_cert(**cert_kwargs))},
            "tlogEntries": [{
                "logIndex": "123456789",
                "logId": {"keyId": b64(b"\x01" * 32)},
                "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
                "integratedTime": "1764590000",
                "inclusionPromise": {"signedEntryTimestamp": b64(b"\x02" * 64)},
                "inclusionProof": {
                    "logIndex": "123456789", "rootHash": b64(b"\x03" * 32), "treeSize": "123456790",
                    "hashes": [b64(b"\x04" * 32)],
                    "checkpoint": {"envelope": "rekor.sigstore.dev - 1\n123456790\nAAAA\n\n— rekor.sigstore.dev sig\n"},
                },
                "canonicalizedBody": b64(b"{}"),
            }],
        },
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": b64(hashlib.sha256(artifact).digest())},
            "signature": b64(b"\x05" * 70),
        },
    })


class StubVerifier:
    """Stands in for sigstore.verify.Verifier; optionally fails."""

    def __init__(self, fail: str | None = None) -> None:
        self.fail = fail
        self.calls = 0

    def verify_artifact(self, artifact, bundle, policy) -> None:
        self.calls += 1
        if self.fail:
            from sigstore.errors import VerificationError

            raise VerificationError(self.fail)
