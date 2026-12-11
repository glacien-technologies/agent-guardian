"""DSSE (Dead Simple Signing Envelope) + AWS KMS signing/verification (M3.4).

Implements standard DSSE Pre-Authentication Encoding (PAE)::

    "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload

Supports two DSSE signature channels:

1. **Local Ed25519** — reuses the persistent Ed25519 keypair in
   ``~/.agentguardian/keys/`` (or an explicit ``keys_dir``).
2. **AWS KMS** — calls AWS KMS ``Sign`` / ``Verify`` with ``MessageType="DIGEST"``
   (supporting arbitrarily large evidence payloads) via ``boto3`` or ``botocore``
   (``[aws]`` extra).

Verification **fails closed**:
* Any malformed envelope, base64 error, or PAE signature mismatch returns False.
* When ``expected_payload`` is provided, the decoded DSSE payload bytes must
  match byte-for-byte in constant time.
* An explicitly pinned trust anchor (``expected_ed25519_pubkey`` or
  ``expected_kms_key_id``) must validate and match the signature's key; missing
  anchors never report trusted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from agent_guardian.crypto.ed25519_sig import (
    ED25519_ALGORITHM,
    _b32_decode_no_padding,
    _b32_no_padding,
    load_or_create_keypair,
)

_LOG = logging.getLogger(__name__)

__all__ = [
    "DSSE_FORENSIC_PAYLOAD_TYPE",
    "DSSE_PAYLOAD_TYPE",
    "KMS_SIGNING_ALGORITHM_DEFAULT",
    "DsseVerifyResult",
    "dsse_pae",
    "sign_dsse_ed25519",
    "sign_dsse_envelope",
    "sign_dsse_kms",
    "verify_dsse_envelope",
]

DSSE_PAYLOAD_TYPE = "application/vnd.agentguardian.scan+json"
DSSE_FORENSIC_PAYLOAD_TYPE = "application/vnd.agentguardian.forensic-manifest+json"
KMS_SIGNING_ALGORITHM_DEFAULT = "ECDSA_SHA_256"
_KMS_PROVIDER = "aws-kms"

_KMS_DIGEST_BY_ALG: dict[str, str] = {
    "ECDSA_SHA_256": "sha256",
    "ECDSA_SHA_384": "sha384",
    "ECDSA_SHA_512": "sha512",
    "RSASSA_PSS_SHA_256": "sha256",
    "RSASSA_PSS_SHA_384": "sha384",
    "RSASSA_PSS_SHA_512": "sha512",
    "RSASSA_PKCS1_V1_5_SHA_256": "sha256",
    "RSASSA_PKCS1_V1_5_SHA_384": "sha384",
    "RSASSA_PKCS1_V1_5_SHA_512": "sha512",
}


@dataclass(frozen=True, slots=True)
class DsseVerifyResult:
    """Detailed verification outcome for one DSSE envelope."""

    envelope_ok: bool
    payload_matched: bool
    ed25519_valid: bool = False
    ed25519_anchored: bool = False
    kms_valid: bool = False
    kms_anchored: bool = False
    error: str | None = None

    @property
    def integrity_ok(self) -> bool:
        return self.envelope_ok and self.payload_matched and (self.ed25519_valid or self.kms_valid)


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Return DSSE v1 Pre-Authentication Encoding bytes."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _extract_kms_arn_region(key_id: str | None) -> str | None:
    if not key_id or not key_id.startswith("arn:"):
        return None
    parts = key_id.split(":", 5)
    if len(parts) >= 4 and parts[2] == "kms" and parts[3]:
        return parts[3]
    return None


def _create_kms_client(*, key_id: str | None = None, region: str | None = None) -> Any:
    """Construct a boto3 or botocore KMS client without requiring full boto3."""
    resolved_region = (
        region
        or _extract_kms_arn_region(key_id)
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
    )
    try:
        import boto3

        return (
            boto3.client("kms", region_name=resolved_region)
            if resolved_region
            else boto3.client("kms")
        )
    except ImportError as exc:
        _LOG.debug("boto3 unavailable for KMS client; falling back to botocore: %s", exc)
    try:
        from botocore.session import get_session

        session = get_session()
        return (
            session.create_client("kms", region_name=resolved_region)
            if resolved_region
            else session.create_client("kms")
        )
    except ImportError as exc:
        raise RuntimeError(
            "AWS KMS signing/verification requires botocore or boto3 "
            "(install via `pip install 'agent-guardian[aws]'`)."
        ) from exc


def _digest_for_kms_alg(signing_algorithm: str, message: bytes) -> bytes | None:
    hash_name = _KMS_DIGEST_BY_ALG.get(signing_algorithm)
    if hash_name is None:
        return None
    return hashlib.new(hash_name, message).digest()


def _sign_ed25519_sig_entry(
    pae: bytes,
    *,
    keys_dir: Path | None = None,
) -> dict[str, Any]:
    keypair = load_or_create_keypair(keys_dir=keys_dir)
    private_key = keypair["private_key"]
    public_key = keypair["public_key"]
    sig = private_key.sign(pae)
    pub_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b32 = _b32_no_padding(pub_raw)
    return {
        "keyid": f"ed25519:{pub_b32}",
        "alg": ED25519_ALGORITHM,
        "public_key_b32": pub_b32,
        "sig": base64.b64encode(sig).decode("ascii"),
    }


def _sign_kms_sig_entry(
    pae: bytes,
    *,
    key_id: str,
    signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    region: str | None = None,
    kms_client: Any | None = None,
) -> dict[str, Any]:
    if not key_id or not key_id.strip():
        raise ValueError("KMS signing requires a non-empty key_id")
    digest = _digest_for_kms_alg(signing_algorithm, pae)
    if digest is None:
        raise ValueError(f"Unsupported KMS signing algorithm: {signing_algorithm!r}")
    client = (
        kms_client if kms_client is not None else _create_kms_client(key_id=key_id, region=region)
    )
    resp = client.sign(
        KeyId=key_id,
        Message=digest,
        MessageType="DIGEST",
        SigningAlgorithm=signing_algorithm,
    )
    sig_bytes = resp["Signature"]
    if not isinstance(sig_bytes, (bytes, bytearray)):
        raise RuntimeError("KMS Sign response did not return signature bytes")
    returned_key_id = str(resp.get("KeyId") or key_id)
    return {
        "keyid": returned_key_id,
        "alg": str(resp.get("SigningAlgorithm") or signing_algorithm),
        "provider": _KMS_PROVIDER,
        "sig": base64.b64encode(bytes(sig_bytes)).decode("ascii"),
    }


def sign_dsse_ed25519(
    payload: bytes,
    *,
    payload_type: str = DSSE_PAYLOAD_TYPE,
    keys_dir: Path | None = None,
) -> dict[str, Any]:
    """Create a DSSE envelope signed with the local Ed25519 keypair."""
    pae = dsse_pae(payload_type, payload)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [_sign_ed25519_sig_entry(pae, keys_dir=keys_dir)],
    }


def sign_dsse_kms(
    payload: bytes,
    *,
    key_id: str,
    signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    region: str | None = None,
    payload_type: str = DSSE_PAYLOAD_TYPE,
    kms_client: Any | None = None,
) -> dict[str, Any]:
    """Create a DSSE envelope signed with an AWS KMS asymmetric signing key."""
    pae = dsse_pae(payload_type, payload)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            _sign_kms_sig_entry(
                pae,
                key_id=key_id,
                signing_algorithm=signing_algorithm,
                region=region,
                kms_client=kms_client,
            )
        ],
    }


def sign_dsse_envelope(
    payload: bytes,
    *,
    payload_type: str = DSSE_PAYLOAD_TYPE,
    keys_dir: Path | None = None,
    kms_key_id: str | None = None,
    kms_signing_algorithm: str = KMS_SIGNING_ALGORITHM_DEFAULT,
    kms_region: str | None = None,
    kms_client: Any | None = None,
) -> dict[str, Any]:
    """Create a DSSE envelope with Ed25519 and optional AWS KMS signatures."""
    pae = dsse_pae(payload_type, payload)
    sigs: list[dict[str, Any]] = [_sign_ed25519_sig_entry(pae, keys_dir=keys_dir)]
    effective_kms_key = kms_key_id or os.environ.get("AGENT_GUARDIAN_KMS_KEY_ID")
    if effective_kms_key:
        sigs.append(
            _sign_kms_sig_entry(
                pae,
                key_id=effective_kms_key,
                signing_algorithm=kms_signing_algorithm,
                region=kms_region,
                kms_client=kms_client,
            )
        )
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": sigs,
    }


def _kms_key_matches(sig_key_id: str, expected_key_id: str) -> bool:
    if hmac.compare_digest(sig_key_id, expected_key_id):
        return True
    # Allow pinning by bare key ID when envelope carries the full key ARN (or vice versa),
    # provided the ARN ends with ``/<expected_key_id>`` or ``/<sig_key_id>``.
    if "/" in sig_key_id and sig_key_id.rsplit("/", 1)[-1] == expected_key_id:
        return True
    return "/" in expected_key_id and expected_key_id.rsplit("/", 1)[-1] == sig_key_id


def verify_dsse_envelope(
    envelope: dict[str, Any],
    *,
    expected_payload: bytes | None = None,
    expected_ed25519_pubkey: str | None = None,
    expected_kms_key_id: str | None = None,
    kms_region: str | None = None,
    kms_client: Any | None = None,
) -> DsseVerifyResult:
    """Verify a DSSE envelope against optional payload bytes and trust anchors."""
    if not isinstance(envelope, dict):
        return DsseVerifyResult(
            envelope_ok=False,
            payload_matched=False,
            error="DSSE envelope is not a mapping",
        )
    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    signatures = envelope.get("signatures")
    if (
        not isinstance(payload_type, str)
        or not payload_type
        or not isinstance(payload_b64, str)
        or not isinstance(signatures, list)
        or not signatures
    ):
        return DsseVerifyResult(
            envelope_ok=False,
            payload_matched=False,
            error="DSSE envelope missing payloadType, payload, or signatures",
        )
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        return DsseVerifyResult(
            envelope_ok=False,
            payload_matched=False,
            error=f"DSSE payload base64 invalid: {exc}",
        )

    if expected_payload is not None and not hmac.compare_digest(payload_bytes, expected_payload):
        return DsseVerifyResult(
            envelope_ok=True,
            payload_matched=False,
            error="DSSE payload does not match report contents (tamper detected)",
        )

    pae = dsse_pae(payload_type, payload_bytes)
    ed_valid = False
    ed_anchored = False
    kms_valid = False
    kms_anchored = False
    saw_ed = False
    saw_kms = False

    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        keyid = entry.get("keyid")
        sig_b64 = entry.get("sig")
        alg = entry.get("alg")
        provider = entry.get("provider")
        if not isinstance(keyid, str) or not isinstance(sig_b64, str):
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
        except (ValueError, TypeError, binascii.Error):
            continue

        if alg == ED25519_ALGORITHM or keyid.startswith("ed25519:"):
            saw_ed = True
            pub_b32 = entry.get("public_key_b32")
            if not isinstance(pub_b32, str) and keyid.startswith("ed25519:"):
                pub_b32 = keyid[len("ed25519:") :]
            if not isinstance(pub_b32, str):
                continue
            try:
                pub_raw = _b32_decode_no_padding(pub_b32)
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
                public_key.verify(sig_bytes, pae)
            except (ValueError, TypeError, binascii.Error, InvalidSignature):
                continue
            ed_valid = True
            if expected_ed25519_pubkey is not None:
                try:
                    expected_raw = _b32_decode_no_padding(expected_ed25519_pubkey)
                except (ValueError, TypeError, binascii.Error):
                    continue
                if hmac.compare_digest(pub_raw, expected_raw):
                    ed_anchored = True
            continue

        if provider == _KMS_PROVIDER or (isinstance(alg, str) and alg in _KMS_DIGEST_BY_ALG):
            saw_kms = True
            if expected_kms_key_id is None:
                # Fail closed: KMS signature cannot be verified without a trust anchor.
                continue
            if not _kms_key_matches(keyid, expected_kms_key_id):
                _LOG.warning(
                    "dsse kms verify: signature keyid %r does not match pinned %r",
                    keyid,
                    expected_kms_key_id,
                )
                continue
            if not isinstance(alg, str):
                continue
            digest = _digest_for_kms_alg(alg, pae)
            if digest is None:
                continue
            try:
                client = (
                    kms_client
                    if kms_client is not None
                    else _create_kms_client(key_id=expected_kms_key_id, region=kms_region)
                )
                resp = client.verify(
                    KeyId=expected_kms_key_id,
                    Message=digest,
                    MessageType="DIGEST",
                    SigningAlgorithm=alg,
                    Signature=sig_bytes,
                )
                if resp.get("SignatureValid") is True:
                    kms_valid = True
                    kms_anchored = True
            except Exception as exc:
                _LOG.warning("dsse kms verify failed (%s: %s)", type(exc).__name__, exc)
                continue

    error: str | None = None
    if expected_kms_key_id is not None and not kms_anchored:
        if not saw_kms:
            error = "DSSE envelope has no AWS KMS signature matching the pinned key"
        else:
            error = "AWS KMS DSSE signature verification FAILED — tamper or key mismatch"
    elif expected_ed25519_pubkey is not None and saw_ed and not ed_anchored:
        error = "DSSE Ed25519 signature FAILED against the pinned public key"
    elif not ed_valid and not kms_valid:
        error = "DSSE signature verification FAILED"

    return DsseVerifyResult(
        envelope_ok=True,
        payload_matched=True,
        ed25519_valid=ed_valid,
        ed25519_anchored=ed_anchored,
        kms_valid=kms_valid,
        kms_anchored=kms_anchored,
        error=error,
    )
