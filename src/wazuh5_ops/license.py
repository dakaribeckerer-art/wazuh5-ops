"""Offline Ed25519 Pro license verification (zero network calls)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class LicenseError(ValueError):
    """Raised when an offline Pro license key is malformed or invalid."""


@dataclass(frozen=True)
class LicenseClaims:
    email: str
    tier: str
    issued_at: str


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def verify_offline_license(token: str, public_key_raw_b64: str) -> LicenseClaims:
    """Verify a `<b64url(payload_json)>.<b64url(ed25519_sig)>` offline license key."""
    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise LicenseError("Invalid license token format; expected '<payload>.<signature>'")
    try:
        payload_bytes = _b64url_decode(parts[0])
        sig_bytes = _b64url_decode(parts[1])
        pub_bytes = _b64url_decode(public_key_raw_b64.strip())
    except Exception as exc:
        raise LicenseError("Malformed base64url encoding in license or public key") from exc

    if len(pub_bytes) != 32:
        raise LicenseError("Ed25519 public key must be 32 raw bytes")
    if len(sig_bytes) != 64:
        raise LicenseError("Ed25519 signature must be 64 bytes")

    pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
    try:
        pub_key.verify(sig_bytes, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseError("License signature verification failed") from exc

    try:
        data = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise LicenseError("License payload is not valid UTF-8 JSON") from exc

    if not isinstance(data, dict):
        raise LicenseError("License payload must be a JSON object")
    email = data.get("email")
    tier = data.get("tier")
    issued_at = data.get("issued_at")
    if not (
        isinstance(email, str)
        and email
        and isinstance(tier, str)
        and tier
        and isinstance(issued_at, str)
        and issued_at
    ):
        raise LicenseError("License payload missing required fields: email, tier, issued_at")
    return LicenseClaims(email=email, tier=tier, issued_at=issued_at)
