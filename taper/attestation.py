"""The tower's attestation: the second signature on the landing.

No-vault stage 3 has the target check the Taper token itself, so for that
target no credential exists for the tower to mint. What the tower contributes
instead is a statement, signed with its CA key: *this* chain, *this* operation,
*this* request, for *this* subject, carrying *this* proof - cleared, by me, for
the next sixty seconds. A target that demands it gets the tower's checks (its
own reading of the chain, the proof and the grant; the plan it built itself;
a hold, if one applies, released by someone who is not the asker) without
trusting the broker for any of them.

The attestation is bound to the holder's proof by the proof's nonce, so it is
exactly as single-use as the proof: a target that refuses a nonce it has seen
refuses a replayed attestation with it. It names the target's host, so one
cleared for one service is refused by another.

It is not a secret. A leaked attestation is worthless without the proof it
names, and the proof is worthless without the request it signed.

Format: base64url(JSON claims) "." base64url(ECDSA-P256-SHA256 signature over
DOMAIN + the first part). The tower signs with the CA key it already holds for
Postgres certificates; the target verifies with the CA certificate, which is
public.

verified-by: tests/test_target.py::TestAttestation::test_an_attestation_round_trips
verified-by: tests/test_target.py::TestAttestation::test_a_changed_claim_breaks_the_signature
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

DOMAIN = b"\x00taper-attest\x00"
LIFETIME_SECONDS = 60.0
SKEW_SECONDS = 5.0
VERSION = 1


class AttestationError(Exception):
    """The attestation is missing, malformed, signed by someone else, stale, or
    about a different call."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def chain_digest(serialized_chain: str) -> str:
    return _b64(hashlib.sha256(serialized_chain.encode()).digest())


def request_digest(request: dict) -> str:
    """The same canonical form the proof signs: sorted keys, no whitespace."""
    return _b64(hashlib.sha256(
        json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).digest())


def claims_for(clearance_id: str, serialized_chain: str, operation: str,
               request: dict, nonce: str, subject: Optional[str], host: str,
               issued_by: str, now: float) -> dict:
    return {
        "v": VERSION,
        "id": clearance_id,
        "chain": chain_digest(serialized_chain),
        "op": operation,
        "req": request_digest(request),
        "sub": subject,
        "nonce": nonce,
        "host": host,
        "iat": round(float(now), 3),
        "exp": round(float(now) + LIFETIME_SECONDS, 3),
        "by": issued_by,
    }


def sign(private_key: ec.EllipticCurvePrivateKey, claims: dict) -> str:
    body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signature = private_key.sign(DOMAIN + body.encode(), ec.ECDSA(hashes.SHA256()))
    return f"{body}.{_b64(signature)}"


def verify(text: Any, public_key: ec.EllipticCurvePublicKey, *, serialized_chain: str,
           operation: str, request: dict, nonce: str, subject: Optional[str],
           host: str, now: float) -> dict:
    """Return the claims, or raise AttestationError. Every claim that names the
    call is compared with the call this target is looking at; the target does
    not take the attestation's word for which call it is about."""
    if not isinstance(text, str) or text.count(".") != 1:
        raise AttestationError("no tower attestation, or not one this target can read")
    body, sig = text.split(".")
    try:
        public_key.verify(_unb64(sig), DOMAIN + body.encode(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise AttestationError("the attestation is not signed by the tower this "
                               "target trusts") from None
    try:
        claims = json.loads(_unb64(body))
    except (ValueError, UnicodeDecodeError):
        raise AttestationError("the attestation does not parse") from None
    if not isinstance(claims, dict) or claims.get("v") != VERSION:
        raise AttestationError("the attestation is not a version this target reads")
    expected = {
        "chain": chain_digest(serialized_chain), "op": operation,
        "req": request_digest(request), "nonce": nonce, "sub": subject, "host": host,
    }
    for name, value in expected.items():
        if claims.get(name) != value:
            raise AttestationError(f"the attestation is about a different call "
                                   f"({name} does not match)")
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)):
        raise AttestationError("the attestation has no lifetime")
    if exp - iat > LIFETIME_SECONDS + 0.001:
        raise AttestationError("the attestation claims a longer life than a tower gives")
    if now > exp:
        raise AttestationError(f"the attestation expired {now - exp:.0f}s ago")
    if now + SKEW_SECONDS < iat:
        raise AttestationError("the attestation is dated in the future")
    return claims
