"""No-vault stage 3 for HTTP: the target verifies the token itself.

For a service you control, the Taper token can be the authority and the
service can check it directly. Then no credential for that service exists
anywhere - not in the broker's vault, not in the agent, not in a config file -
because there is nothing for one to be. The broker becomes a verifier and a
forwarder holding nothing; the tower's clearance becomes an attestation the
service can demand.

What crosses (see `forward_headers`):

    Authorization:    Taper <serialized chain>
    Taper-Proof:      base64url(JSON proof)     the holder's proof of possession
    Taper-Request:    base64url(JSON {op, req}) the operation and request it signed
    Taper-Clearance:  the tower's attestation, when a tower cleared the call

What the target does (`TargetVerifier.verify`), with its own trust set, its
own copy of each declared operation and its own nonce memory:

  1. Runs Taper's own decision - `Broker.decide` - on the chain, the proof and
     the request: root signature, expiry, revocation, possession for this exact
     request, the typed schema, the definition the grant committed to (the
     target's copy, not the caller's), every attribute against the grant. One
     implementation, so the target can never disagree with the broker about
     what a token permits.
  2. Builds the plan itself from that request and compares it with the HTTP
     request it actually received - method, host, path and query, body. A
     forwarder that sends a different call than the holder signed is refused.
  3. Consumes the proof's nonce, atomically where the deployment provides it
     (`consume_nonce`), so a proof - and the attestation bound to it - is good
     once, across every instance of the service.
  4. For operations it names, demands the tower's attestation and checks it
     against the CA certificate it trusts and against this call.

Only then does the service act, and it acts as the subject the root signed.

verified-by: tests/test_target.py::TestTarget::test_a_forwarded_call_verifies
verified-by: tests/test_target.py::TestTarget::test_a_different_http_request_than_the_one_signed_is_refused
verified-by: tests/test_target.py::TestTarget::test_a_replayed_call_is_refused
verified-by: tests/test_target.py::TestTarget::test_the_targets_own_definition_decides
"""

from __future__ import annotations

import base64
import json
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from .pop import NonceCache

HEADER_PROOF = "Taper-Proof"
HEADER_REQUEST = "Taper-Request"
HEADER_CLEARANCE = "Taper-Clearance"
SCHEME = "Taper"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _pack(value: Any) -> str:
    return _b64(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def forward_headers(carry: dict) -> dict[str, str]:
    """The headers the executor sends. Nothing here is a credential: the chain
    is worthless without the key, the proof is good for this one request and
    once, and the attestation is bound to the proof."""
    headers = {
        "Authorization": f"{SCHEME} {carry['token']}",
        HEADER_PROOF: _pack(carry["proof"]),
        HEADER_REQUEST: _pack({"op": carry["operation"], "req": carry["request"]}),
    }
    if carry.get("clearance"):
        headers[HEADER_CLEARANCE] = carry["clearance"]
    return headers


class TargetRefused(Exception):
    """The call is not one this target accepts. `status` is the HTTP status a
    service should answer with: 401 when nothing proves who is asking, 403 when
    the asker is known and the call is not permitted."""

    def __init__(self, reason: str, status: int = 403):
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass
class Verified:
    """What the target may act on: the operation, the request as validated, the
    human it acts for, and which grant and clearance said so."""

    operation: str
    request: dict
    attributes: dict
    subject: Optional[str]
    token_ids: list
    nonce: str
    clearance: Optional[dict] = None


def _header(headers: Mapping[str, str], name: str) -> Optional[str]:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


@dataclass
class TargetVerifier:
    """One service's check. Build it once per process; call `verify` per request.

    trust:        the root's TrustSet (or a single public key) - what signs grants.
    ops_dir:      this service's OWN copy of the declared operations it serves.
    host:         the hostname this service answers as; operations for any
                  other host are not served here.
    tower_ca_pem: the tower CA certificate, to check attestations. Needed only
                  if `clearance_required` names anything.
    clearance_required: operation names that need the tower's attestation, or
                  {"*"} for all of them.
    consume_nonce: (nonce, ts) -> True the first time, False after. The default
                  is this process's memory; a service with several instances
                  must pass one backed by something they share.
    """

    trust: Any
    ops_dir: Path
    host: str
    tower_ca_pem: Optional[bytes] = None
    clearance_required: Iterable[str] = ()
    consume_nonce: Optional[Callable[[str, float], bool]] = None
    revoked: Optional[set] = None
    audit_path: Optional[Path] = None
    clock: Callable[[], float] = time.time
    _broker: Any = field(default=None, init=False, repr=False)
    _served: dict = field(default_factory=dict, init=False, repr=False)
    _tower_key: Any = field(default=None, init=False, repr=False)
    _seen: NonceCache = field(default_factory=NonceCache, init=False, repr=False)

    def __post_init__(self) -> None:
        from .adapters.http import HTTPAdapter
        from .broker import Broker
        from .declared import load_dir

        self.clearance_required = frozenset(self.clearance_required)
        catalog = load_dir(Path(self.ops_dir))
        if catalog.errors:
            raise ValueError(f"{len(catalog.errors)} declared operation(s) in "
                             f"{self.ops_dir} do not compile: {catalog.errors[0]}")
        catalog.register()
        adapters = catalog.adapters(http_adapter=HTTPAdapter())
        for name, decl in catalog.declarations.items():
            spec = decl.spec
            auth = spec.get("authorization")
            if decl.kind == "http" and isinstance(auth, dict) and auth.get("taper") is True \
                    and spec.get("host") == self.host:
                self._served[name] = adapters[name]
        if not self._served:
            raise ValueError(f"no declared operation in {self.ops_dir} is an http "
                             f"operation for {self.host} with authorization "
                             f"{{\"taper\": true}}; this target would serve nothing")
        if self.clearance_required:
            if not self.tower_ca_pem:
                raise ValueError("clearance is required for some operations and no "
                                 "tower CA certificate was given to check it with")
            from cryptography import x509
            self._tower_key = x509.load_pem_x509_certificate(self.tower_ca_pem).public_key()
        audit = self.audit_path or Path(tempfile.gettempdir()) / "taper-target-audit.jsonl"
        self._broker = Broker(root_pub=self.trust, adapters=dict(self._served),
                              audit_path=audit, revoked=self.revoked, clock=self.clock,
                              require_proof=True)

    def serves(self) -> list[str]:
        return sorted(self._served)

    def verify(self, method: str, path_and_query: str, headers: Mapping[str, str],
               body: Optional[bytes | str]) -> Verified:
        # 0. What was sent. Anything missing is "who are you", not "no".
        authorization = _header(headers, "Authorization") or ""
        if not authorization.startswith(SCHEME + " "):
            raise TargetRefused("no Taper token: this service accepts only calls a "
                                "Taper broker forwards", 401)
        token_text = authorization[len(SCHEME) + 1:].strip()
        try:
            proof = json.loads(_unb64(_header(headers, HEADER_PROOF) or ""))
            signed = json.loads(_unb64(_header(headers, HEADER_REQUEST) or ""))
            operation, request = signed["op"], signed["req"]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            raise TargetRefused("the proof or the signed request is missing or does "
                                "not parse", 401) from None
        if not isinstance(operation, str) or not isinstance(request, dict) \
                or not isinstance(proof, dict):
            raise TargetRefused("the proof or the signed request is malformed", 401)
        if operation not in self._served:
            raise TargetRefused(f"{operation} is not an operation this service serves")

        # 1. Taper's own decision, with this target's keys and definitions.
        decision = self._broker.decide(token_text, operation, request, proof=proof)
        if not decision.allowed:
            who = decision.reason.startswith(("token rejected", "proof of possession"))
            raise TargetRefused(decision.reason, 401 if who else 403)

        # 2. The call that arrived is the call that was signed.
        plan = decision.plan
        expected_url = plan.detail.get("url", "")
        received_body = body.decode("utf-8") if isinstance(body, bytes) else (body or "")
        if method.upper() != str(plan.detail.get("method", "")).upper() \
                or expected_url != f"https://{self.host}{path_and_query}" \
                or received_body != (plan.detail.get("body") or ""):
            raise TargetRefused("the HTTP request is not the one the token's holder "
                                "signed for")

        # 3. Once. The broker's own nonce memory already refused a repeat in
        # this process; a shared one refuses it in every other.
        nonce, ts = str(proof["nonce"]), float(proof["ts"])
        if self.consume_nonce is not None and not self.consume_nonce(nonce, ts):
            raise TargetRefused("this proof was already used", 401)

        # 4. The tower's word, where this service asks for it.
        claims = None
        if "*" in self.clearance_required or operation in self.clearance_required:
            from .attestation import AttestationError, verify as verify_attestation
            from .chain import Token
            try:
                claims = verify_attestation(
                    _header(headers, HEADER_CLEARANCE), self._tower_key,
                    serialized_chain=token_text, operation=operation, request=request,
                    nonce=nonce, subject=Token.deserialize(token_text).subject(),
                    host=self.host, now=self.clock())
            except AttestationError as exc:
                raise TargetRefused(f"{operation} needs the tower's clearance: {exc}") \
                    from None

        return Verified(operation=operation, request=request,
                        attributes=dict(decision.attributes), subject=decision.subject,
                        token_ids=list(decision.token_ids), nonce=nonce, clearance=claims)
