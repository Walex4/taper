"""No-vault stage 3 for HTTP: the target verifies the token itself.

The broker forwards the chain, the holder's proof and the request it signed;
the tower co-signs an attestation bound to that proof; the target runs Taper's
own decision with its own keys and its own copy of the operation, checks the
HTTP request it received is the one signed, uses each proof once, and demands
the tower's word where it says so. See taper/target.py.
"""

import json
import sys
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from taper.adapters.http import HTTPAdapter  # noqa: E402
from taper.audit import AuditLog  # noqa: E402
from taper.broker import Broker  # noqa: E402
from taper.caps import OneOf, Range  # noqa: E402
from taper.chain import Token  # noqa: E402
from taper.declared import compile_spec, load_dir  # noqa: E402
from taper.pop import prove  # noqa: E402
from taper.target import (  # noqa: E402
    HEADER_CLEARANCE, TargetRefused, TargetVerifier, forward_headers,
)
from tower.broker import ClearedBroker  # noqa: E402
from tower.ca import CA  # noqa: E402
from tower.clearance import ClearanceRefused, Tower  # noqa: E402

NOW = 1_756_000_000.0
HOST = "agency.example"
VISIT = "0b5a3c1e-1111-4222-8333-944455556666"
OTHER = "0b5a3c1e-1111-4222-8333-000000000000"


def _close_spec(**overrides):
    spec = {
        "operation": "stagethree.close", "summary": "End one visit nobody clocked out of.",
        "kind": "http",
        "fields": {"visit": {"type": "string", "pattern": "[0-9a-f-]{36}"}},
        "method": "POST", "host": HOST, "path": ["api", "taper"],
        "body": {"json": {"visit": "{visit}"}},
        "authorization": {"taper": True},
        "layer2": {"enforced_by": "the service checks the token itself",
                   "check": "tests/test_target.py"},
    }
    spec.update(overrides)
    return spec


def _list_spec(**overrides):
    spec = {
        "operation": "stagethree.problems", "summary": "Visits that need a fix.",
        "kind": "http",
        "fields": {"limit": {"type": "integer", "min": 1, "max": 50}},
        "method": "POST", "host": HOST, "path": ["api", "taper"],
        "body": {"json": {"limit": "{limit}"}},
        "authorization": {"taper": True},
        "layer2": {"enforced_by": "the service checks the token itself",
                   "check": "tests/test_target.py"},
    }
    spec.update(overrides)
    return spec


def _ops_dir(path: Path, *specs) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        (path / f"{spec['operation']}.json").write_text(json.dumps(spec))
    return path


@pytest.fixture
def root():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def world(root, tmp_path):
    """The broker's copy and the target's copy of the same two operations."""
    broker_ops = _ops_dir(tmp_path / "broker-ops", _close_spec(), _list_spec())
    target_ops = _ops_dir(tmp_path / "target-ops", _close_spec(), _list_spec())
    catalog = load_dir(broker_ops)
    catalog.register()
    adapters = catalog.adapters(http_adapter=HTTPAdapter())
    broker = Broker(root_pub=root.public_key(), adapters=adapters,
                    audit_path=tmp_path / "broker.jsonl", clock=lambda: NOW)
    token = Token.issue(root, {
        "stagethree.close": {"visit": OneOf([VISIT])},
        "stagethree.problems": {"limit": Range(1, 20)},
    }, ttl_seconds=3600, now=NOW, subject="wale@example.com",
        definitions=catalog.hashes())
    target = TargetVerifier(trust=root.public_key(), ops_dir=target_ops, host=HOST,
                            audit_path=tmp_path / "target.jsonl", clock=lambda: NOW)
    return types.SimpleNamespace(broker=broker, token=token, target=target,
                                 catalog=catalog, adapters=adapters, tmp=tmp_path,
                                 target_ops=target_ops)


def _decide(broker, token, operation, request):
    wire = token.serialize()
    return broker.decide(wire, operation, request,
                         proof=prove(token.proving_key(), wire, operation, request, now=NOW))


def _forwarded(decision):
    """What the executor would send, from the decision: method, path, headers, body."""
    plan = decision.plan
    url = plan.detail["url"]
    return (plan.detail["method"], url.split(HOST, 1)[1], forward_headers(plan.carry),
            plan.detail.get("body"))


def _signed_by_holder(token, operation, request):
    """Headers a holder could build by hand, skipping the broker entirely - the
    target must not depend on the broker having said no."""
    wire = token.serialize()
    proof = prove(token.proving_key(), wire, operation, request, now=NOW)
    return forward_headers({"token": wire, "proof": proof, "operation": operation,
                            "request": request})


class TestDeclaration:
    def test_a_taper_target_needs_no_secret_and_a_literal_host(self):
        from taper.declared import DeclaredAdapter, SpecError
        decl = compile_spec(_close_spec())
        adapter = DeclaredAdapter(decl, http_adapter=HTTPAdapter())
        assert adapter.declared_secret_refs() == set()
        plan = adapter.plan({"visit": VISIT}, {})
        assert plan.detail["auth"] == "taper" and plan.secret_refs == {}
        with pytest.raises(SpecError, match="literal 'host'"):
            compile_spec(_close_spec(host="{visit}"))

    def test_the_taper_form_is_exact(self):
        from taper.declared import SpecError
        for auth in ({"taper": True, "ref": "x.y"}, {"taper": "yes"}, {"taper": False}):
            with pytest.raises(SpecError, match="taper"):
                compile_spec(_close_spec(authorization=auth))


class TestForwarding:
    def test_a_call_without_a_proof_is_not_forwarded(self):
        """In-process mode with no key file decides without a proof; such a
        plan carries nothing, and the executor refuses to send it."""
        from taper.declared import DeclaredAdapter
        from taper.execute import Executor
        from taper.secrets import ChainProvider
        plan = DeclaredAdapter(compile_spec(_close_spec()),
                               http_adapter=HTTPAdapter()).plan({"visit": VISIT}, {})
        result = Executor(ChainProvider([])).run(plan)
        assert not result.ok and "no proof of possession" in result.stderr

    def test_what_is_forwarded_never_reaches_the_audit_log(self, world):
        decision = _decide(world.broker, world.token, "stagethree.close", {"visit": VISIT})
        assert decision.allowed and decision.plan.carry["proof"]["sig"]
        tape = (world.tmp / "broker.jsonl").read_text()
        assert decision.plan.carry["proof"]["sig"] not in tape
        assert world.token.serialize() not in tape
        assert "carry" not in json.dumps(decision.plan.redacted())

    def test_the_executor_sends_what_the_target_verifies(self, world, monkeypatch):
        import urllib.request
        from taper.execute import Executor
        from taper.secrets import ChainProvider
        sent = {}

        class Opener:
            def open(self, request, timeout=None):
                sent.update(method=request.get_method(), url=request.full_url,
                            headers=dict(request.header_items()), body=request.data)
                raise urllib.error.URLError("not sent anywhere in a test")

        monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
        decision = _decide(world.broker, world.token, "stagethree.close", {"visit": VISIT})
        Executor(ChainProvider([])).run(decision.plan)
        assert sent["url"] == f"https://{HOST}/api/taper"
        verified = world.target.verify(sent["method"], "/api/taper", sent["headers"],
                                       sent["body"])
        assert verified.operation == "stagethree.close"
        assert verified.request == {"visit": VISIT}
        assert verified.subject == "wale@example.com"


class TestTarget:
    def test_a_forwarded_call_verifies(self, world):
        decision = _decide(world.broker, world.token, "stagethree.problems", {"limit": 5})
        method, path, headers, body = _forwarded(decision)
        verified = world.target.verify(method, path, headers, body)
        assert (verified.operation, verified.request) == ("stagethree.problems", {"limit": 5})
        assert verified.token_ids == world.token.revocation_ids()

    def test_a_different_http_request_than_the_one_signed_is_refused(self, world):
        decision = _decide(world.broker, world.token, "stagethree.close", {"visit": VISIT})
        method, path, headers, body = _forwarded(decision)
        for changed in (("GET", path, body), (method, "/api/taper?x=1", body),
                        (method, path, body.replace(VISIT, OTHER))):
            with pytest.raises(TargetRefused, match="not the one the token's holder signed"):
                fresh = _decide(world.broker, world.token, "stagethree.close",
                                {"visit": VISIT})
                _, _, h, _ = _forwarded(fresh)
                world.target.verify(changed[0], changed[1], h, changed[2])

    def test_a_replayed_call_is_refused(self, world, root, tmp_path):
        decision = _decide(world.broker, world.token, "stagethree.problems", {"limit": 5})
        method, path, headers, body = _forwarded(decision)
        world.target.verify(method, path, headers, body)
        with pytest.raises(TargetRefused) as exc:
            world.target.verify(method, path, headers, body)
        assert exc.value.status == 401
        # Another instance of the same service has its own memory; a shared
        # nonce store is what refuses the replay there.
        seen = set()

        def consume(nonce, ts):
            if nonce in seen:
                return False
            seen.add(nonce)
            return True

        twins = [TargetVerifier(trust=root.public_key(), ops_dir=world.target_ops,
                                host=HOST, consume_nonce=consume, clock=lambda: NOW,
                                audit_path=tmp_path / f"twin{i}.jsonl") for i in (1, 2)]
        again = _decide(world.broker, world.token, "stagethree.problems", {"limit": 5})
        method, path, headers, body = _forwarded(again)
        twins[0].verify(method, path, headers, body)
        with pytest.raises(TargetRefused, match="already used"):
            twins[1].verify(method, path, headers, body)

    def test_the_targets_own_definition_decides(self, world, root, tmp_path):
        changed = _ops_dir(tmp_path / "changed-ops", _list_spec(),
                           _close_spec(fields={"visit": {"type": "string",
                                                         "pattern": "[0-9a-f-]{1,36}"}}))
        strict = TargetVerifier(trust=root.public_key(), ops_dir=changed, host=HOST,
                                clock=lambda: NOW, audit_path=tmp_path / "s.jsonl")
        decision = _decide(world.broker, world.token, "stagethree.close", {"visit": VISIT})
        with pytest.raises(TargetRefused, match="does not match"):
            strict.verify(*_forwarded(decision))

    def test_the_target_enforces_the_grant_without_the_broker(self, world):
        headers = _signed_by_holder(world.token, "stagethree.close", {"visit": OTHER})
        body = json.dumps({"visit": OTHER}, separators=(",", ":"))
        with pytest.raises(TargetRefused, match="not permitted") as exc:
            world.target.verify("POST", "/api/taper", headers, body)
        assert exc.value.status == 403

    def test_nobody_proven_is_a_401(self, world, root):
        body = json.dumps({"limit": 5}, separators=(",", ":"))
        with pytest.raises(TargetRefused) as exc:
            world.target.verify("POST", "/api/taper", {}, body)
        assert exc.value.status == 401
        headers = _signed_by_holder(world.token, "stagethree.problems", {"limit": 5})
        headers.pop("Taper-Proof")
        with pytest.raises(TargetRefused) as exc:
            world.target.verify("POST", "/api/taper", headers, body)
        assert exc.value.status == 401
        stranger = Token.issue(Ed25519PrivateKey.generate(),
                               {"stagethree.problems": {"limit": Range(1, 20)}},
                               ttl_seconds=3600, now=NOW, subject="wale@example.com",
                               definitions=world.catalog.hashes())
        with pytest.raises(TargetRefused, match="token rejected") as exc:
            world.target.verify("POST", "/api/taper",
                                _signed_by_holder(stranger, "stagethree.problems",
                                                  {"limit": 5}), body)
        assert exc.value.status == 401

    def test_an_operation_for_another_host_is_not_served(self, world, root, tmp_path):
        other = _ops_dir(tmp_path / "other-ops", _list_spec(host="elsewhere.example"))
        with pytest.raises(ValueError, match="would serve nothing"):
            TargetVerifier(trust=root.public_key(), ops_dir=other, host=HOST)


class TestAttestation:
    def _claims(self, token):
        from taper.attestation import claims_for
        return claims_for("abc123", token.serialize(), "stagethree.close",
                          {"visit": VISIT}, "nonce-1", "wale@example.com", HOST,
                          "tower:uid=9", NOW)

    def test_an_attestation_round_trips(self, world):
        from taper.attestation import verify
        ca = CA.create()
        material = ca.attest(self._claims(world.token))
        claims = verify(material.text, ca.cert.public_key(),
                        serialized_chain=world.token.serialize(),
                        operation="stagethree.close", request={"visit": VISIT},
                        nonce="nonce-1", subject="wale@example.com", host=HOST, now=NOW + 30)
        assert claims["id"] == "abc123" and material.not_after == NOW + 60

    def test_a_changed_claim_breaks_the_signature(self, world):
        import base64
        from taper.attestation import AttestationError, verify
        ca = CA.create()
        body, sig = ca.attest(self._claims(world.token)).text.split(".")
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        claims["exp"] = NOW + 3600
        forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        kw = dict(serialized_chain=world.token.serialize(), operation="stagethree.close",
                  request={"visit": VISIT}, nonce="nonce-1", subject="wale@example.com",
                  host=HOST, now=NOW)
        with pytest.raises(AttestationError, match="not signed"):
            verify(f"{forged}.{sig}", ca.cert.public_key(), **kw)
        with pytest.raises(AttestationError, match="expired"):
            verify(ca.attest(self._claims(world.token)).text, ca.cert.public_key(),
                   **{**kw, "now": NOW + 61})
        with pytest.raises(AttestationError, match="different call"):
            verify(ca.attest(self._claims(world.token)).text, ca.cert.public_key(),
                   **{**kw, "host": "elsewhere.example"})


class TestTowerAttestation:
    HOLDS = {"ttl": "10m", "rules": [
        {"operation": "stagethree.close", "reason": "ending a visit is a person's call"}]}

    @pytest.fixture
    def cleared(self, world, root, tmp_path):
        from tower.executor import ClearedExecutor
        from tower.hold import HoldPolicy, Holds
        from taper.secrets import ChainProvider
        (tmp_path / "holds.json").write_text(json.dumps(self.HOLDS))
        ca = CA.create()
        tower = Tower(ca=ca, root_pub=root.public_key(),
                      audit=AuditLog(tmp_path / "tower.jsonl"), clock=lambda: NOW,
                      adapters=world.catalog.adapters(http_adapter=HTTPAdapter()),
                      definitions=world.catalog.hashes(),
                      holds=Holds(HoldPolicy.load(tmp_path / "holds.json")))
        broker = ClearedBroker(root_pub=root.public_key(), adapters=world.adapters,
                               audit_path=tmp_path / "cleared.jsonl", clock=lambda: NOW,
                               tower=tower)
        target = TargetVerifier(trust=root.public_key(), ops_dir=world.target_ops,
                                host=HOST, tower_ca_pem=ca.cert_pem(),
                                clearance_required={"stagethree.close"}, clock=lambda: NOW,
                                audit_path=tmp_path / "t2.jsonl")
        return types.SimpleNamespace(tower=tower, broker=broker, ca=ca, target=target,
                                     executor=ClearedExecutor(ChainProvider([]), tower))

    def test_an_http_call_to_a_taper_target_is_attested(self, world, cleared):
        decision = _decide(cleared.broker, world.token, "stagethree.problems", {"limit": 5})
        assert decision.allowed and decision.plan.detail["clearance"]["kind"] == "http"
        material = cleared.tower.take(decision.plan.detail["clearance"]["id"])
        assert material.text.count(".") == 1 and material.not_after == NOW + 60

    def test_http_with_a_vault_credential_is_not_attested(self, world, cleared, root):
        from taper.declared import DeclaredAdapter
        plain = DeclaredAdapter(compile_spec(_list_spec(
            operation="stagethree.vault", authorization={"ref": "svc.key"})),
            http_adapter=HTTPAdapter())
        plan = plain.plan({"limit": 5}, {})
        from taper.broker import Decision
        decision = Decision(True, "ok", "stagethree.vault", {"limit": 5}, plan=plan,
                            token_ids=world.token.revocation_ids(),
                            subject="wale@example.com")
        bare = Tower(ca=cleared.ca, root_pub=root.public_key(),
                     audit=AuditLog(world.tmp / "bare.jsonl"), clock=lambda: NOW)
        wire = world.token.serialize()
        with pytest.raises(ClearanceRefused, match="attests http only"):
            bare.clear(wire, "stagethree.vault", {"limit": 5},
                       prove(world.token.proving_key(), wire, "stagethree.vault",
                             {"limit": 5}, now=NOW), decision, "attest")

    def test_the_attestation_is_forwarded_and_taken_once(self, world, cleared, monkeypatch):
        import urllib.request
        sent = {}

        class Opener:
            def open(self, request, timeout=None):
                sent.update(headers=dict(request.header_items()), body=request.data)
                raise urllib.error.URLError("not sent anywhere in a test")

        monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
        decision = _decide(cleared.broker, world.token, "stagethree.problems", {"limit": 5})
        cleared.executor.run(decision.plan)
        assert HEADER_CLEARANCE.lower() in {k.lower() for k in sent["headers"]}
        assert cleared.tower._issued == {}

    def test_a_held_call_waits_and_the_target_demands_the_clearance(self, world, cleared,
                                                                    monkeypatch):
        # Forwarded by a plain broker, with no tower: the target says it needs one.
        plain = _decide(world.broker, world.token, "stagethree.close", {"visit": VISIT})
        with pytest.raises(TargetRefused, match="needs the tower's clearance"):
            cleared.target.verify(*_forwarded(plain))

        held = _decide(cleared.broker, world.token, "stagethree.close", {"visit": VISIT})
        assert not held.allowed and "held for a person" in held.reason
        assert cleared.tower._issued == {}
        key = cleared.tower.holds.waiting(NOW)[0]["key"]
        cleared.tower.holds.release(key, {"uid": 4242}, NOW)

        decision = _decide(cleared.broker, world.token, "stagethree.close", {"visit": VISIT})
        assert decision.allowed
        material = cleared.tower.take(decision.plan.detail["clearance"]["id"])
        carry = {**decision.plan.carry, "clearance": material.text}
        verified = cleared.target.verify("POST", "/api/taper", forward_headers(carry),
                                         decision.plan.detail["body"])
        assert verified.clearance["id"] == decision.plan.detail["clearance"]["id"]

    def test_an_attestation_for_another_call_or_from_another_tower_is_refused(
            self, world, cleared):
        decision = _decide(cleared.broker, world.token, "stagethree.problems", {"limit": 5})
        material = cleared.tower.take(decision.plan.detail["clearance"]["id"])
        strict = TargetVerifier(trust=cleared.target.trust, ops_dir=world.target_ops,
                                host=HOST, tower_ca_pem=cleared.ca.cert_pem(),
                                clearance_required={"*"}, clock=lambda: NOW,
                                audit_path=world.tmp / "strict.jsonl")
        # The attestation with a new proof for the same request: a different nonce.
        fresh = _signed_by_holder(world.token, "stagethree.problems", {"limit": 5})
        fresh[HEADER_CLEARANCE] = material.text
        with pytest.raises(TargetRefused, match="different call"):
            strict.verify("POST", "/api/taper", fresh, decision.plan.detail["body"])
        # An attestation from a tower this target does not trust.
        impostor = CA.create()
        from taper.attestation import claims_for
        proof_headers = _signed_by_holder(world.token, "stagethree.problems", {"limit": 5})
        nonce = json.loads(__import__("base64").urlsafe_b64decode(
            proof_headers["Taper-Proof"] + "=" * (-len(proof_headers["Taper-Proof"]) % 4)))["nonce"]
        proof_headers[HEADER_CLEARANCE] = impostor.attest(claims_for(
            "x", world.token.serialize(), "stagethree.problems", {"limit": 5}, nonce,
            "wale@example.com", HOST, "tower:impostor", NOW)).text
        with pytest.raises(TargetRefused, match="not signed by the tower"):
            strict.verify("POST", "/api/taper", proof_headers, decision.plan.detail["body"])
