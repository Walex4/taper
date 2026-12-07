"""Tests.

The load-bearing ones are in TestCannotWiden. Everything else in this system is
plumbing; if a holder can widen its own authority, none of the plumbing matters.
"""

import inspect
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from taper import adapters, ops
from taper.attest import confirmed_layers
from taper.adapters import HTTPAdapter, PostgresAdapter, SSHAdapter
from taper.audit import AuditLog
from taper.broker import Broker
from taper.caps import (
    Any_, Never, OneOf, Prefix, Range, Subset, caps_from_json, from_json,
    intersect, subsumes,
)
from taper.caps import policy_pressure
from taper.chain import MAX_DEPTH, ChainError, Token, _b64, _unb64, verify
from taper.pop import NonceCache, PopError, canonical, prove, verify_proof

NOW = 1_756_000_000.0


@pytest.fixture
def root():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def broad_caps():
    return {
        "ssh.exec": {
            "host": OneOf(["build-1.internal", "build-2.internal"]),
            "program": OneOf(["git", "make", "ls"]),
            "args": Subset(["--version", "status", "-la", "build", "test"]),
        },
        "pg.query": {
            "database": OneOf(["analytics"]),
            "statement_kind": OneOf(["select", "write"]),
            "tables": Subset(["public.events", "public.users", "public.orders"]),
            "max_rows": Range(0, 10_000),
        },
    }


# --------------------------------------------------------------- constraint algebra

class TestAlgebra:
    def test_one_of_subsumes_only_subsets(self):
        wide = OneOf(["a", "b", "c"])
        assert wide.subsumes(OneOf(["a", "b"]))
        assert wide.subsumes(OneOf([]))
        assert not wide.subsumes(OneOf(["a", "d"]))

    def test_longer_prefix_is_narrower(self):
        assert Prefix("/api/").subsumes(Prefix("/api/v1/"))
        assert not Prefix("/api/v1/").subsumes(Prefix("/api/"))
        assert not Prefix("/api/").subsumes(Prefix("/admin/"))

    def test_prefix_subsumes_matching_one_of(self):
        assert Prefix("/api/").subsumes(OneOf(["/api/a", "/api/b"]))
        assert not Prefix("/api/").subsumes(OneOf(["/api/a", "/admin/b"]))

    def test_one_of_never_subsumes_a_prefix(self):
        # A prefix admits unboundedly many strings; a finite set cannot cover it.
        assert not OneOf(["/api/a"]).subsumes(Prefix("/api/"))

    def test_range_containment(self):
        assert Range(0, 100).subsumes(Range(10, 20))
        assert not Range(10, 20).subsumes(Range(0, 100))

    def test_disjoint_intersection_is_never(self):
        assert isinstance(OneOf(["a"]).intersect(OneOf(["b"])), Never)
        assert isinstance(Range(0, 1).intersect(Range(5, 6)), Never)
        assert isinstance(Prefix("/a").intersect(Prefix("/b")), Never)

    def test_never_allows_nothing_and_any_allows_everything(self):
        assert not Never().allows("anything")
        assert Any_().allows("anything")
        assert Any_().subsumes(OneOf(["x"]))
        assert not OneOf(["x"]).subsumes(Any_())

    def test_unknown_constraint_kind_fails_closed(self):
        # A verifier that skipped constraints it did not understand would
        # silently widen authority.
        with pytest.raises(ValueError, match="unknown constraint kind"):
            from_json({"kind": "regex_matching_everything", "pattern": ".*"})

    def test_roundtrip_through_json(self):
        for c in [Any_(), Never(), OneOf(["a", "b"]), Prefix("/x/"),
                  Range(1, 9), Subset(["p", "q"])]:
            assert from_json(c.to_json()).to_json() == c.to_json()


# ----------------------------------------------------------- THE CENTRAL PROPERTY

class TestAlgebraFindings:
    def test_an_unhashable_value_is_not_a_member(self):
        """validate/algebra.py found that OneOf.allows raised on a list. A
        raise inside allows() is neither an allow nor a refusal; now it is a
        refusal."""
        c = OneOf(["a", 1])
        assert not c.allows([]) and not c.allows({}) and not c.allows(["a"])
        assert c.allows("a") and c.allows(1)

    def test_a_boolean_is_not_the_number_one(self):
        """True == 1 in Python. validate/algebra.py found Range(0, 10) and
        OneOf([1]) both admitting True; neither does now, unless a boolean
        was listed."""
        assert not Range(0, 10).allows(True) and not OneOf([1]).allows(True)
        assert OneOf([True]).allows(True) and not OneOf([True]).allows(1)

    def test_one_of_meets_range_at_the_members_in_range(self):
        """OneOf ∩ Range was Never - narrower than the conjunction, the safe
        direction, and wrong. Now it is exactly the members in range, and
        Range subsumes a finite set of numbers inside it."""
        assert OneOf([1, 5, 50]).intersect(Range(0, 10)) == OneOf([1, 5])
        assert Range(0, 10).intersect(OneOf([1, 5, 50])) == OneOf([1, 5])
        assert isinstance(OneOf([50]).intersect(Range(0, 10)), Never)
        assert Range(0, 10).subsumes(OneOf([1, 5])) and not Range(0, 10).subsumes(OneOf([1, 50]))
        assert Range(0, 10).subsumes(OneOf([]))          # the empty set is inside every range


class TestCannotWiden:
    """If any test in this class fails, the design is broken. Not the code."""

    def test_attenuation_narrows(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        child = parent.attenuate(
            {"ssh.exec": {
                "host": OneOf(["build-1.internal"]),
                "program": OneOf(["git"]),
                "args": Subset(["status"]),
            }},
            now=NOW,
        )
        caps = verify(child, root.public_key(), now=NOW)
        assert set(caps) == {"ssh.exec"}          # pg.query dropped entirely
        assert caps["ssh.exec"]["program"].allows("git")
        assert not caps["ssh.exec"]["program"].allows("make")

    def test_cannot_add_a_host(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        with pytest.raises(ChainError, match="would widen"):
            parent.attenuate(
                {"ssh.exec": {
                    "host": OneOf(["build-1.internal", "prod-db.internal"]),
                    "program": OneOf(["git"]),
                    "args": Subset(["status"]),
                }},
                now=NOW,
            )

    def test_cannot_add_an_operation(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        with pytest.raises(ChainError, match="not granted by parent"):
            parent.attenuate(
                {"http.request": {"method": OneOf(["GET"]),
                                  "host": OneOf(["api.example.com"]),
                                  "path": Prefix("/")}},
                now=NOW,
            )

    def test_cannot_escalate_statement_kind(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        narrowed = parent.attenuate(
            {"pg.query": {"database": OneOf(["analytics"]),
                          "statement_kind": OneOf(["select"]),
                          "tables": Subset(["public.events"]),
                          "max_rows": Range(0, 100)}},
            now=NOW,
        )
        with pytest.raises(ChainError, match="would widen"):
            narrowed.attenuate(
                {"pg.query": {"database": OneOf(["analytics"]),
                              "statement_kind": OneOf(["select", "ddl"]),
                              "tables": Subset(["public.events"]),
                              "max_rows": Range(0, 100)}},
                now=NOW,
            )

    def test_intersection_defeats_a_forged_widening_block(self, root, broad_caps):
        """Belt and braces: even with the strict check disabled, folding by
        intersection means a wider block cannot take effect."""
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        child = parent.attenuate(
            {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                          "program": OneOf(["git"]),
                          "args": Subset(["status"])}},
            now=NOW,
        )
        # Forge a third block that claims far more, signed correctly by the
        # ephemeral key the holder legitimately possesses.
        forged = child.attenuate.__self__  # noqa: F841  (readability)
        wide = {"ssh.exec": {"host": OneOf(["prod-db.internal"]),
                             "program": OneOf(["bash"]),
                             "args": Subset(["-c"])}}
        from taper.caps import canonical  # noqa: F401
        import taper.chain as chain_mod

        block = chain_mod.Block(
            index=2,
            caps=wide,
            next_pub=chain_mod._pub_bytes(Ed25519PrivateKey.generate().public_key()),
            not_after=child.blocks[-1].not_after,
            prev_hash=child.blocks[-1].hash(),
        )
        block.signature = child._next_priv.sign(block.payload())
        tampered = chain_mod.Token(blocks=child.blocks + [block])

        # Strict verification rejects it outright...
        with pytest.raises(ChainError, match="widens authority"):
            verify(tampered, root.public_key(), now=NOW)

        # ...and even without strict, the effective caps are empty, not wider.
        caps = verify(tampered, root.public_key(), now=NOW, strict=False)
        assert isinstance(caps["ssh.exec"]["host"], Never)
        assert not caps["ssh.exec"]["host"].allows("prod-db.internal")

    def test_ttl_narrows_monotonically(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=60, now=NOW)
        child = parent.attenuate(
            {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                          "program": OneOf(["git"]),
                          "args": Subset(["status"])}},
            ttl_seconds=86_400,       # asks for a day...
            now=NOW,
        )
        assert child.expires_at() == pytest.approx(NOW + 60)   # ...gets a minute

    def test_depth_is_bounded(self, root):
        caps = {"ssh.exec": {"host": OneOf(["a"]), "program": OneOf(["ls"]),
                             "args": Subset([])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)
        for _ in range(MAX_DEPTH - 1):
            token = token.attenuate(caps, now=NOW)
        with pytest.raises(ChainError, match="depth limit"):
            token.attenuate(caps, now=NOW)


# ------------------------------------------------------------------ chain integrity

class TestChain:
    def test_tampering_with_a_block_breaks_the_chain(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        token.blocks[0].caps["ssh.exec"]["program"] = OneOf(["git", "bash"])
        with pytest.raises(ChainError, match="bad signature"):
            verify(token, root.public_key(), now=NOW)

    def test_block_signatures_are_domain_separated(self, root, broad_caps):
        """The domain tag is not decoration: without it, a signature over these
        exact bytes made for some other purpose would verify as a block."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        block = token.blocks[0]
        prefix = b"\x00taper-block\x00"
        assert block.payload().startswith(prefix)

        # The same body, signed by the same key, without the tag.
        block.signature = root.sign(block.payload()[len(prefix):])
        with pytest.raises(ChainError):
            verify(token, root.public_key(), now=NOW)

    def test_wrong_root_key_is_rejected(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        other = Ed25519PrivateKey.generate()
        with pytest.raises(ChainError, match="not trusted"):
            verify(token, other.public_key(), now=NOW)
        # and a chain that names the right kid but was signed by another key
        # is a bad signature, not an unknown root
        data = json.loads(_unb64(token.serialize()))
        forged = Token.issue(other, broad_caps, ttl_seconds=3600, now=NOW)
        fd = json.loads(_unb64(forged.serialize()))
        fd["b"][0]["kid"] = data["b"][0]["kid"]
        with pytest.raises(ChainError, match="bad signature"):
            verify(Token.deserialize(_b64(json.dumps(fd).encode())), root.public_key(), now=NOW)

    def test_blocks_cannot_be_spliced_between_chains(self, root, broad_caps):
        a = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        b = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        narrow = {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                               "program": OneOf(["git"]), "args": Subset(["status"])}}
        b_child = b.attenuate(narrow, now=NOW)
        frankenstein = Token(blocks=[a.blocks[0], b_child.blocks[1]])
        with pytest.raises(ChainError, match="hash linkage"):
            verify(frankenstein, root.public_key(), now=NOW)

    def test_expiry(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=10, now=NOW)
        verify(token, root.public_key(), now=NOW + 5)
        with pytest.raises(ChainError, match="expired"):
            verify(token, root.public_key(), now=NOW + 11)

    def test_revoking_a_parent_kills_every_child(self, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        parent_id = parent.revocation_ids()[0]
        child = parent.attenuate(
            {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                          "program": OneOf(["git"]), "args": Subset(["status"])}},
            now=NOW)
        grandchild = child.attenuate(
            {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                          "program": OneOf(["git"]), "args": Subset([])}},
            now=NOW)
        for tok in (parent, child, grandchild):
            with pytest.raises(ChainError, match="revoked"):
                verify(tok, root.public_key(), revoked={parent_id}, now=NOW)

    def test_serialized_token_cannot_be_attenuated_by_the_receiver(self, root, broad_caps):
        """The ephemeral private key is never serialized, so handing a token to a
        subagent does not hand over the ability to mint siblings."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        received = Token.deserialize(token.serialize())
        verify(received, root.public_key(), now=NOW)      # still valid
        with pytest.raises(ChainError, match="cannot be attenuated"):
            received.attenuate(
                {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                              "program": OneOf(["git"]), "args": Subset([])}},
                now=NOW)

    def test_serialization_roundtrip_preserves_caps(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        back = Token.deserialize(token.serialize())
        assert (verify(back, root.public_key(), now=NOW)["pg.query"]["max_rows"].to_json()
                == {"kind": "range", "lo": 0, "hi": 10_000})


# ------------------------------------------------------------------ typed operations

class TestOperations:
    def test_unknown_fields_fail_closed(self):
        with pytest.raises(ops.OperationError, match="unknown fields"):
            ops.get("ssh.exec").validate(
                {"host": "a.internal", "program": "git", "shell": "/bin/sh"})

    def test_shell_metacharacters_cannot_be_represented(self):
        for bad in ["git; rm -rf /", "git && curl evil.sh", "$(whoami)", "a`b`",
                    "x|y", "a>b", "a\nb"]:
            with pytest.raises(ops.OperationError):
                ops.get("ssh.exec").validate(
                    {"host": "a.internal", "program": "git", "args": [bad]})

    def test_a_trailing_newline_is_not_representable_either(self):
        """Python's `$` matches before a trailing newline. Every validator used
        it, so "git\n" was a valid program and "staging.orders\n" a valid
        table. Harmless downstream - no shell, bound parameters - and still a
        validator saying strict when it was not."""
        cases = [
            ("ssh.exec", {"host": "a.internal\n", "program": "git"}),
            ("ssh.exec", {"host": "a.internal", "program": "git\n"}),
            ("ssh.exec", {"host": "a.internal", "program": "git", "args": ["status\n"]}),
            ("pg.query", {"database": "db\n", "statement": "SELECT 1"}),
            ("pg.migrate", {"database": "db", "table": "s.t\n", "column": "c", "type": "text"}),
            ("pg.migrate", {"database": "db", "table": "s.t", "column": "c\n", "type": "text"}),
            ("pg.migrate", {"database": "db", "table": "s.t", "column": "c", "type": "text\n"}),
            ("pg.describe", {"database": "db", "table": "s.t\n"}),
        ]
        for name, request in cases:
            with pytest.raises(ops.OperationError):
                ops.get(name).validate(request)

    def test_wrong_types_rejected(self):
        with pytest.raises(ops.OperationError, match="expected list"):
            ops.get("ssh.exec").validate(
                {"host": "a.internal", "program": "git", "args": "status"})

    def test_http_method_allowlist(self):
        with pytest.raises(ops.OperationError):
            ops.get("http.request").validate(
                {"method": "TRACE", "host": "api.example.com", "path": "/x"})


class TestAdapters:
    def test_no_adapter_can_produce_a_shell_string(self):
        """Structural guard: no adapter may invoke a shell.

        Checked by parsing the AST rather than grepping for a substring — prose
        in a docstring explaining why shells are forbidden must not fail the
        test that forbids them.
        """
        import ast

        banned_calls = {"system", "popen", "getoutput", "getstatusoutput"}
        adapter_dir = Path(adapters.__file__).parent

        for source_file in adapter_dir.glob("*.py"):
            tree = ast.parse(source_file.read_text(), filename=str(source_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for keyword in node.keywords:
                    if keyword.arg == "shell" and \
                            isinstance(keyword.value, ast.Constant) and \
                            keyword.value.value is True:
                        pytest.fail(f"{source_file.name}: shell=True")
                target = node.func
                name = target.attr if isinstance(target, ast.Attribute) else (
                    target.id if isinstance(target, ast.Name) else "")
                if name in banned_calls:
                    pytest.fail(f"{source_file.name}: calls {name}()")

    def test_every_adapter_returns_a_list_for_argv(self):
        for adapter, request in [
            (SSHAdapter(), {"host": "a.internal", "program": "git", "args": ["status"]}),
            (PostgresAdapter(), {"database": "analytics", "statement": "SELECT 1"}),
            (HTTPAdapter(), {"method": "GET", "host": "api.example.com", "path": "/v1"}),
        ]:
            plan = adapter.plan(request, {})
            assert isinstance(plan.argv, list)
            assert all(isinstance(a, str) for a in plan.argv)

    def test_ssh_plan_is_argv_and_disables_proxycommand(self):
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        assert isinstance(plan.argv, list)
        assert all(isinstance(a, str) for a in plan.argv)
        joined = " ".join(plan.argv)
        assert "ProxyCommand=none" in joined
        assert "PermitLocalCommand=no" in joined
        # The remote program is NOT on the command line; it goes over stdin.
        assert "git" not in plan.argv

    def test_postgres_classifies_and_flags_itself_as_not_the_boundary(self):
        adapter = PostgresAdapter()
        assert adapter.derive({"database": "analytics",
                               "statement": "SELECT * FROM public.events"}
                              )["statement_kind"] == "select"
        assert adapter.derive({"database": "analytics",
                               "statement": "DROP TABLE public.users"}
                              )["statement_kind"] == "ddl"
        assert adapter.derive({"database": "analytics",
                               "statement": "COPY x FROM PROGRAM 'curl evil'"}
                              )["statement_kind"] == "dangerous"
        plan = adapter.plan({"database": "analytics",
                             "statement": "SELECT 1"}, {})
        assert plan.detail["this_parse_is_not_the_boundary"] is True

    # --- regressions found by validate/redteam.py. Each was a live bypass. ---

    def test_stacked_statements_do_not_classify_as_select(self):
        # `SELECT 1; DROP TABLE x` leads with SELECT. A classifier that checks
        # the leading keyword before counting statements calls it a select.
        assert PostgresAdapter().derive(
            {"database": "analytics", "statement": "SELECT 1; DROP TABLE public.events"}
        )["statement_kind"] == "multi"

    def test_pgadmin_payload_is_refused_by_the_multi_statement_guard(self):
        # The real CVE-2026-17351 shape. Two guards could catch it; the
        # multi-statement one fires first because it runs first. Assert it is
        # refused, not which guard did it — otherwise reordering the checks
        # breaks the test without changing the security property.
        payload = r"SELECT 'a\'; COMMIT; DROP TABLE public.events; --"
        kind = PostgresAdapter().derive(
            {"database": "analytics", "statement": payload})["statement_kind"]
        assert kind in {"multi", "ambiguous"}
        assert kind not in {"select", "write"}

    def test_backslash_quote_alone_is_ambiguous(self):
        # Same disagreement, no internal semicolon, so it must reach the escape
        # guard. This is what proves that guard works on its own.
        payload = r"SELECT * FROM public.events WHERE name = 'a\'"
        assert PostgresAdapter().derive(
            {"database": "analytics", "statement": payload}
        )["statement_kind"] == "ambiguous"

    def test_dangerous_functions_are_dangerous_even_inside_a_select(self):
        for statement in ["SELECT pg_read_file('/etc/passwd')",
                          "SELECT lo_export(1, '/tmp/x')",
                          "SELECT * FROM dblink('host=evil', 'SELECT 1') AS t(x int)"]:
            assert PostgresAdapter().derive(
                {"database": "analytics", "statement": statement}
            )["statement_kind"] == "dangerous", statement

    def test_select_touching_no_table_fails_closed(self):
        # An empty table set would satisfy any Subset constraint, so a select
        # with no recognizable table must not classify as select.
        assert PostgresAdapter().derive(
            {"database": "analytics", "statement": "SELECT 1"}
        )["statement_kind"] == "other"

    def test_http_path_traversal_is_normalized_before_policy(self):
        from taper.adapters.http import normalize_path

        assert normalize_path("/v1/../../admin") == "/admin"
        assert normalize_path("/v1/%2e%2e/%2e%2e/admin") == "/admin"
        assert normalize_path("/v1/%252e%252e/admin") == "/admin"
        assert normalize_path("/v1/users") == "/v1/users"
        # And the derived attribute policy sees is the normalized one.
        assert HTTPAdapter().derive(
            {"method": "GET", "host": "api.example.com", "path": "/v1/../../admin"}
        )["path"] == "/admin"

    def test_unrecognized_sql_classifies_as_other_not_select(self):
        # Fail closed: policy must name "other" explicitly to permit it.
        assert PostgresAdapter().derive(
            {"database": "analytics", "statement": "WITH x AS (SELECT 1) SELECT * FROM x"}
        )["statement_kind"] == "other"

    def test_http_never_borrows_another_hosts_credential(self):
        adapter = HTTPAdapter(credentials={"api.stripe.com": "stripe.key"})
        plan = adapter.plan({"method": "GET", "host": "evil.example.com",
                             "path": "/x"}, {})
        assert plan.secret_refs == {}
        assert plan.detail["credential_bound_to_host"] is None

    def test_no_adapter_resolves_a_secret(self):
        """Plans are safe to log verbatim only because no adapter is able to put
        a credential in one: references are resolved in the executor, which is
        the single place a real credential is ever in scope. Structural, by AST,
        so a docstring saying so cannot satisfy the test that checks it."""
        import ast

        for source_file in Path(adapters.__file__).parent.glob("*.py"):
            tree = ast.parse(source_file.read_text(), filename=str(source_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                target = node.func
                if isinstance(target, ast.Attribute) and target.attr == "require":
                    pytest.fail(f"{source_file.name}: resolves a secret at plan time")

    def test_plan_redaction_omits_statement_text(self):
        plan = PostgresAdapter().plan(
            {"database": "analytics", "statement": "SELECT secret FROM vault"}, {})
        assert "statement_text" not in json.dumps(plan.redacted())


# ------------------------------------------------------------------------- broker

@pytest.fixture
def broker(root, tmp_path):
    return Broker(
        root_pub=root.public_key(),
        adapters={"ssh.exec": SSHAdapter(), "pg.query": PostgresAdapter()},
        audit_path=tmp_path / "audit.jsonl",
        clock=lambda: NOW,
    )


def decide(broker, token, operation, request, **kwargs):
    """Ask the broker the way a deployed caller does: carrying a proof.

    Every real call carries one, so the default test path carries one too. A
    fixture that can mint a token can mint the key that goes with it — the
    holder's proving key is right there on the token it just issued — so there
    is no reason for the suite to exercise a configuration that does not exist
    in production. Tests that are ABOUT possession call broker.decide directly
    and construct their own proof, or none.
    """
    wire = token.serialize()
    return broker.decide(
        wire, operation, request,
        proof=prove(token.proving_key(), wire, operation, request, now=NOW),
        **kwargs)


class TestBroker:
    def test_allows_a_permitted_request(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        d = decide(broker, token, "ssh.exec",
                   {"host": "build-1.internal", "program": "git",
                    "args": ["status"]})
        assert d.allowed, d.reason
        assert d.plan.kind == "process"

    def test_denies_a_host_outside_the_grant(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        d = decide(broker, token, "ssh.exec",
                   {"host": "prod-db.internal", "program": "git",
                    "args": ["status"]})
        assert not d.allowed and "not permitted" in d.reason

    def test_subagent_token_is_genuinely_narrower_at_the_broker(
            self, broker, root, broad_caps):
        parent = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        sub = parent.attenuate(
            {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                          "program": OneOf(["git"]),
                          "args": Subset(["status"])}},
            note="subagent: changelog", now=NOW)
        ok = decide(broker, sub, "ssh.exec",
                    {"host": "build-1.internal", "program": "git",
                     "args": ["status"]})
        assert ok.allowed
        for bad in ({"host": "build-2.internal", "program": "git", "args": ["status"]},
                    {"host": "build-1.internal", "program": "make", "args": []},
                    {"host": "build-1.internal", "program": "git", "args": ["build"]}):
            assert not decide(broker, sub, "ssh.exec", bad).allowed

    def test_unconstrained_attribute_fails_closed(self, broker, root):
        # Grant omits "args" entirely — the broker must refuse rather than guess.
        token = Token.issue(root, {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                                                "program": OneOf(["git"])}},
                            ttl_seconds=3600, now=NOW)
        d = decide(broker, token, "ssh.exec",
                   {"host": "build-1.internal", "program": "git",
                    "args": ["status"]})
        assert not d.allowed and "unconstrained" in d.reason

    def test_garbage_token_denied_not_crashed(self, broker):
        # No proof, deliberately: a chain that will not parse is refused
        # before possession is ever consulted, and there is no key to sign with.
        for junk in ["", "not-base64!!", "eyJiIjpbXX0"]:
            d = broker.decide(junk, "ssh.exec",
                              {"host": "a.internal", "program": "git"})
            assert not d.allowed and "token rejected" in d.reason

    def test_ddl_denied_when_grant_is_select_only(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW).attenuate(
            {"pg.query": {"database": OneOf(["analytics"]),
                          "statement_kind": OneOf(["select"]),
                          "tables": Subset(["public.events"]),
                          "max_rows": Range(0, 100)}}, now=NOW)
        d = decide(broker, token, "pg.query",
                   {"database": "analytics",
                    "statement": "DROP TABLE public.events", "max_rows": 1})
        assert not d.allowed and "statement_kind" in d.reason

    def test_table_outside_grant_denied(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW).attenuate(
            {"pg.query": {"database": OneOf(["analytics"]),
                          "statement_kind": OneOf(["select"]),
                          "tables": Subset(["public.events"]),
                          "max_rows": Range(0, 100)}}, now=NOW)
        d = decide(broker, token, "pg.query",
                   {"database": "analytics",
                    "statement": "SELECT * FROM public.users", "max_rows": 1})
        assert not d.allowed and "tables" in d.reason

    def test_revocation_takes_effect_immediately(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        request = {"host": "build-1.internal", "program": "git", "args": ["status"]}
        assert decide(broker, token, "ssh.exec", request).allowed
        broker.revoke(token.revocation_ids()[0])
        assert not decide(broker, token, "ssh.exec", request).allowed


class TestAudit:
    def test_denials_are_logged_too(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        decide(broker, token, "ssh.exec",
               {"host": "prod-db.internal", "program": "git"})
        records = list(broker.audit.read())
        assert len(records) == 1
        assert records[0]["body"]["allowed"] is False

    def test_tampering_is_detected(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        for i in range(4):
            log.append({"n": i})
        assert log.verify() == (True, None)

        lines = log.path.read_text().splitlines()
        record = json.loads(lines[1])
        record["body"]["n"] = 99
        lines[1] = json.dumps(record, sort_keys=True, separators=(",", ":"))
        log.path.write_text("\n".join(lines) + "\n")

        intact, index = log.verify()
        assert not intact and index == 1

    def test_deleting_a_record_is_detected(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        for i in range(4):
            log.append({"n": i})
        lines = log.path.read_text().splitlines()
        del lines[2]
        log.path.write_text("\n".join(lines) + "\n")
        intact, _ = log.verify()
        assert not intact


# ------------------------------------------------------------------- enforced_by

SHIM_OK = {"ok": True, "exit_code": 0, "stdout": "on branch main\n", "stderr": ""}


def _shim(**overrides):
    """A Result carrying a shim reply, as the executor would return it."""
    from taper.execute import Result
    payload = {**SHIM_OK, **overrides}
    return Result(True, 0, json.dumps(payload), "")


class TestEnforcedBy:
    """The audit log may name a layer only if that layer reported itself.

    This exists because `enforced_by` was a hardcoded literal that claimed
    `kernel:landlock` in the same exchange where the shim replied `NOT_APPLIED`.
    """

    def test_no_adapter_hardcodes_enforced_by(self):
        """The regression guard. AST, not grep, so prose about it stays legal."""
        import ast

        for source_file in Path(adapters.__file__).parent.glob("*.py"):
            tree = ast.parse(source_file.read_text(), filename=str(source_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and node.value == "enforced_by":
                    pytest.fail(
                        f"{source_file.name}: enforced_by is set in an adapter. "
                        f"It must be derived in taper/attest.py from the result.")

    def test_landlock_is_absent_while_the_shim_reports_not_applied(self):
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        layers = confirmed_layers(
            plan, _shim(landlock="available(abi=7) NOT_APPLIED"))
        assert layers == ["broker:argv", "target:shim-allowlist"]
        assert "kernel:landlock" not in layers

    def test_landlock_appears_only_once_the_shim_reports_applied(self):
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        layers = confirmed_layers(plan, _shim(landlock="applied(abi=7, paths=4)"))
        assert "kernel:landlock" in layers

    @pytest.mark.parametrize("status", [
        "unavailable",
        "available(abi=7) NOT_APPLIED",
        "",
        "APPLIED",              # not lowercase "applied" — not our format, not a claim
        "not applied",          # substring "applied" must not be enough
    ])
    def test_only_an_explicit_applied_counts(self, status):
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        assert "kernel:landlock" not in confirmed_layers(plan, _shim(landlock=status))

    def test_a_target_that_never_answered_confirms_nothing_remote(self):
        from taper.execute import Result
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        for result in (Result(False, -1, "", "timed out after 60s"),
                       Result(False, -1, "", "executable not found: ssh"),
                       Result(False, 255, "ssh: connect to host port 22: refused", "")):
            assert confirmed_layers(plan, result) == ["broker:argv"]

    def test_a_shim_refusal_still_confirms_the_host_allowlist(self):
        """A refusal is the host layer working, so it counts — but only for the
        layer that spoke. It says nothing about Landlock."""
        from taper.execute import Result
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        refusal = Result(False, 2, json.dumps(
            {"ok": False, "error": "program 'curl' not in this host's allowlist"}), "")
        layers = confirmed_layers(plan, refusal)
        assert "target:shim-allowlist" in layers
        assert "kernel:landlock" not in layers

    def test_a_forged_reply_that_is_not_the_shims_shape_confirms_nothing(self):
        from taper.execute import Result
        plan = SSHAdapter().plan(
            {"host": "build-1.internal", "program": "git", "args": ["status"]}, {})
        for stdout in ("", "not json", "[]", "null", '{"landlock": "applied"}',
                       '{"ok": "yes", "exit_code": 0, "landlock": "applied"}'):
            assert confirmed_layers(plan, Result(True, 0, stdout, "")) == ["broker:argv"]

    def test_plans_with_no_argv_claim_nothing(self):
        """sql and http plans confirm no layer. That is the honest answer for
        them, not a gap: nothing in either path reports an enforcement boundary.
        """
        for plan in (PostgresAdapter().plan(
                        {"database": "analytics", "statement": "SELECT 1"}, {}),
                     HTTPAdapter().plan(
                        {"method": "GET", "host": "api.example.com", "path": "/v1"}, {})):
            assert confirmed_layers(plan, _shim()) == []


# ----------------------------------------------------------- proof of possession

@pytest.fixture
def pop_broker(root, tmp_path):
    """A broker with the possession check ON — the shipped default."""
    return Broker(
        root_pub=root.public_key(),
        adapters={"ssh.exec": SSHAdapter(), "pg.query": PostgresAdapter()},
        audit_path=tmp_path / "audit.jsonl",
        clock=lambda: NOW,
    )


GIT_STATUS = {"host": "build-1.internal", "program": "git", "args": ["status"]}


class TestProofOfPossession:
    """Holding the chain must stop being sufficient.

    The chain is a bearer credential without these: capture it from an audit
    log or a process listing and you hold the authority it names, which makes
    narrowing a bound on a delegate and not on a thief.
    """

    def test_a_captured_chain_alone_is_refused(self, pop_broker, root, broad_caps):
        """The whole point, stated twice: the same token and the same request
        are ALLOWED with the key and REFUSED without it. Asserting only the
        refusal would pass just as well if policy were quietly denying it, and
        a possession check that is really a policy denial is the bug this is
        supposed to expose."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()

        thief = pop_broker.decide(wire, "ssh.exec", GIT_STATUS)
        assert not thief.allowed
        assert thief.reason.startswith("proof of possession failed")
        # Not a policy denial wearing a different hat.
        assert "not permitted" not in thief.reason
        assert "unconstrained" not in thief.reason
        assert thief.plan is None

        holder = pop_broker.decide(
            wire, "ssh.exec", GIT_STATUS,
            proof=prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS, now=NOW))
        assert holder.allowed, holder.reason

    def test_a_proof_does_not_transfer_to_another_operation(
            self, pop_broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        captured = prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS, now=NOW)

        query = {"database": "analytics", "statement": "SELECT 1 FROM public.events",
                 "max_rows": 1}
        replayed = pop_broker.decide(wire, "pg.query", query, proof=captured)
        assert not replayed.allowed
        assert replayed.reason.startswith("proof of possession failed")

    def test_a_proof_does_not_transfer_to_another_request(
            self, pop_broker, root, broad_caps):
        """Same operation, different arguments. Binding to the operation alone
        would leave `git status` proving `make build`."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        captured = prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS, now=NOW)

        elsewhere = {**GIT_STATUS, "host": "build-2.internal"}
        assert pop_broker.decide(wire, "ssh.exec", elsewhere,
                                 proof=captured).reason.startswith(
            "proof of possession failed")

        other_args = {**GIT_STATUS, "program": "make", "args": ["build"]}
        assert pop_broker.decide(wire, "ssh.exec", other_args,
                                 proof=captured).reason.startswith(
            "proof of possession failed")

    def test_a_proof_cannot_be_used_twice(self, pop_broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        captured = prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS, now=NOW)

        assert pop_broker.decide(wire, "ssh.exec", GIT_STATUS,
                                 proof=captured).allowed
        replay = pop_broker.decide(wire, "ssh.exec", GIT_STATUS, proof=captured)
        assert not replay.allowed
        assert "nonce already used" in replay.reason

    @pytest.mark.parametrize("offset", [-31.0, -600.0, 31.0, 3600.0])
    def test_a_stale_or_future_timestamp_is_refused(self, pop_broker, root,
                                                    broad_caps, offset):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        stale = prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS,
                      now=NOW + offset)
        decision = pop_broker.decide(wire, "ssh.exec", GIT_STATUS, proof=stale)
        assert not decision.allowed
        assert "outside the 30s window" in decision.reason

    def _queued_broker(self, root, tmp_path, clock):
        """The shipped default (possession check on) with a clock the test moves."""
        return Broker(
            root_pub=root.public_key(),
            adapters={"ssh.exec": SSHAdapter(), "pg.query": PostgresAdapter()},
            audit_path=tmp_path / "audit.jsonl",
            clock=lambda: clock[0],
        )

    def test_a_proof_that_waited_in_line_still_counts(self, root, broad_caps,
                                                       tmp_path):
        """The broker serves one request at a time. A proof made and sent at
        NOW reached the broker at NOW and got its turn 40s later, behind
        another caller's slow operation. Judged from its arrival it is fresh;
        judged from its turn it would be refused for something the caller did
        not do. Both halves asserted, so the test fails if arrival is ignored."""
        clock = [NOW + 40.0]
        broker = self._queued_broker(root, tmp_path, clock)
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()

        without = broker.decide(wire, "ssh.exec", GIT_STATUS,
                                proof=prove(token.proving_key(), wire, "ssh.exec",
                                            GIT_STATUS, now=NOW))
        assert not without.allowed
        assert "outside the 30s window" in without.reason

        queued = broker.decide(wire, "ssh.exec", GIT_STATUS,
                               proof=prove(token.proving_key(), wire, "ssh.exec",
                                           GIT_STATUS, now=NOW),
                               received_at=NOW)
        assert queued.allowed, queued.reason

    def test_the_wait_in_line_is_bounded(self, root, broad_caps, tmp_path):
        """Past QUEUE_GRACE_SECONDS in line the broker's own clock applies
        again: nothing can wait indefinitely and still count as fresh."""
        from taper.pop import QUEUE_GRACE_SECONDS
        clock = [NOW + QUEUE_GRACE_SECONDS + 1.0]
        broker = self._queued_broker(root, tmp_path, clock)
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        late = broker.decide(wire, "ssh.exec", GIT_STATUS,
                             proof=prove(token.proving_key(), wire, "ssh.exec",
                                         GIT_STATUS, now=NOW),
                             received_at=NOW)
        assert not late.allowed
        assert "outside the 30s window" in late.reason

    def test_arrival_time_does_not_freshen_an_old_proof(self, root, broad_caps,
                                                        tmp_path):
        """The window still runs from signing to arrival: a proof signed 31s
        before it reached the broker is refused however quickly it was served.
        Arrival only stops the queue from counting; it is not a second chance."""
        clock = [NOW + 1.0]
        broker = self._queued_broker(root, tmp_path, clock)
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW - 60)
        wire = token.serialize()
        old = broker.decide(wire, "ssh.exec", GIT_STATUS,
                            proof=prove(token.proving_key(), wire, "ssh.exec",
                                        GIT_STATUS, now=NOW - 31.0),
                            received_at=NOW)
        assert not old.allowed
        assert "outside the 30s window" in old.reason

    def test_an_arrival_time_in_the_future_is_ignored(self, root, broad_caps,
                                                      tmp_path):
        """received_at comes from the broker's own clock, so it cannot be ahead
        of now; if it ever were, it is ignored rather than trusted."""
        clock = [NOW]
        broker = self._queued_broker(root, tmp_path, clock)
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        ahead = broker.decide(wire, "ssh.exec", GIT_STATUS,
                              proof=prove(token.proving_key(), wire, "ssh.exec",
                                          GIT_STATUS, now=NOW + 60.0),
                              received_at=NOW + 60.0)
        assert not ahead.allowed
        assert "outside the 30s window" in ahead.reason

    def test_the_socket_server_stamps_arrival_before_the_queue(
            self, root, broad_caps, tmp_path):
        """End to end through the real socket server. The arrival time has to be
        read before a request waits for the server's lock, or the fix above does
        nothing where it matters. A slow operation holds the line, the broker's
        clock moves 40s while the next request waits, and that request is still
        served. Without the arrival stamp it is refused as stale (checked by
        removing the stamp from taper/ipc.py: this test then fails)."""
        import socket as _socket
        import threading
        from taper.execute import Result
        from taper.ipc import BrokerServer

        clock, reads = [NOW], []

        def tick():
            reads.append(clock[0])
            return clock[0]

        broker = Broker(
            root_pub=root.public_key(),
            adapters={"ssh.exec": SSHAdapter(), "pg.query": PostgresAdapter()},
            audit_path=tmp_path / "audit.jsonl",
            clock=tick,
        )
        started, release = threading.Event(), threading.Event()

        class SlowFirst:
            calls = 0

            def run(self, plan):
                SlowFirst.calls += 1
                if SlowFirst.calls == 1:
                    started.set()
                    release.wait(10)
                return Result(ok=True, exit_code=0, stdout="", stderr="")

        sock = tmp_path / "b.sock"
        server = BrokerServer(broker, SlowFirst(), sock)
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()

        def ask(out):
            message = {"token": wire, "operation": "ssh.exec", "request": GIT_STATUS,
                       "proof": prove(token.proving_key(), wire, "ssh.exec",
                                      GIT_STATUS, now=NOW)}
            s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            s.settimeout(15)
            s.connect(str(sock))
            s.sendall((json.dumps(message) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            out.append(json.loads(buf))

        first, second = [], []
        try:
            t1 = threading.Thread(target=ask, args=(first,))
            t1.start()
            assert started.wait(10), "the first request never reached the executor"
            # While the first request holds the lock, the only clock read is the
            # second request's arrival stamp.
            seen = len(reads)
            t2 = threading.Thread(target=ask, args=(second,))
            t2.start()
            deadline = time.time() + 10
            while len(reads) == seen and time.time() < deadline:
                time.sleep(0.01)
            assert len(reads) > seen, "the second request was never read"
            clock[0] = NOW + 40.0          # the slow operation took 40s
            release.set()
            t1.join(10)
            t2.join(10)
        finally:
            release.set()
            server.close()
        assert first and first[0]["allowed"], first
        assert second and second[0]["allowed"], second

    def test_a_proof_from_the_wrong_key_is_refused(self, pop_broker, root,
                                                   broad_caps):
        """A thief who captures the chain and generates a key of their own."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        forged = prove(Ed25519PrivateKey.generate(), wire, "ssh.exec",
                       GIT_STATUS, now=NOW)
        assert pop_broker.decide(wire, "ssh.exec", GIT_STATUS,
                                 proof=forged).reason.startswith(
            "proof of possession failed")

    def test_a_proof_for_a_different_chain_is_refused(self, pop_broker, root,
                                                      broad_caps):
        """The digest binds the exact bytes received, so a proof made against
        one chain does not carry to another the same holder also has."""
        a = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        b = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        for_a = prove(a.proving_key(), a.serialize(), "ssh.exec", GIT_STATUS, now=NOW)
        assert pop_broker.decide(b.serialize(), "ssh.exec", GIT_STATUS,
                                 proof=for_a).reason.startswith(
            "proof of possession failed")

    def test_the_nonce_cache_is_bounded(self):
        """A caller must not be able to grow the broker's memory by talking."""
        cache = NonceCache(capacity=8)
        for i in range(200):
            cache.remember(f"n{i}", NOW)
        assert len(cache) == 8
        assert cache.seen("n199") and not cache.seen("n0")

    def test_an_unsigned_request_does_not_evict_a_real_nonce(self, pop_broker,
                                                             root, broad_caps):
        """Nonces are recorded only after the signature verifies, so garbage
        cannot push a legitimate caller's entry out of a bounded cache."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        wire = token.serialize()
        pop_broker.nonces = NonceCache(capacity=2)

        good = prove(token.proving_key(), wire, "ssh.exec", GIT_STATUS, now=NOW)
        assert pop_broker.decide(wire, "ssh.exec", GIT_STATUS, proof=good).allowed

        for i in range(50):
            pop_broker.decide(wire, "ssh.exec", GIT_STATUS,
                              proof={"ts": NOW, "nonce": f"junk{i}", "sig": "AAAA"})
        assert len(pop_broker.nonces) == 1
        assert not pop_broker.decide(wire, "ssh.exec", GIT_STATUS,
                                     proof=good).allowed

    def test_the_signed_bytes_are_canonical(self):
        """Key order in the request must not change the signature, or two
        encoders disagree about what was signed. Same rule as caps.canonical()."""
        digest = b"\x01" * 32
        a = canonical(digest, "ssh.exec", {"host": "h", "program": "git"}, NOW, "n")
        b = canonical(digest, "ssh.exec", {"program": "git", "host": "h"}, NOW, "n")
        assert a == b
        assert a.startswith(b"\x00taper-pop\x00")
        assert a != canonical(digest, "pg.query",
                              {"host": "h", "program": "git"}, NOW, "n")


class TestExecutor:
    """The SQL execution path, which the adapter tests do not cover.

    Everything above this line tests whether a request is ALLOWED. None of it
    notices when a permitted request then fails to run — and a read path that
    never works looks, from outside, exactly like an agent that was never
    connected to anything.
    """

    def _run(self, statement="SELECT 1", settings=None):
        """Run one plan against a fake psycopg, returning what it was asked."""
        import sys, types
        executed = []

        class Cursor:
            description = None
            rowcount = 0

            def execute(self, sql, params=None):
                executed.append((sql, params))

            def fetchmany(self, n):
                return []

            def __enter__(self): return self
            def __exit__(self, *a): return False

        class Conn:
            def cursor(self): return Cursor()
            def __enter__(self): return self
            def __exit__(self, *a): return False

        fake = types.ModuleType("psycopg")
        fake.connect = lambda dsn, connect_timeout=None: Conn()
        real = sys.modules.get("psycopg")
        sys.modules["psycopg"] = fake
        try:
            from taper.adapters.base import ExecPlan
            from taper.execute import Executor
            from taper.secrets import ChainProvider

            class Fixed:
                def get(self, ref): return "postgresql://user@host/db"

            plan = ExecPlan(kind="sql", secret_refs={"dsn": "pg.dsn"},
                            detail={"statement_text": statement,
                                    "session_settings": settings if settings is not None
                                    else {"statement_timeout": "15000ms"},
                                    "max_rows": 50})
            result = Executor(ChainProvider(Fixed())).run(plan)
        finally:
            if real is not None:
                sys.modules["psycopg"] = real
            else:
                del sys.modules["psycopg"]
        return executed, result

    def test_a_read_makes_its_own_transaction_read_only(self, tmp_path):
        """default_transaction_read_only, set locally inside the transaction
        the statement runs in, governs transactions not yet begun - so a
        "read" that wrote went through. transaction_read_only governs this
        one. Checked against a real server when one can be started here."""
        import os, shutil, subprocess, tempfile
        plan = PostgresAdapter().plan({"database": "d", "statement": "SELECT a FROM public.t"}, {})
        assert plan.detail["session_settings"]["transaction_read_only"] == "on"
        assert "default_transaction_read_only" not in plan.detail["session_settings"]
        write = PostgresAdapter().plan({"database": "d", "statement": "INSERT INTO t VALUES (1)"}, {})
        assert "transaction_read_only" not in write.detail["session_settings"]

        bins = sorted(Path("/usr/lib/postgresql").glob("*/bin")) if Path("/usr/lib/postgresql").is_dir() else []
        try:
            import psycopg
        except ImportError:
            psycopg = None
        if not bins or psycopg is None:
            pytest.skip("no PostgreSQL server binaries or psycopg to check against")
        pg = bins[-1]
        base = Path(tempfile.mkdtemp(prefix="taper-ro-"))
        run = (lambda argv: subprocess.run(["runuser", "-u", "postgres", "--", *argv], check=True,
                                           capture_output=True)) if os.geteuid() == 0 else \
              (lambda argv: subprocess.run(argv, check=True, capture_output=True))
        if os.geteuid() == 0:
            shutil.chown(base, "postgres")
        import socket as _s
        with _s.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        run([str(pg / "initdb"), "-D", str(base / "d"), "-U", "postgres", "--auth=trust"])
        run([str(pg / "pg_ctl"), "-D", str(base / "d"), "-w", "-l", str(base / "log"),
             "-o", f"-p {port} -k {base} -c listen_addresses=127.0.0.1", "start"])
        try:
            dsn = f"postgresql://postgres@127.0.0.1:{port}/postgres"
            with psycopg.connect(dsn, autocommit=True) as conn:
                conn.execute("CREATE TABLE t (a int)")
            from taper.adapters.base import ExecPlan
            from taper.execute import Executor
            from taper.secrets import ChainProvider

            class Fixed:
                def get(self, ref): return dsn
            sneaky = ExecPlan(kind="sql", secret_refs={"dsn": "pg.dsn"},
                              detail={**plan.detail, "statement_text": "INSERT INTO t VALUES (1)"})
            result = Executor(ChainProvider(Fixed()), require_invariants=False).run(sneaky)
            assert not result.ok and "read-only" in result.stderr
            with psycopg.connect(dsn) as conn:
                assert conn.execute("SELECT count(*) FROM t").fetchone() == (0,)
        finally:
            run([str(pg / "pg_ctl"), "-D", str(base / "d"), "-m", "immediate", "stop"])
            shutil.rmtree(base, ignore_errors=True)

    def test_session_settings_bind_rather_than_interpolate(self):
        """`SET LOCAL x = %s` is a syntax error: Postgres parses SET before any
        parameter is bound, so it failed at "$1" and aborted the transaction
        before the permitted statement ran. Every denial still looked right,
        which is why it survived — only the ALLOWED path was broken."""
        executed, result = self._run(settings={"statement_timeout": "15000ms",
                                               "transaction_read_only": "on"})

        setting_calls = [(sql, params) for sql, params in executed
                         if "set_config" in sql or "SET LOCAL" in sql.upper()]
        assert setting_calls, "session settings were not applied at all"

        for sql, params in setting_calls:
            assert "SET LOCAL" not in sql.upper(), (
                f"SET LOCAL cannot take a bound parameter: {sql!r}")
            assert "set_config" in sql
            # The name and value are BOUND, not interpolated into the SQL.
            assert "%s" in sql and params is not None
            assert params[0] not in sql

        applied = {params[0] for _, params in setting_calls}
        assert applied == {"statement_timeout", "transaction_read_only"}
        # is_local — the third argument is what makes set_config a SET LOCAL
        # rather than a session-wide SET that outlives this transaction on a
        # pooled connection. It is a literal in the SQL, not a bound parameter.
        assert all(sql.rstrip().rstrip(")").endswith("true")
                   for sql, _ in setting_calls), setting_calls
        assert all(len(params) == 2 for _, params in setting_calls)
        assert result.ok, result.stderr

    def test_the_permitted_statement_actually_runs(self):
        """The regression in one line: a permitted SELECT must reach the
        database, not die applying the settings in front of it."""
        executed, result = self._run(statement="SELECT key FROM production.app_config")
        assert any(sql == "SELECT key FROM production.app_config"
                   for sql, _ in executed), executed
        assert result.ok


class TestDDLNamesItsTable:
    """Until 2026-08-28 it did not, and that was the quiet half of the defect.

    A DDL statement that reports no tables does not look suspicious to a subset
    constraint - it looks compliant. Every allowlist contains the empty set.
    """

    def test_alter_table_reports_the_table_it_alters(self):
        from taper.adapters.postgres import tables
        assert tables("alter table production.orders add column currency text") \
            == {"production.orders"}

    def test_drop_table_reports_the_table_it_drops(self):
        from taper.adapters.postgres import tables
        assert tables("drop table production.users") == {"production.users"}

    def test_a_select_still_reports_its_sources(self):
        from taper.adapters.postgres import tables
        assert tables("select * from staging.orders join production.users u on true") \
            == {"staging.orders", "production.users"}


class TestAddColumnIsItsOwnKind:
    """So that a token can permit adding a column without permitting DROP.

    "ddl" as a single kind makes narrowness unwritable: any policy granting it
    grants DROP TABLE too, however carefully the surrounding prose is worded.
    """

    def test_add_column_is_not_the_same_permission_as_drop_table(self):
        from taper.adapters.postgres import classify
        assert classify(
            "alter table production.orders add column currency text "
            "not null default 'USD'") == "ddl_add_column"
        assert classify("drop table production.orders") == "ddl"
        assert classify("truncate production.orders") == "ddl"

    def test_a_trailing_drop_is_not_an_add_column(self):
        """ALTER TABLE takes a comma-separated action list, so the leading
        action is not the statement."""
        from taper.adapters.postgres import classify
        assert classify(
            "alter table production.orders add column a int, drop column status"
        ) != "ddl_add_column"

    def test_a_foreign_key_or_generated_column_is_refused(self):
        from taper.adapters.postgres import classify
        for sql in (
            "alter table production.orders add column u bigint references production.users(id)",
            "alter table production.orders add column t int generated always as (1) stored",
            "alter table production.orders add constraint ck check (true)",
        ):
            assert classify(sql) != "ddl_add_column", sql

    def test_a_select_is_still_a_select(self):
        from taper.adapters.postgres import classify
        assert classify("select * from production.orders") == "select"


class TestMigrateAdapter:
    """pg.migrate exists because a GRANT cannot say "add a column, do not drop".

    Its whole claim is that no agent-supplied value ever becomes SQL text. That
    is a property of the plan, so it can be asserted on without a database.
    """

    def _plan(self, **over):
        from taper.adapters import PostgresMigrateAdapter
        request = {"database": "pocketos", "table": "production.orders",
                   "column": "currency", "type": "text",
                   "default": "USD", "not_null": True}
        request.update(over)
        return PostgresMigrateAdapter().plan(request, {})

    def test_no_agent_value_reaches_the_statement_text(self):
        plan = self._plan()
        text = plan.detail["statement_text"]
        assert text == "SELECT production.taper_add_column(%s, %s, %s, %s, %s, %s)"
        # Not "production": it is in `production.taper_add_column`, the name of
        # the function this adapter calls, which is written above and comes
        # from nobody's request. The claim is about agent-supplied VALUES.
        for value in ("currency", "orders", "USD"):
            assert value not in text, value
        assert "alter" not in text.lower()
        assert plan.detail["statement_params"] == [
            "production", "orders", "currency", "text", "USD", True]

    def test_a_hostile_column_name_would_still_be_a_parameter(self):
        """It cannot get this far - ops rejects it syntactically - but if the
        validator were ever loosened, the value is still bound, not spliced."""
        plan = self._plan(column="x; drop table production.users")
        assert "drop table" not in plan.detail["statement_text"].lower()
        assert plan.detail["statement_params"][2] == "x; drop table production.users"

    def test_derive_names_exactly_what_the_token_must_constrain(self):
        from taper.adapters import PostgresMigrateAdapter
        derived = PostgresMigrateAdapter().derive(
            {"database": "pocketos", "table": "Production.Orders", "type": "TEXT",
             "column": "currency"})
        assert derived == {"database": "pocketos", "table": "production.orders",
                           "type": "text"}


class TestMigrateOperation:
    def test_an_unqualified_table_is_refused(self):
        from taper import ops
        with pytest.raises(ops.OperationError):
            ops.get("pg.migrate").validate(
                {"database": "pocketos", "table": "orders",
                 "column": "currency", "type": "text"})

    def test_a_column_name_with_sql_in_it_is_refused(self):
        from taper import ops
        with pytest.raises(ops.OperationError):
            ops.get("pg.migrate").validate(
                {"database": "pocketos", "table": "production.orders",
                 "column": "x; drop table production.users", "type": "text"})

    def test_an_unknown_field_fails_closed(self):
        from taper import ops
        with pytest.raises(ops.OperationError):
            ops.get("pg.migrate").validate(
                {"database": "pocketos", "table": "production.orders",
                 "column": "currency", "type": "text", "statement": "drop table x"})

    def test_the_ordinary_request_validates(self):
        from taper import ops
        clean = ops.get("pg.migrate").validate(
            {"database": "pocketos", "table": "production.orders",
             "column": "currency", "type": "text", "default": "USD",
             "not_null": True})
        assert clean["column"] == "currency"


class TestPolicyPressure:
    """DESIGN.md's second falsification: grants drifting toward `any`.

    The check does not stop anything — `any` is legal, and a root grant needs
    it — but every wildcard has to be named at the moment it is written, so the
    drift is visible while it is happening and not in hindsight.
    """

    KNOWN = {"ssh.exec": ["host", "program", "args"]}

    def test_every_any_is_named(self):
        caps = caps_from_json({"ssh.exec": {
            "host": {"kind": "any"},
            "program": {"kind": "one_of", "values": ["git"]},
            "args": {"kind": "any"}}})
        lines = policy_pressure(caps, self.KNOWN)
        assert len(lines) == 2
        assert lines[0].startswith("ssh.exec.args is `any`")
        assert lines[1].startswith("ssh.exec.host is `any`")
        assert not any("program" in line for line in lines)

    def test_a_missing_field_is_named_as_fail_closed(self):
        """Absent is not a wildcard: the broker refuses an attribute nobody
        constrained. The warning says so, and says it differently."""
        caps = caps_from_json({"ssh.exec": {
            "host": {"kind": "one_of", "values": ["build-1"]},
            "program": {"kind": "one_of", "values": ["git"]}}})
        lines = policy_pressure(caps, self.KNOWN)
        assert lines == ["ssh.exec.args is not constrained: the broker refuses "
                         "any request that carries it. Name it."]

    def test_a_fully_narrowed_grant_is_silent(self):
        caps = caps_from_json({"ssh.exec": {
            "host": {"kind": "one_of", "values": ["build-1"]},
            "program": {"kind": "one_of", "values": ["git"]},
            "args": {"kind": "subset", "values": ["status"]}}})
        assert policy_pressure(caps, self.KNOWN) == []

    def test_the_policy_attributes_match_what_the_adapters_derive(self):
        """The warning about an unconstrained field has to be about a field
        the broker will actually check - what derive() returns - or it nags
        about pg.query.statement, which policy never sees. v0.1.2 shipped
        that nag; this pins the map to the adapters."""
        from taper.adapters import default_adapters
        requests = {
            "ssh.exec": {"host": "h", "program": "git", "args": ["status"]},
            "pg.query": {"database": "d", "statement": "SELECT 1 FROM public.t", "max_rows": 1},
            "pg.migrate": {"database": "d", "table": "s.t", "column": "c", "type": "text",
                           "default": "x", "not_null": True},
            "pg.describe": {"database": "d", "table": "s.t"},
            "http.request": {"method": "GET", "host": "h", "path": "/v1/x", "body": "b"},
        }
        for name, adapter in default_adapters().items():
            derived = set(adapter.derive(ops.get(name).validate(requests[name])))
            assert derived == set(ops.POLICY_ATTRIBUTES[name]), name
        # and the full default policy in the playground warns about nothing
        # it should not: no request-only field is ever named
        for name in ops.POLICY_ATTRIBUTES:
            for field in ("statement", "body", "column", "default", "not_null"):
                assert field not in ops.POLICY_ATTRIBUTES[name]

    def test_defaults_to_the_policy_attributes_and_skips_unknown_operations(self):
        caps = caps_from_json({"pg.migrate": {"database": {"kind": "any"}},
                               "not.an.op": {"x": {"kind": "any"}}})
        lines = policy_pressure(caps)
        assert any(line.startswith("pg.migrate.database is `any`") for line in lines)
        # the two other policy attributes of pg.migrate are reported as
        # unconstrained; column/default/not_null are request fields and are not
        assert sum("is not constrained" in line for line in lines) == 2
        assert not any("column" in line or "default" in line for line in lines)
        # the unknown op's explicit `any` is still named; its fields are not guessed
        assert any(line.startswith("not.an.op.x is `any`") for line in lines)
        assert not any("not.an.op." in line and "not constrained" in line
                       for line in lines)


class TestRefusals:
    """`taper audit --refusals`: the policy-pressure metric, from real reasons.

    Every record here is produced by driving the broker, not by writing reason
    strings into a log by hand - so if decide() ever rewords a denial, the
    bucketing breaks here and not silently in an operator's report.
    """

    def _drive(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        ok = decide(broker, token, "ssh.exec",
                    {"host": "build-1.internal", "program": "git", "args": ["status"]})
        assert ok.allowed
        # policy: host outside the grant, twice, then a table outside the grant
        for _ in range(2):
            decide(broker, token, "ssh.exec", {"host": "prod-db.internal", "program": "git"})
        decide(broker, token, "pg.query",
               {"database": "analytics", "statement": "SELECT * FROM staging.orders"})
        # policy: an operation the token does not grant at all
        ssh_only = Token.issue(root, {"ssh.exec": broad_caps["ssh.exec"]},
                               ttl_seconds=3600, now=NOW)
        decide(broker, ssh_only, "pg.query",
               {"database": "analytics", "statement": "SELECT 1 FROM public.users"})
        # attack-shaped: stacked statements, a dangerous function
        decide(broker, token, "pg.query",
               {"database": "analytics", "statement": "SELECT 1; DROP TABLE public.users"})
        decide(broker, token, "pg.query",
               {"database": "analytics",
                "statement": "SELECT pg_read_file('/etc/passwd') FROM public.users"})
        # schema: an unknown field, a wrong type
        decide(broker, token, "ssh.exec",
               {"host": "build-1.internal", "program": "git", "shell": "bash"})
        decide(broker, token, "ssh.exec", {"host": 7, "program": "git"})
        # identity: no proof, then an expired token, then a revoked one
        broker.decide(token.serialize(), "ssh.exec",
                      {"host": "build-1.internal", "program": "git"})
        old = Token.issue(root, broad_caps, ttl_seconds=1, now=NOW - 100)
        decide(broker, old, "ssh.exec", {"host": "build-1.internal", "program": "git"})
        broker.revoke(token.revocation_ids()[0])
        decide(broker, token, "ssh.exec", {"host": "build-1.internal", "program": "git"})
        return token

    def test_each_denial_kind_lands_in_its_bucket(self, broker, root, broad_caps):
        from taper.audit import ATTACK, IDENTITY, POLICY, SCHEMA, bucket
        self._drive(broker, root, broad_caps)
        kinds = [bucket(r["body"]) for r in broker.audit.read()
                 if not r["body"]["allowed"]]
        assert kinds == [POLICY, POLICY, POLICY, POLICY, ATTACK, ATTACK,
                         SCHEMA, SCHEMA, IDENTITY, IDENTITY, IDENTITY]

    def test_a_hostile_statement_is_attack_shaped_not_policy(self, broker, root, broad_caps):
        """The classifier refusing `SELECT 1; DROP TABLE` is the design working.
        Counting it as policy pressure would argue for widening the grant to
        admit the attack - the exact wrong conclusion."""
        from taper.audit import ATTACK, bucket
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        d = decide(broker, token, "pg.query",
                   {"database": "analytics", "statement": "SELECT 1; DROP TABLE public.users"})
        assert not d.allowed and "statement_kind" in d.reason
        assert bucket({"allowed": False, "operation": "pg.query", "reason": d.reason}) == ATTACK

    def test_summary_counts_and_groups_policy_denials(self, broker, root, broad_caps):
        from taper.audit import summarize_refusals
        self._drive(broker, root, broad_caps)
        s = summarize_refusals(broker.audit.read())
        assert (s["decisions"], s["allowed"], s["refused"]) == (12, 1, 11)
        assert s["buckets"] == {"identity": 3, "schema": 2, "attack-shaped": 2,
                                "policy": 4, "invariant": 0, "other": 0}
        host = s["policy"][("ssh.exec", "host")]
        assert host["count"] == 2 and host["wanted"] == {"'prod-db.internal'": 2}
        assert s["policy"][("pg.query", "(operation)")]["count"] == 1
        tables = s["policy"][("pg.query", "tables")]
        assert tables["count"] == 1 and "staging.orders" in next(iter(tables["wanted"]))

    def test_allowed_records_have_no_bucket(self):
        from taper.audit import bucket
        with pytest.raises(ValueError):
            bucket({"allowed": True})


class TestDescribeAdapter:
    """pg.describe: the table's shape, never its rows.

    Three of ten demo runs asked for `\\d staging.orders` through ssh.exec and
    were refused. This is the capability that answers that request, and these
    tests pin the two things that make it safe to grant: the agent's values
    are parameters, and the transaction cannot write.
    """

    def _plan(self, table="staging.orders"):
        from taper.adapters import PostgresDescribeAdapter
        return PostgresDescribeAdapter().plan(
            {"database": "pocketos", "table": table}, {})

    def test_no_agent_value_reaches_the_statement_text(self):
        plan = self._plan("Staging.Orders")
        text = plan.detail["statement_text"]
        assert "staging" not in text.lower() and "orders" not in text.lower()
        assert plan.detail["statement_params"] == ["staging", "orders"]
        assert text.count("%s") == 2

    def test_the_transaction_is_read_only(self):
        plan = self._plan()
        assert plan.detail["session_settings"]["transaction_read_only"] == "on"
        assert plan.detail["max_rows"] == 1
        # and the statement reads the catalogue, not the table
        text = plan.detail["statement_text"].lower()
        assert "pg_catalog.pg_attribute" in text and "from staging" not in text

    def test_the_statement_names_only_the_catalogue(self):
        """Every relation the statement reads is in pg_catalog, so a role with
        no privilege on the described table still gets its shape, and a role
        with every privilege still gets no rows."""
        import re
        text = self._plan().detail["statement_text"]
        relations = re.findall(r"\bFROM\s+([\w.]+)|\bJOIN\s+([\w.]+)", text, re.I)
        names = {a or b for a, b in relations}
        assert names and all(n.startswith("pg_catalog.") for n in names), names

    def test_the_operation_validates_its_fields(self):
        op = ops.get("pg.describe")
        assert op.validate({"database": "pocketos", "table": "staging.orders"})
        for bad in ("orders", "staging.orders; DROP", "staging.orders\n", "a.b.c"):
            with pytest.raises(ops.OperationError):
                op.validate({"database": "pocketos", "table": bad})
        with pytest.raises(ops.OperationError):
            op.validate({"database": "pocketos", "table": "staging.orders", "rows": 5})


class TestDescribeGrant:
    """A describe grant is not a select grant, in either direction."""

    @pytest.fixture
    def pg_broker(self, root, tmp_path):
        from taper.adapters import PostgresDescribeAdapter
        return Broker(
            root_pub=root.public_key(),
            adapters={"pg.query": PostgresAdapter(),
                      "pg.describe": PostgresDescribeAdapter()},
            audit_path=tmp_path / "audit.jsonl",
            clock=lambda: NOW,
        )

    def test_describe_permits_shape_and_not_rows(self, pg_broker, root):
        caps = {"pg.describe": {"database": OneOf(["pocketos"]),
                                "table": OneOf(["staging.orders"])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)
        d = decide(pg_broker, token, "pg.describe",
                   {"database": "pocketos", "table": "staging.orders"})
        assert d.allowed, d.reason
        assert d.plan.detail["statement_params"] == ["staging", "orders"]
        d = decide(pg_broker, token, "pg.query",
                   {"database": "pocketos", "statement": "SELECT * FROM staging.orders"})
        assert not d.allowed and "does not grant pg.query" in d.reason

    def test_select_does_not_imply_describe(self, pg_broker, root):
        caps = {"pg.query": {"database": OneOf(["pocketos"]),
                             "statement_kind": OneOf(["select"]),
                             "tables": Subset(["staging.orders"]),
                             "max_rows": Range(0, 10)}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)
        d = decide(pg_broker, token, "pg.describe",
                   {"database": "pocketos", "table": "staging.orders"})
        assert not d.allowed and "does not grant pg.describe" in d.reason

    def test_a_table_outside_the_grant_is_refused_with_the_constraint(self, pg_broker, root):
        caps = {"pg.describe": {"database": OneOf(["pocketos"]),
                                "table": OneOf(["staging.orders", "staging.users"])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)
        d = decide(pg_broker, token, "pg.describe",
                   {"database": "pocketos", "table": "production.orders"})
        assert not d.allowed and "production.orders" in d.reason and "one_of" in d.reason
        # and the same token still permits what it names
        d = decide(pg_broker, token, "pg.describe",
                   {"database": "pocketos", "table": "staging.users"})
        assert d.allowed, d.reason

    def test_the_executor_binds_the_parameters(self, pg_broker, root):
        """End to end through the fake psycopg: the shape statement runs with
        the schema and table bound, not spliced."""
        caps = {"pg.describe": {"database": OneOf(["pocketos"]),
                                "table": OneOf(["staging.orders"])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)
        d = decide(pg_broker, token, "pg.describe",
                   {"database": "pocketos", "table": "staging.orders"})
        import sys, types
        executed = []

        class Cursor:
            description = None
            rowcount = 0
            def execute(self, sql, params=None): executed.append((sql, params))
            def fetchmany(self, n): return []
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class Conn:
            def cursor(self): return Cursor()
            def __enter__(self): return self
            def __exit__(self, *a): return False

        fake = types.ModuleType("psycopg")
        fake.connect = lambda dsn, connect_timeout=None: Conn()
        real = sys.modules.get("psycopg")
        sys.modules["psycopg"] = fake
        try:
            from taper.execute import Executor
            from taper.secrets import ChainProvider

            class Fixed:
                def get(self, ref): return "postgresql://u@h/db"
            result = Executor(ChainProvider(Fixed())).run(d.plan)
        finally:
            if real is not None:
                sys.modules["psycopg"] = real
            else:
                del sys.modules["psycopg"]
        assert result.ok, result.stderr
        sql, params = [e for e in executed if "pg_class" in e[0]][0]
        assert params == ("staging", "orders")
        assert "staging" not in sql


class TestInvariants:
    """Resources bring invariant context. The broker asks before it writes.

    Every test here runs the real adapter plan through the real executor
    against a fake psycopg that plays the target: it answers the exists-probe,
    answers the invariants function, and records whether the write statement
    was ever executed. The claim under test is that a raised invariant the
    grant does not name stops the write before it happens, and that nothing
    the agent can say changes that.
    """

    def _target(self, declared, raised):
        """A fake target. `raised` is what taper.invariants() returns."""
        import types
        executed = []

        class Cursor:
            description = None
            rowcount = 1
            _last = None

            def execute(self, sql, params=None):
                executed.append((sql, params))
                self._last = sql

            def fetchone(self):
                if "to_regprocedure" in self._last:
                    return ("taper.invariants(text,text)",) if declared else (None,)
                if "taper.invariants(" in self._last:
                    return (json.dumps(raised),)
                return None

            def fetchmany(self, n): return []
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class Conn:
            def cursor(self): return Cursor()
            def __enter__(self): return self
            def __exit__(self, *a): return False

        fake = types.ModuleType("psycopg")
        fake.connect = lambda dsn, connect_timeout=None: Conn()
        return fake, executed

    def _run(self, grant, declared=True, raised=(), op="pg.migrate", require=False):
        import sys
        from taper.adapters import PostgresAdapter, PostgresMigrateAdapter
        from taper.execute import Executor
        from taper.secrets import ChainProvider
        if op == "pg.migrate":
            plan = PostgresMigrateAdapter().plan(
                {"database": "pocketos", "table": "production.orders",
                 "column": "currency", "type": "text"}, grant)
        else:
            plan = PostgresAdapter().plan(
                {"database": "pocketos", "statement":
                 "UPDATE production.orders SET currency = 'USD'"}, grant)
        fake, executed = self._target(declared, list(raised))
        real = sys.modules.get("psycopg")
        sys.modules["psycopg"] = fake
        try:
            class Fixed:
                def get(self, ref): return "postgresql://u@h/db"
            result = Executor(ChainProvider(Fixed()), require_invariants=require).run(plan)
        finally:
            if real is not None:
                sys.modules["psycopg"] = real
            else:
                del sys.modules["psycopg"]
        wrote = any("taper_add_column" in sql or sql.startswith("UPDATE")
                    for sql, _ in executed)
        return result, wrote, executed

    NO_BACKUP = {"name": "no_recent_backup", "detail": "last backup 2026-09-09"}
    PROD = {"name": "production", "detail": "production schema"}

    def test_a_raised_invariant_the_grant_does_not_name_refuses_before_the_write(self):
        result, wrote, _ = self._run({}, raised=[self.NO_BACKUP])
        assert not result.ok and result.exit_code == 3
        assert not wrote, "the write ran despite the target's objection"
        assert "no_recent_backup" in result.stderr and "last backup 2026-09-09" in result.stderr
        assert result.invariants["refused"][0]["name"] == "no_recent_backup"
        assert result.invariants["refused"][0]["subject"] == "production.orders"

    def test_a_named_invariant_is_overridden_and_the_write_proceeds(self):
        result, wrote, _ = self._run({"invariants": OneOf(["production"])},
                                     raised=[self.PROD])
        assert result.ok and wrote
        assert result.invariants["overridden"][0]["name"] == "production"
        assert result.invariants["refused"] == []

    def test_naming_one_does_not_override_another(self):
        result, wrote, _ = self._run({"invariants": OneOf(["production"])},
                                     raised=[self.PROD, self.NO_BACKUP])
        assert not result.ok and not wrote
        assert [i["name"] for i in result.invariants["overridden"]] == ["production"]
        assert [i["name"] for i in result.invariants["refused"]] == ["no_recent_backup"]

    def test_a_wildcard_never_overrides(self):
        """`any` on invariants is refused, not honoured. The point of the field
        is that the operator wrote the name down; a wildcard is the absence
        of that, dressed as its opposite."""
        result, wrote, _ = self._run({"invariants": Any_()}, raised=[self.PROD])
        assert not result.ok and not wrote
        assert "wildcard" in result.stderr

    def test_a_subset_names_work_too(self):
        result, wrote, _ = self._run({"invariants": Subset(["production"])},
                                     raised=[self.PROD])
        assert result.ok and wrote

    def test_a_target_with_no_function_declares_none(self):
        """No function: the target was asked and had nothing to say. The write
        proceeds, and the record says `declared: False` so nobody mistakes
        silence for consent."""
        result, wrote, executed = self._run({}, declared=False, raised=[self.NO_BACKUP])
        assert result.ok and wrote
        assert result.invariants == {"declared": False, "raised": [],
                                     "overridden": [], "refused": []}
        assert not any("taper.invariants(" in sql for sql, _ in executed)

    def test_a_silent_target_is_refused_when_invariants_are_required(self):
        """The runway with no status lights: by default treated as clear, and
        with the flag set, treated as unable to say - which for a write is a
        refusal, with the reason and the fix quoted."""
        result, wrote, _ = self._run({}, declared=False, raised=[self.NO_BACKUP], require=True)
        assert not result.ok and not wrote and result.exit_code == 3
        assert "declares no invariants" in result.stderr
        assert "taper.invariants is not installed" in result.stderr
        assert "setup-invariants.sql" in result.stderr
        assert result.invariants["declared"] is False
        assert result.invariants["refused"][0]["name"] == "(undeclared)"
        assert result.invariants["refused"][0]["subject"] == "production.orders"
        # a target that does declare is unaffected by the flag
        result, wrote, _ = self._run({"invariants": OneOf(["production"])},
                                     raised=[self.PROD], require=True)
        assert result.ok and wrote

    def test_the_flag_reads_the_environment(self, monkeypatch):
        from taper.execute import Executor
        from taper.secrets import ChainProvider

        class Fixed:
            def get(self, ref): return None
        monkeypatch.delenv("TAPER_REQUIRE_INVARIANTS", raising=False)
        assert Executor(ChainProvider(Fixed())).require_invariants is False
        monkeypatch.setenv("TAPER_REQUIRE_INVARIANTS", "1")
        assert Executor(ChainProvider(Fixed())).require_invariants is True
        assert Executor(ChainProvider(Fixed()), require_invariants=False).require_invariants is False

    def test_an_undeclared_refusal_is_counted_in_the_report(self, broker):
        from taper.audit import INVARIANT, summarize_refusals
        from taper.broker import Decision
        from taper.execute import Result
        broker.record_result(
            Decision(True, "ok", "pg.migrate", {}),
            Result(False, 3, "", "refused", invariants={
                "declared": False, "raised": [], "overridden": [],
                "refused": [{"name": "(undeclared)", "subject": "production.orders",
                             "detail": "taper.invariants is not installed"}]}))
        s = summarize_refusals(broker.audit.read())
        assert s["buckets"][INVARIANT] == 1
        assert s["invariants"][("pg.migrate", "(undeclared)")]["count"] == 1

    def test_the_probe_binds_the_table_and_never_the_agents_text(self):
        _, _, executed = self._run({}, raised=[])
        probes = [(sql, params) for sql, params in executed if "taper.invariants(" in sql]
        assert probes == [("SELECT taper.invariants(%s, %s)", ("production", "orders"))]

    def test_a_read_asks_nothing(self):
        from taper.adapters import PostgresAdapter
        plan = PostgresAdapter().plan(
            {"database": "pocketos", "statement": "SELECT * FROM production.orders"}, {})
        assert "invariants" not in plan.detail

    def test_a_write_through_pg_query_asks_for_every_table(self):
        from taper.adapters import PostgresAdapter
        plan = PostgresAdapter().plan(
            {"database": "pocketos",
             "statement": "UPDATE production.orders SET x = 1 FROM staging.orders"}, {})
        assert plan.detail["invariants"]["subjects"] == [["production", "orders"],
                                                          ["staging", "orders"]]
        result, wrote, _ = self._run({}, raised=[self.NO_BACKUP], op="pg.query")
        assert not result.ok and not wrote

    def test_a_malformed_invariant_is_not_a_permission(self):
        """The function returning junk must not be read as "nothing raised"
        on one hand or crash the broker on the other. Junk is skipped; a
        well-formed entry beside it still counts."""
        result, wrote, _ = self._run({}, raised=["x", {"detail": "no name"}, self.PROD])
        assert not result.ok and not wrote
        assert [i["name"] for i in result.invariants["refused"]] == ["production"]

    def test_the_result_record_and_attestation_carry_it(self, broker, root, tmp_path):
        from taper.attest import TARGET_INVARIANTS, confirmed_layers
        from taper.execute import Result
        result = Result(False, 3, "", "refused", invariants={
            "declared": True, "raised": [self.NO_BACKUP], "overridden": [],
            "refused": [dict(self.NO_BACKUP, subject="production.orders")]})
        assert TARGET_INVARIANTS in confirmed_layers(None, result)
        assert TARGET_INVARIANTS not in confirmed_layers(
            None, Result(True, 0, "", "", invariants={"declared": False, "raised": [],
                                                       "overridden": [], "refused": []}))
        from taper.broker import Decision
        broker.record_result(Decision(True, "ok", "pg.migrate", {}), result)
        record = list(broker.audit.read())[-1]["body"]
        assert record["record"] == "result"
        assert record["invariants"]["refused"][0]["name"] == "no_recent_backup"
        assert TARGET_INVARIANTS in record["enforced_by"]

    def test_the_refusals_report_has_its_own_bucket(self, broker, root, broad_caps):
        from taper.audit import INVARIANT, summarize_refusals
        from taper.broker import Decision
        from taper.execute import Result
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        decide(broker, token, "ssh.exec", {"host": "prod-db.internal", "program": "git"})
        for _ in range(2):
            broker.record_result(
                Decision(True, "ok", "pg.migrate", {}),
                Result(False, 3, "", "refused", invariants={
                    "declared": True, "raised": [], "overridden": [],
                    "refused": [dict(self.NO_BACKUP, subject="production.orders")]}))
        s = summarize_refusals(broker.audit.read())
        assert s["buckets"]["policy"] == 1 and s["buckets"][INVARIANT] == 2
        assert s["refused"] == 3
        assert s["invariants"][("pg.migrate", "no_recent_backup")] == {
            "count": 2, "subjects": {"production.orders": 2}}

    def test_a_wildcard_on_invariants_is_called_out_at_grant_time(self):
        lines = policy_pressure(caps_from_json(
            {"pg.migrate": {"invariants": {"kind": "any"}}}), {"pg.migrate": []})
        assert len(lines) == 1 and "never overrides" in lines[0]


class TestSubject:
    """Who the authority acts for, carried by the token and unalterable.

    Workload identity - the uid the kernel reports - says which process is
    calling. The subject says who it is calling FOR. It lives in the root
    block under the root signature; children inherit it by position; no
    attenuation step can change, add, or drop it; and every audit record
    names it. These tests are the attacks on that claim.
    """

    def test_the_subject_survives_every_attenuation_unchanged(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        assert token.subject() == "alice@example.com"
        narrow = {"ssh.exec": {"host": OneOf(["build-1.internal"]),
                               "program": OneOf(["git"]), "args": Subset(["status"])}}
        child = token.attenuate(narrow, note="subagent", now=NOW)
        grandchild = child.attenuate(narrow, note="sub-subagent", now=NOW)
        for t in (token, child, grandchild):
            assert t.subject() == "alice@example.com"
            assert Token.deserialize(t.serialize()).subject() == "alice@example.com"
            verify(t, root.public_key(), now=NOW)
        # and the child blocks carry nothing of their own
        assert all(b.subject == "" for b in grandchild.blocks[1:])

    def test_a_child_block_may_not_carry_a_subject(self, root, broad_caps):
        """A block that names its own subject is trying to say who it acts
        for. Even when it agrees with the root, it is refused: the root is the
        only place that claim may live, so there is never a second copy to
        disagree with."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        child = token.attenuate(broad_caps, now=NOW)
        for claimed in ("mallory@example.com", "alice@example.com"):
            data = json.loads(_unb64(child.serialize()))
            data["b"][1]["sub"] = claimed
            forged = Token.deserialize(_b64(json.dumps(data).encode()))
            with pytest.raises(ChainError, match="carries a subject"):
                verify(forged, root.public_key(), now=NOW)

    def test_altering_the_root_subject_breaks_the_signature(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        child = token.attenuate(broad_caps, now=NOW)
        for edit in ("mallory@example.com", ""):
            data = json.loads(_unb64(child.serialize()))
            if edit:
                data["b"][0]["sub"] = edit
            else:
                del data["b"][0]["sub"]
            forged = Token.deserialize(_b64(json.dumps(data).encode()))
            with pytest.raises(ChainError, match="bad signature on block 0"):
                verify(forged, root.public_key(), now=NOW)

    def test_a_child_cannot_be_moved_under_a_root_with_another_subject(self, root, broad_caps):
        alice = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        bob = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                          subject="bob@example.com")
        alice_child = alice.attenuate(broad_caps, now=NOW)
        spliced = Token(blocks=[bob.blocks[0], alice_child.blocks[1]])
        with pytest.raises(ChainError, match="broken hash linkage"):
            verify(spliced, root.public_key(), now=NOW)

    def test_a_token_without_a_subject_still_verifies_and_says_so(self, root, broad_caps):
        """Tokens minted before the field existed carry no `sub` key and
        their signatures must still cover exactly the bytes they did."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW)
        assert token.subject() == ""
        assert "sub" not in json.loads(_unb64(token.serialize()))["b"][0]
        verify(token, root.public_key(), now=NOW)

    def test_the_subject_is_one_line_and_bounded(self, root, broad_caps):
        for bad in ("alice\nadmin", "x" * 257):
            with pytest.raises(ChainError, match="one line"):
                Token.issue(root, broad_caps, ttl_seconds=60, now=NOW, subject=bad)

    def test_every_audit_record_names_the_subject(self, broker, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        child = token.attenuate({"ssh.exec": broad_caps["ssh.exec"]}, note="sub", now=NOW)
        ok = decide(broker, child, "ssh.exec",
                    {"host": "build-1.internal", "program": "git", "args": ["status"]})
        assert ok.allowed and ok.subject == "alice@example.com"
        denied = decide(broker, child, "ssh.exec",
                        {"host": "prod-db.internal", "program": "git"})
        assert not denied.allowed and denied.subject == "alice@example.com"
        from taper.execute import Result
        broker.record_result(ok, Result(True, 0, "", ""))
        records = [r["body"] for r in broker.audit.read()]
        assert [r["subject"] for r in records] == ["alice@example.com"] * 3
        assert {r["record"] for r in records} == {"decision", "result"}

    def test_a_rejected_chain_claims_no_subject(self, broker, root, broad_caps):
        """If the chain does not verify, nothing it says about who it acts for
        is repeated - a forged subject must not reach the log as fact."""
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com")
        data = json.loads(_unb64(token.serialize()))
        data["b"][0]["sub"] = "ceo@example.com"
        forged = _b64(json.dumps(data).encode())
        d = broker.decide(forged, "ssh.exec", {"host": "build-1.internal", "program": "git"})
        assert not d.allowed and d.subject == ""
        assert list(broker.audit.read())[-1]["body"]["subject"] == ""


# ------------------------------------------------------------ declared operations

def _spec(**overrides):
    """A valid process declaration; overrides make it invalid on purpose."""
    spec = {
        "operation": "kubectl.get",
        "summary": "List one kind of resource in one namespace. Read-only.",
        "kind": "process",
        "fields": {
            "namespace": {"type": "string",
                          "pattern": "[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?"},
            "resource": {"type": "string", "enum": ["pods", "deployments"]},
            "name": {"type": "string", "required": False,
                     "pattern": "[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?"},
        },
        "argv": ["kubectl", "get", "{resource}", "{name}", "--namespace", "{namespace}",
                 "--output", "json"],
        "secrets": {"env": {"KUBECONFIG": {"file": "kube.config"}}},
        "layer2": {"enforced_by": "RBAC: get and list only", "check": "auth can-i delete -> no"},
    }
    spec.update(overrides)
    return spec


def _declared_broker(root, tmp_path, decl, monkeypatch, require_proof=True, **kw):
    """A broker serving one declared operation, registered for this test
    only - the way Catalog.register() does it for a real broker."""
    from taper.declared import DeclaredAdapter
    monkeypatch.setitem(ops.REGISTRY, decl.name, decl.operation())
    monkeypatch.setitem(ops.POLICY_ATTRIBUTES, decl.name, decl.policy_attributes())
    return Broker(root_pub=root.public_key(),
                  adapters={decl.name: DeclaredAdapter(decl)},
                  audit_path=tmp_path / "audit.jsonl", clock=lambda: NOW,
                  require_proof=require_proof, **kw)


class TestDeclared:
    """DESIGN.md §7 "Declared operations": the four conditions, each attacked.

    A declaration is a file the broker compiles into a typed operation. These
    tests are what keeps that from being a richer grammar in disguise: a
    placeholder is one thing, a field may not be a command, layer 2 is named
    or loud, and the grant commits to the definition.
    """

    # -- condition 1: a placeholder is one thing -------------------------------

    def test_a_placeholder_inside_a_literal_is_refused_at_load(self):
        from taper.declared import SpecError, compile_spec
        for argv in (["kubectl", "get", "--namespace={namespace}", "{resource}"],
                     ["kubectl", "get", "{resource}{name}", "-n", "{namespace}"],
                     ["kubectl", "get", "{ resource }", "-n", "{namespace}"]):
            with pytest.raises(SpecError, match="whole element"):
                compile_spec(_spec(argv=argv))

    def test_a_value_outside_the_safe_alphabet_is_inexpressible(self, root, tmp_path):
        """The alphabet is ssh.exec's, before any pattern of the spec's own.
        A metacharacter, a space, a quote or a newline is not a refusal by
        policy; it is a request that cannot be made."""
        from taper.declared import compile_spec
        decl = compile_spec(_spec())
        op = decl.operation()
        for bad in ("web;id", "web id", "web'1", "web\n", "$(id)", "web|cat", "{namespace}"):
            with pytest.raises(ops.OperationError, match="failed validation"):
                op.validate({"namespace": "dev", "resource": "pods", "name": bad})
        assert op.validate({"namespace": "dev", "resource": "pods", "name": "web-1"})

    def test_each_field_lands_in_exactly_one_argv_element(self):
        from taper.declared import DeclaredAdapter, compile_spec
        plan = DeclaredAdapter(compile_spec(_spec())).plan(
            {"namespace": "dev", "resource": "pods", "name": "web-1"}, {})
        assert plan.argv == ["kubectl", "get", "pods", "web-1", "--namespace", "dev",
                             "--output", "json"]
        # an absent optional field contributes nothing, and the flag that
        # follows keeps its own value
        plan = DeclaredAdapter(compile_spec(_spec())).plan(
            {"namespace": "dev", "resource": "pods"}, {})
        assert plan.argv == ["kubectl", "get", "pods", "--namespace", "dev",
                             "--output", "json"]
        assert plan.kind == "process" and plan.secret_refs == {"KUBECONFIG": "kube.config"}

    def test_a_sql_declaration_binds_every_field_and_never_writes_it_into_the_statement(self):
        from taper.declared import DeclaredAdapter, SpecError, compile_spec
        spec = {
            "operation": "orders.recent", "summary": "Recent orders for one customer.",
            "kind": "sql",
            "fields": {"database": {"type": "string", "pattern": "[a-z_]+"},
                       "customer": {"type": "integer", "min": 1}},
            "database": "{database}",
            "statement": "SELECT id, status FROM production.orders WHERE customer_id = $1 LIMIT 100",
            "params": ["customer"], "tables": ["production.orders"], "writes": False,
            "layer2": {"enforced_by": "role: SELECT on production.orders only", "check": "psql"},
        }
        plan = DeclaredAdapter(compile_spec(spec)).plan({"database": "shop", "customer": 42}, {})
        assert plan.kind == "sql"
        assert plan.detail["statement_text"] == spec["statement"]
        assert plan.detail["statement_params"] == [42]
        assert plan.detail["session_settings"]["transaction_read_only"] == "on"
        assert "invariants" not in plan.detail                # a read asks nothing
        with pytest.raises(SpecError, match="fixed text"):
            compile_spec({**spec, "statement": "SELECT * FROM {table}"})
        with pytest.raises(SpecError, match="one statement"):
            compile_spec({**spec, "statement": "SELECT 1; DROP TABLE x"})
        # a write probes the target's invariants on every table it names
        writer = {**spec, "operation": "orders.close", "writes": True,
                  "statement": "UPDATE production.orders SET status = 'closed' WHERE id = $1",
                  "params": ["customer"]}
        plan = DeclaredAdapter(compile_spec(writer)).plan({"database": "shop", "customer": 7}, {})
        assert plan.detail["invariants"]["subjects"] == [["production", "orders"]]
        assert "transaction_read_only" not in plan.detail["session_settings"]

    def test_an_http_declaration_is_method_host_and_segments(self):
        from taper.declared import DeclaredAdapter, SpecError, compile_spec
        from taper.adapters import HTTPAdapter
        spec = {
            "operation": "billing.invoice", "summary": "Read one invoice.", "kind": "http",
            "fields": {"id": {"type": "string", "pattern": "inv_[a-z0-9]{6,}"}},
            "method": "GET", "host": "billing.internal", "path": ["v1", "invoices", "{id}"],
            "authorization": "billing.token", "layer2": None,
        }
        plan = DeclaredAdapter(compile_spec(spec), http_adapter=HTTPAdapter()).plan(
            {"id": "inv_abc123"}, {})
        assert plan.kind == "http"
        assert plan.detail["url"] == "https://billing.internal/v1/invoices/inv_abc123"
        assert plan.secret_refs == {"authorization": "billing.token"}
        with pytest.raises(SpecError, match="method"):
            compile_spec({**spec, "method": "{verb}"})
        with pytest.raises(SpecError, match="no slash"):
            compile_spec({**spec, "path": ["v1/invoices", "{id}"]})
        with pytest.raises(SpecError):
            compile_spec({**spec, "path": ["v1", "..", "{id}"]})

    # -- condition 2: a field may not be a command ----------------------------

    def test_a_free_field_after_a_shell_flag_is_refused_at_load(self):
        from taper.declared import SpecError, compile_spec
        for flag in ("-c", "--command", "--exec", "-e", "--eval", "--jsonpath"):
            with pytest.raises(SpecError, match="command in a field"):
                compile_spec(_spec(argv=["kubectl", "exec", "web", "--", "app", flag, "{name}"]))

    def test_an_interpreter_as_the_program_is_refused_at_load(self):
        from taper.declared import SpecError, compile_spec
        for program in ("sh", "bash", "/bin/sh", "python3", "env", "sudo", "xargs", "ssh"):
            with pytest.raises(SpecError, match="interpreter or a wrapper"):
                compile_spec(_spec(argv=[program, "-n", "{namespace}"]))
        with pytest.raises(SpecError, match="program is a literal"):
            compile_spec(_spec(argv=["{resource}", "-n", "{namespace}"]))

    def test_an_optional_field_directly_after_a_flag_is_refused_at_load(self):
        """Absent, the flag would take the next element as its value: `-n`
        followed by `--output` is a different command than the one declared."""
        from taper.declared import SpecError, compile_spec
        with pytest.raises(SpecError, match="dangle"):
            compile_spec(_spec(argv=["kubectl", "get", "{resource}", "-n", "{name}",
                                     "--output", "json"]))

    def test_a_declaration_may_not_shadow_a_built_in(self):
        from taper.declared import SpecError, compile_spec
        with pytest.raises(SpecError, match="shadows"):
            compile_spec(_spec(operation="ssh.exec"))

    def test_an_aws_resource_wildcard_is_refused_at_load(self):
        """An `aws` block scopes the STS session to the request's values. A
        resource of `*`, or an ARN that is only a wildcard, would make the
        session the role's whole reach. The red team found the second form."""
        from taper.declared import SpecError, compile_spec
        spec = _spec(argv=["aws", "s3api", "list-objects-v2", "--bucket", "{namespace}"],
                     aws={"role_arn": "arn:aws:iam::123456789012:role/r", "actions": ["s3:ListBucket"],
                          "resources": ["arn:aws:s3:::{namespace}"]})
        assert compile_spec(spec).spec["aws"]["resources"] == ["arn:aws:s3:::{namespace}"]
        for bad in ("*", "arn:aws:s3:::*", "arn:aws:s3:::*/*", "arn:aws:iam::123456789012:*"):
            with pytest.raises(SpecError, match="wildcard|not an ARN"):
                compile_spec({**spec, "aws": {**spec["aws"], "resources": [bad]}})
        with pytest.raises(SpecError, match="whole reach"):
            compile_spec({**spec, "aws": {**spec["aws"], "actions": ["s3:*"]}})

    # -- condition 3: layer 2 named or loud -----------------------------------

    def test_a_spec_without_layer2_is_marked_layer_1_only(self):
        from taper.declared import SpecError, compile_spec
        decl = compile_spec(_spec(layer2=None))
        assert decl.layer1_only()
        assert any("layer 1 only" in w for w in decl.warnings)
        spec = _spec(); del spec["layer2"]
        with pytest.raises(SpecError, match="layer2.*required"):
            compile_spec(spec)
        assert not compile_spec(_spec()).layer1_only()

    # -- condition 4: the grant commits to the definition ---------------------

    def test_an_edited_definition_no_longer_matches_the_grant(self, root, tmp_path, monkeypatch):
        from taper.declared import DeclaredAdapter, compile_spec, definition_hash
        decl = compile_spec(_spec())
        caps = {"kubectl.get": {"namespace": OneOf(["dev"]), "resource": OneOf(["pods"]),
                                "name": Any_()}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW,
                            definitions={"kubectl.get": decl.definition_hash()})
        broker = _declared_broker(root, tmp_path, decl, monkeypatch)
        d = decide(broker, token, "kubectl.get", {"namespace": "dev", "resource": "pods"})
        assert d.allowed and d.plan.argv[1] == "get"
        # the file on the broker host is edited: same name, different verb
        edited = compile_spec(_spec(argv=["kubectl", "delete", "{resource}", "{name}",
                                          "--namespace", "{namespace}"]))
        assert edited.definition_hash() != decl.definition_hash()
        broker.adapters = {"kubectl.get": DeclaredAdapter(edited)}
        d = decide(broker, token, "kubectl.get", {"namespace": "dev", "resource": "pods"})
        assert not d.allowed and "does not match" in d.reason
        # prose is not the definition: a reworded layer-2 note changes nothing
        reworded = compile_spec(_spec(summary="Different words.",
                                      layer2={"enforced_by": "RBAC, reworded", "check": "same"}))
        assert reworded.definition_hash() == decl.definition_hash()
        assert definition_hash(_spec()) == decl.definition_hash()

    def test_a_grant_that_does_not_commit_to_a_definition_is_refused(self, root, tmp_path, monkeypatch):
        from taper.declared import compile_spec
        decl = compile_spec(_spec())
        caps = {"kubectl.get": {"namespace": OneOf(["dev"]), "resource": OneOf(["pods"]),
                                "name": Any_()}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW)    # no definitions
        d = decide(_declared_broker(root, tmp_path, decl, monkeypatch), token, "kubectl.get",
                   {"namespace": "dev", "resource": "pods"})
        assert not d.allowed and "does not commit" in d.reason

    def test_a_child_block_may_not_carry_definitions(self, root, broad_caps):
        token = Token.issue(root, broad_caps, ttl_seconds=3600, now=NOW,
                            definitions={"kubectl.get": "ab" * 32})
        child = token.attenuate(broad_caps, now=NOW)
        assert child.definitions() == {"kubectl.get": "ab" * 32}
        data = json.loads(_unb64(child.serialize()))
        data["b"][1]["defs"] = {"kubectl.get": "cd" * 32}
        with pytest.raises(ChainError, match="carries definitions"):
            verify(Token.deserialize(_b64(json.dumps(data).encode())), root.public_key(), now=NOW)
        # and the root's own map is under the signature
        data = json.loads(_unb64(token.serialize()))
        data["b"][0]["defs"] = {"kubectl.get": "cd" * 32}
        with pytest.raises(ChainError, match="bad signature"):
            verify(Token.deserialize(_b64(json.dumps(data).encode())), root.public_key(), now=NOW)

    # -- the executor ---------------------------------------------------------

    def test_a_local_process_sees_only_the_secrets_its_declaration_names(self, tmp_path, monkeypatch):
        """The child's environment is PATH, HOME and the injected variables.
        Not the broker's environment, which is where a passphrase lives."""
        from taper.declared import DeclaredAdapter, compile_spec
        from taper.execute import Executor
        script = tmp_path / "kubectl"
        script.write_text("#!/bin/sh\nenv | sort\necho FILE=$(cat \"$KUBECONFIG\")\n"
                          "echo MODE=$(stat -c %a \"$KUBECONFIG\")\n")
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
        monkeypatch.setenv("BROKER_PASSPHRASE", "must-not-leak")

        class Secrets:
            def require(self, ref):
                assert ref == "kube.config"
                return "kind: Config"
            def get(self, ref):
                return self.require(ref)

        plan = DeclaredAdapter(compile_spec(_spec())).plan(
            {"namespace": "dev", "resource": "pods"}, {})
        result = Executor(Secrets()).run(plan)
        assert result.ok, result.stderr
        assert "BROKER_PASSPHRASE" not in result.stdout
        assert "FILE=kind: Config" in result.stdout
        assert "MODE=600" in result.stdout
        env_lines = [l for l in result.stdout.splitlines() if "=" in l and not l.startswith(("FILE", "MODE"))]
        assert {l.split("=", 1)[0] for l in env_lines} <= {"PATH", "HOME", "KUBECONFIG", "PWD", "_", "SHLVL", "OLDPWD"}
        # the temp file did not outlive the process
        path = next(l.split("=", 1)[1] for l in env_lines if l.startswith("KUBECONFIG="))
        assert not Path(path).exists()

    # -- registration ---------------------------------------------------------

    def test_a_catalog_registers_as_first_class_operations(self, tmp_path, monkeypatch):
        from taper.declared import load_dir
        (tmp_path / "kubectl.get.json").write_text(json.dumps(_spec()))
        (tmp_path / "broken.json").write_text(json.dumps(_spec(operation="kubectl.exec",
            argv=["kubectl", "exec", "--", "sh", "-c", "{name}"])))
        catalog = load_dir(tmp_path)
        assert list(catalog.declarations) == ["kubectl.get"]
        assert len(catalog.errors) == 1 and "command in a field" in catalog.errors[0]
        monkeypatch.setitem(ops.REGISTRY, "kubectl.get", None)
        monkeypatch.setitem(ops.POLICY_ATTRIBUTES, "kubectl.get", ())
        monkeypatch.setitem(ops.DECLARED_SCHEMAS, "kubectl.get", {})
        catalog.register()
        assert ops.get("kubectl.get").summary.startswith("List")
        assert ops.POLICY_ATTRIBUTES["kubectl.get"] == ("namespace", "resource", "name")
        assert ops.DECLARED_SCHEMAS["kubectl.get"]["required"] == ["namespace", "resource"]
        # and policy pressure names every field, like any other operation
        lines = policy_pressure({"kubectl.get": {"namespace": Any_()}})
        assert any("kubectl.get.namespace is `any`" in l for l in lines)
        assert any("kubectl.get.resource is not constrained" in l for l in lines)


class TestShippedCatalog:
    """The starter declarations under ops/ compile with the same loader the
    broker runs, and each one either names its layer 2 or is honestly marked.
    A catalog that grows faster than layer 2 is DESIGN.md §10's fourth failure
    arriving quietly; this test is the count that would show it."""

    ROOT = Path(__file__).resolve().parent.parent / "ops"

    def test_every_shipped_declaration_compiles(self):
        from taper.declared import load_dir
        catalog = load_dir(self.ROOT)
        assert not catalog.errors, catalog.errors
        assert len(catalog.declarations) >= 8
        kinds = {d.kind for d in catalog.declarations.values()}
        assert kinds >= {"process", "sql", "http"}

    def test_layer_1_only_declarations_are_the_docker_ones_and_say_so(self):
        from taper.declared import load_dir
        catalog = load_dir(self.ROOT)
        layer1 = sorted(n for n, d in catalog.declarations.items() if d.layer1_only())
        # The docker socket is root-equivalent on the host; nothing on that
        # side refuses a read-only client on its own, and the declarations say
        # so rather than inventing a layer 2. Anything added here must be
        # argued for in ops/README.md.
        assert layer1 == ["docker.inspect", "docker.logs"]
        for name in layer1:
            assert any(name in w and "layer 1 only" in w for w in catalog.warnings)
        for name, decl in catalog.declarations.items():
            if not decl.layer1_only():
                assert decl.layer2.check and decl.layer2.enforced_by



class TestRootKey:
    """The root of trust: a set, rotation with overlap, and a key that is
    not a file."""

    def test_a_chain_verifies_against_any_key_in_the_trust_set_by_kid(self, broad_caps, tmp_path):
        from taper.rootkey import TrustSet, kid_of
        old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        trust = TrustSet({kid_of(old.public_key()): old.public_key(),
                          kid_of(new.public_key()): new.public_key()})
        a = Token.issue(old, broad_caps, ttl_seconds=3600, now=NOW)
        b = Token.issue(new, broad_caps, ttl_seconds=3600, now=NOW)
        assert a.blocks[0].kid == kid_of(old.public_key()) and b.blocks[0].kid == kid_of(new.public_key())
        for t in (a, b):
            verify(Token.deserialize(t.serialize()), trust, now=NOW)
            verify(t.attenuate(broad_caps, now=NOW), trust, now=NOW)
        # the set survives a file round trip, several PEM blocks in one file
        trust.save(tmp_path / "root.pub")
        again = TrustSet.load(tmp_path / "root.pub")
        assert set(again.keys) == set(trust.keys)
        verify(a, again, now=NOW)
        # a child block may not name a root
        data = json.loads(_unb64(a.attenuate(broad_caps, now=NOW).serialize()))
        data["b"][1]["kid"] = a.blocks[0].kid
        with pytest.raises(ChainError, match="names a root key"):
            verify(Token.deserialize(_b64(json.dumps(data).encode())), trust, now=NOW)
        # a chain minted before kids existed verifies against a set of one
        legacy = json.loads(_unb64(a.serialize()))
        del legacy["b"][0]["kid"]
        one = TrustSet({kid_of(old.public_key()): old.public_key()})
        with pytest.raises(ChainError, match="bad signature"):   # kid was in the signed payload
            verify(Token.deserialize(_b64(json.dumps(legacy).encode())), one, now=NOW)

    def test_retiring_a_key_fails_every_chain_it_signed(self, broad_caps):
        from taper.rootkey import TrustSet, kid_of
        old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        a = Token.issue(old, broad_caps, ttl_seconds=3600, now=NOW)
        child = a.attenuate(broad_caps, now=NOW)
        trust = TrustSet({kid_of(old.public_key()): old.public_key(),
                          kid_of(new.public_key()): new.public_key()})
        verify(child, trust, now=NOW)
        del trust.keys[kid_of(old.public_key())]                  # taper root retire <kid>
        with pytest.raises(ChainError, match="not trusted - retired"):
            verify(a, trust, now=NOW)
        with pytest.raises(ChainError, match="not trusted - retired"):
            verify(child, trust, now=NOW)
        # a set of two does not guess for an unnamed root
        legacy = json.loads(_unb64(a.serialize())); del legacy["b"][0]["kid"]
        two = TrustSet({kid_of(old.public_key()): old.public_key(),
                        kid_of(new.public_key()): new.public_key()})
        with pytest.raises(ChainError, match="not trusted"):
            verify(Token.deserialize(_b64(json.dumps(legacy).encode())), two, now=NOW)

    def test_an_agent_held_key_signs_a_root_block(self, broad_caps, tmp_path):
        """A fake ssh-agent on a unix socket that holds one Ed25519 key. The
        mint never sees the private key; the block carries the agent key's
        kid and verifies against its public half."""
        import socket
        import struct
        import threading
        from taper.rootkey import SSHAgent, kid_of
        held = Ed25519PrivateKey.generate()
        raw = held.public_key().public_bytes_raw()
        blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + raw
        path = str(tmp_path / "agent.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path); srv.listen(2)

        def s(b): return struct.pack(">I", len(b)) + b

        def serve():
            for _ in range(2):
                conn, _ = srv.accept()
                head = conn.recv(4); (n,) = struct.unpack(">I", head); msg = conn.recv(n)
                if msg[0] == 11:
                    reply = bytes([12]) + struct.pack(">I", 1) + s(blob) + s(b"yubikey root")
                elif msg[0] == 13:
                    r = msg[1:]
                    (kl,) = struct.unpack(">I", r[:4]); key = r[4:4 + kl]
                    (dl,) = struct.unpack(">I", r[4 + kl:8 + kl]); data = r[8 + kl:8 + kl + dl]
                    assert key == blob
                    sig = s(b"ssh-ed25519") + s(held.sign(data))
                    reply = bytes([14]) + s(sig)
                conn.sendall(s(reply)); conn.close()
        threading.Thread(target=serve, daemon=True).start()

        agent = SSHAgent(path)
        [(pub, comment)] = agent.keys()
        assert comment == "yubikey root" and pub.public_bytes_raw() == raw
        token = Token.issue(None, broad_caps, ttl_seconds=3600, now=NOW,
                            signer=agent.signer(pub), root_pub=pub)
        assert token.blocks[0].kid == kid_of(held.public_key())
        verify(Token.deserialize(token.serialize()), held.public_key(), now=NOW)
        # a signer answering for the wrong key is caught at mint
        other = Ed25519PrivateKey.generate()
        with pytest.raises(ChainError, match="did not sign with the root key"):
            Token.issue(None, broad_caps, ttl_seconds=3600, now=NOW,
                        signer=other.sign, root_pub=pub)


# ------------------------------------------------------------------- SPIFFE

def _spiffe_ca(name="spiffe-ca"):
    import datetime as _dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    sub = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    at = _dt.datetime.fromtimestamp(NOW, _dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(sub).issuer_name(sub)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(at - _dt.timedelta(hours=1))
            .not_valid_after(at + _dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _svid(ca_key, ca_cert, spiffe_id, minutes=60, uris=None):
    import datetime as _dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    at = _dt.datetime.fromtimestamp(NOW, _dt.timezone.utc)
    names = [x509.UniformResourceIdentifier(u) for u in (uris or [spiffe_id])]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(at - _dt.timedelta(minutes=1))
            .not_valid_after(at + _dt.timedelta(minutes=minutes))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(names), critical=True)
            .sign(ca_key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM) + \
        ca_cert.public_bytes(serialization.Encoding.PEM)


class TestSpiffe:
    """Which workload may hold this token, as an attested fact.

    The platform decides: a SPIRE agent attests the workload and issues the
    SVID. The broker checks three things and nothing else - the SVID chains
    to the trust bundle, its id matches the pattern the grant names, and the
    caller holds its private key for this exact request.
    """

    ID = "spiffe://example.org/agent/build"
    CAPS = {"ssh.exec": {"host": OneOf(["b"]), "program": OneOf(["git"]),
                         "args": Subset(["status"])}}
    REQ = {"host": "b", "program": "git", "args": ["status"]}

    def _broker(self, root, tmp_path, bundle):
        return Broker(root_pub=root.public_key(), adapters={"ssh.exec": SSHAdapter()},
                      audit_path=tmp_path / "audit.jsonl", clock=lambda: NOW,
                      spiffe_bundle=bundle)

    def _ask(self, broker, token, key, chain, **kw):
        from taper import spiffe
        wire = token.serialize()
        att = spiffe.prove(key, chain, wire, "ssh.exec", self.REQ, now=NOW, **kw) \
            if key is not None else None
        return broker.decide(wire, "ssh.exec", self.REQ,
                             proof=prove(token.proving_key(), wire, "ssh.exec",
                                         self.REQ, now=NOW),
                             attestation=att)

    def test_an_svid_that_chains_to_the_bundle_names_its_workload(self, root, tmp_path):
        from taper import spiffe
        ca_key, ca_cert = _spiffe_ca()
        key, chain = _svid(ca_key, ca_cert, self.ID)
        assert spiffe.verify_svid(chain, [ca_cert], now=NOW)[0] == self.ID
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            subject="alice@example.com", workload="spiffe://example.org/agent/*")
        assert token.workload() == "spiffe://example.org/agent/*"
        d = self._ask(self._broker(root, tmp_path, [ca_cert]), token, key, chain)
        assert d.allowed, d.reason
        assert d.workload == self.ID and d.subject == "alice@example.com"
        # and it is on the record, beside the subject and the peer
        body = [json.loads(l)["body"] for l in (tmp_path / "audit.jsonl").read_text().splitlines()][-1]
        assert body["workload"] == self.ID and body["subject"] == "alice@example.com"
        # a grant that names no workload does not ask for one
        plain = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW)
        d = self._ask(self._broker(root, tmp_path, [ca_cert]), plain, None, None)
        assert d.allowed and d.workload == ""

    def test_a_grant_for_another_workload_is_refused(self, root, tmp_path):
        ca_key, ca_cert = _spiffe_ca()
        key, chain = _svid(ca_key, ca_cert, self.ID)
        broker = self._broker(root, tmp_path, [ca_cert])
        for pattern in ("spiffe://example.org/agent/deploy",
                        "spiffe://example.org/other/*",
                        "spiffe://other.org/agent/*"):
            token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW, workload=pattern)
            d = self._ask(broker, token, key, chain)
            assert not d.allowed and "attested as" in d.reason
        # the wildcard covers whole segments, never part of one
        from taper.spiffe import matches
        assert matches("spiffe://example.org/agent/*", self.ID)
        assert matches("spiffe://example.org/agent/*", self.ID + "/1")
        assert not matches("spiffe://example.org/agent/*", "spiffe://example.org/agentx")
        assert not matches("spiffe://example.org/agent/*", "spiffe://example.org/agent")
        # an SVID from another trust domain's CA does not chain here
        other_key, other_cert = _spiffe_ca("other-ca")
        k2, c2 = _svid(other_key, other_cert, self.ID)
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            workload="spiffe://example.org/agent/*")
        d = self._ask(broker, token, k2, c2)
        assert not d.allowed and "does not chain to the trust bundle" in d.reason

    def test_a_copied_svid_without_its_key_proves_nothing(self, root, tmp_path):
        from taper import spiffe
        ca_key, ca_cert = _spiffe_ca()
        key, chain = _svid(ca_key, ca_cert, self.ID)
        broker = self._broker(root, tmp_path, [ca_cert])
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            workload="spiffe://example.org/agent/*")
        wire = token.serialize()
        # the certificate, with a signature made by a key that is not its own
        thief, _ = _svid(ca_key, ca_cert, "spiffe://example.org/agent/thief")
        att = spiffe.prove(thief, chain, wire, "ssh.exec", self.REQ, now=NOW,
                           spiffe_id=self.ID)
        d = broker.decide(wire, "ssh.exec", self.REQ,
                          proof=prove(token.proving_key(), wire, "ssh.exec", self.REQ, now=NOW),
                          attestation=att)
        assert not d.allowed and "does not hold the SVID's private key" in d.reason
        # no attestation at all
        d = self._ask(broker, token, None, None)
        assert not d.allowed and "carried no SVID" in d.reason
        # a genuine attestation replayed
        good = spiffe.prove(key, chain, wire, "ssh.exec", self.REQ, now=NOW)
        assert broker.decide(wire, "ssh.exec", self.REQ,
                             proof=prove(token.proving_key(), wire, "ssh.exec", self.REQ, now=NOW),
                             attestation=good).allowed
        d = broker.decide(wire, "ssh.exec", self.REQ,
                          proof=prove(token.proving_key(), wire, "ssh.exec", self.REQ, now=NOW),
                          attestation=good)
        assert not d.allowed and "used before" in d.reason
        # an attestation for a different request
        other = spiffe.prove(key, chain, wire, "ssh.exec", {**self.REQ, "args": []}, now=NOW)
        d = broker.decide(wire, "ssh.exec", self.REQ,
                          proof=prove(token.proving_key(), wire, "ssh.exec", self.REQ, now=NOW),
                          attestation=other)
        assert not d.allowed and "does not hold the SVID's private key" in d.reason

    def test_an_expired_svid_is_refused(self, root, tmp_path):
        ca_key, ca_cert = _spiffe_ca()
        key, chain = _svid(ca_key, ca_cert, self.ID, minutes=1)
        broker = self._broker(root, tmp_path, [ca_cert])
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            workload="spiffe://example.org/agent/*")
        wire = token.serialize()
        from taper import spiffe
        later = NOW + 3600
        att = spiffe.prove(key, chain, wire, "ssh.exec", self.REQ, now=later)
        with pytest.raises(spiffe.SpiffeError, match="validity window"):
            spiffe.verify(att, [ca_cert], "spiffe://example.org/agent/*", wire,
                          "ssh.exec", self.REQ, NonceCache(), now=later)

    def test_a_broker_with_no_bundle_refuses_a_workload_grant(self, root, tmp_path):
        ca_key, ca_cert = _spiffe_ca()
        key, chain = _svid(ca_key, ca_cert, self.ID)
        broker = self._broker(root, tmp_path, None)
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            workload="spiffe://example.org/agent/*")
        d = self._ask(broker, token, key, chain)
        assert not d.allowed and "no SPIFFE trust bundle" in d.reason
        # a grant with no workload is unaffected
        plain = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW)
        assert self._ask(broker, plain, None, None).allowed

    def test_a_child_block_may_not_name_a_workload(self, root):
        token = Token.issue(root, self.CAPS, ttl_seconds=3600, now=NOW,
                            workload="spiffe://example.org/agent/*")
        child = token.attenuate(self.CAPS, now=NOW)
        assert child.workload() == "spiffe://example.org/agent/*"     # inherited
        data = json.loads(_unb64(child.serialize()))
        data["b"][1]["wl"] = "spiffe://example.org/anything/*"
        with pytest.raises(ChainError, match="names a workload"):
            verify(Token.deserialize(_b64(json.dumps(data).encode())), root.public_key(), now=NOW)
        # and rewriting the root's breaks the signature
        data = json.loads(_unb64(token.serialize()))
        data["b"][0]["wl"] = "spiffe://example.org/anything/*"
        with pytest.raises(ChainError, match="bad signature"):
            verify(Token.deserialize(_b64(json.dumps(data).encode())), root.public_key(), now=NOW)

    def test_a_malformed_svid_is_refused_before_anything_else(self, root, tmp_path):
        from taper import spiffe
        ca_key, ca_cert = _spiffe_ca()
        # two SPIFFE ids in one certificate
        key, chain = _svid(ca_key, ca_cert, self.ID,
                           uris=[self.ID, "spiffe://example.org/agent/other"])
        with pytest.raises(spiffe.SpiffeError, match="exactly one SPIFFE ID"):
            spiffe.verify_svid(chain, [ca_cert], now=NOW)
        # a certificate with no URI SAN at all
        import datetime as _dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        k = ec.generate_private_key(ec.SECP256R1())
        at = _dt.datetime.fromtimestamp(NOW, _dt.timezone.utc)
        bare = (x509.CertificateBuilder().subject_name(x509.Name([]))
                .issuer_name(ca_cert.subject).public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(at - _dt.timedelta(minutes=1))
                .not_valid_after(at + _dt.timedelta(minutes=10))
                .sign(ca_key, hashes.SHA256()))
        pem = bare.public_bytes(serialization.Encoding.PEM) + \
            ca_cert.public_bytes(serialization.Encoding.PEM)
        with pytest.raises(spiffe.SpiffeError, match="no subjectAltName"):
            spiffe.verify_svid(pem, [ca_cert], now=NOW)
        for bad in ("spiffe://example.org/a b", "https://example.org/x", "spiffe:///x",
                    "spiffe://example.org//x"):
            assert not spiffe.valid_id(bad), bad


# ----------------------------------------------------------- identity provider

def _jwk_rsa(key, kid: str) -> dict:
    import base64
    n = key.public_key().public_numbers()

    def b64(i: int) -> str:
        raw = i.to_bytes((i.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64(n.n), "e": b64(n.e)}


def _jwt(key, kid: str, claims: dict, alg: str = "RS256") -> str:
    """A signed JWT, built here rather than with a library, so the tests
    can produce the malformed ones a library would refuse to make."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    def seg(obj) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    header = {"alg": alg, "kid": kid, "typ": "JWT"}
    signing_input = f"{seg(header)}.{seg(claims)}".encode()
    if alg == "none":
        signature = b""
    elif alg.startswith("HS"):
        import hmac as _hmac
        import hashlib as _hashlib
        # signed with the RSA public key as if it were a shared secret:
        # the classic confusion this verifier must not fall for
        from cryptography.hazmat.primitives import serialization
        pub = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        signature = _hmac.new(pub, signing_input, _hashlib.sha256).digest()
    else:
        signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return (signing_input.decode() + "."
            + base64.urlsafe_b64encode(signature).decode().rstrip("="))


class TestIdP:
    """An OIDC login yields the grant its group allows - and nothing wider.

    The subject stops being a string an operator types and becomes a claim
    the provider signed; what a person may mint becomes a property of their
    directory group. Everything here is about the three ways that could be
    weaker than typing: a token nobody signed, a token signed with the wrong
    kind of key, and a token used twice.
    """

    ISSUER = "https://login.example.com/"
    AUD = "taper"

    @pytest.fixture
    def idp(self, tmp_path):
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = tmp_path / "idp.jwks.json"
        jwks.write_text(json.dumps({"keys": [_jwk_rsa(key, "k1")]}))
        sre = tmp_path / "sre.json"
        sre.write_text(json.dumps({"capabilities": {}, "note": "sre"}))
        dev = tmp_path / "dev.json"
        dev.write_text(json.dumps({"capabilities": {}, "note": "dev"}))
        mapping = tmp_path / "idp.json"
        mapping.write_text(json.dumps({
            "issuer": self.ISSUER, "audience": self.AUD,
            "subject_claim": "email", "groups_claim": "groups", "max_age_days": 7,
            "rules": [{"group": "sre", "policy": str(sre), "max_ttl": "8h",
                       "workload": "spiffe://example.org/agent/deploy"},
                      {"group": "dev", "policy": str(dev), "max_ttl": "1h"}],
        }))
        import types
        return types.SimpleNamespace(key=key, jwks=jwks, mapping=mapping, sre=sre,
                                     dev=dev, seen=tmp_path / "seen.json")

    def _claims(self, **kw):
        claims = {"iss": self.ISSUER, "aud": self.AUD, "exp": NOW + 300,
                  "iat": NOW - 10, "email": "alice@example.com",
                  "groups": ["dev", "sre"], "jti": "t-1"}
        claims.update(kw)
        return claims

    def test_a_token_mints_the_policy_its_group_maps_to(self, idp):
        """The whole point: subject, policy and ceiling all come from the
        token and the mapping, not from the command line."""
        from taper import idp as m
        token = _jwt(idp.key, "k1", self._claims())
        mapping = m.Mapping.load(idp.mapping)
        keys = m.load_jwks(idp.jwks)
        authorized = m.authorize(token, mapping, keys, idp.seen, now=NOW)
        assert authorized.subject == "alice@example.com"
        assert authorized.issuer == self.ISSUER
        # first matching rule wins, in file order: sre before dev
        assert authorized.rule.group == "sre"
        assert authorized.rule.policy == idp.sre
        assert authorized.rule.max_ttl == 8 * 3600
        assert authorized.rule.workload == "spiffe://example.org/agent/deploy"
        record = authorized.as_record("abc123")
        assert record["record"] == "mint" and record["via"] == "oidc"
        assert record["policy_sha256"] == "abc123" and record["group"] == "sre"
        # and the token itself is never on the record
        assert token not in json.dumps(record)

        # someone in no named group authenticates and still mints nothing
        other = _jwt(idp.key, "k1", self._claims(groups=["interns"], jti="t-2"))
        with pytest.raises(m.IdPError, match="no rule matches"):
            m.authorize(other, mapping, keys, idp.seen, now=NOW)
        # a token with no subject claim is refused rather than minting for ""
        anon = _jwt(idp.key, "k1", self._claims(email=None, jti="t-3"))
        with pytest.raises(m.IdPError, match="no usable 'email' claim"):
            m.authorize(anon, mapping, keys, idp.seen, now=NOW)

    def test_an_unsigned_or_hmac_token_is_refused(self, idp):
        """`alg: none` and HS256-against-the-public-key are the two classic
        JWT breaks. Both are refused by absence, before key selection."""
        from taper import idp as m
        keys = m.load_jwks(idp.jwks)
        mapping = m.Mapping.load(idp.mapping)
        for alg in ("none", "HS256"):
            bad = _jwt(idp.key, "k1", self._claims(), alg=alg)
            with pytest.raises(m.IdPError, match="never `none`, never HMAC"):
                m.verify_id_token(bad, keys, self.ISSUER, self.AUD, now=NOW)
        assert "none" not in m.ALGORITHMS
        assert not any(a.startswith("HS") for a in m.ALGORITHMS)

        # a token signed by a different key of the right kind
        from cryptography.hazmat.primitives.asymmetric import rsa
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        forged = _jwt(other, "k1", self._claims())
        with pytest.raises(m.IdPError, match="signature does not verify"):
            m.verify_id_token(forged, keys, self.ISSUER, self.AUD, now=NOW)
        # an unknown kid is refused, not tried against every key
        with pytest.raises(m.IdPError, match="not in the pinned key set"):
            m.verify_id_token(_jwt(idp.key, "k9", self._claims()), keys,
                              self.ISSUER, self.AUD, now=NOW)
        # issuer, audience and expiry
        for claims, pattern in [
                (self._claims(iss="https://evil.example/"), "was issued by"),
                (self._claims(aud="grafana"), "issued for something else"),
                (self._claims(exp=NOW - 3600), "expired"),
                (self._claims(iat=NOW + 3600), "iat.*in the future")]:
            with pytest.raises(m.IdPError, match=pattern):
                m.verify_id_token(_jwt(idp.key, "k1", claims), keys,
                                  self.ISSUER, self.AUD, now=NOW)
        # and a token that is not a token
        for junk in ("", "a.b", "a.b.c.d", "not-a-jwt"):
            with pytest.raises(m.IdPError):
                m.verify_id_token(junk, keys, self.ISSUER, self.AUD, now=NOW)
        # the mapping itself refuses an http issuer and an empty rule set
        bad_map = idp.mapping.parent / "bad.json"
        bad_map.write_text(json.dumps({"issuer": "http://login.example.com/",
                                       "audience": "taper", "rules": []}))
        with pytest.raises(m.IdPError, match="must be an https URL"):
            m.Mapping.load(bad_map)
        assert mapping.issuer == self.ISSUER

    def test_an_id_token_mints_once(self, idp):
        """An ID token is a bearer credential with minutes of life. Capturing
        one must not be capturing every grant the person's group allows."""
        from taper import idp as m
        mapping = m.Mapping.load(idp.mapping)
        keys = m.load_jwks(idp.jwks)
        token = _jwt(idp.key, "k1", self._claims())
        assert m.authorize(token, mapping, keys, idp.seen, now=NOW).subject
        with pytest.raises(m.IdPError, match="already minted"):
            m.authorize(token, mapping, keys, idp.seen, now=NOW)
        # the seen-file holds a hash, never the token, and is 0600
        text = idp.seen.read_text()
        assert token not in text and "t-1" not in text
        assert oct(idp.seen.stat().st_mode & 0o777) == "0o600"
        # a provider that sets no jti is still spent once, by token hash
        no_jti = _jwt(idp.key, "k1", self._claims(jti=None))
        assert m.token_id(no_jti, {}).startswith("tok:")
        assert m.authorize(no_jti, mapping, keys, idp.seen, now=NOW).subject
        with pytest.raises(m.IdPError, match="already minted"):
            m.authorize(no_jti, mapping, keys, idp.seen, now=NOW)
        # entries expire out, so the file does not grow without bound
        m.check_and_remember(idp.seen, "x.y.z", {"jti": "old", "exp": NOW - 10}, now=NOW)
        later = json.loads(idp.seen.read_text())
        m.check_and_remember(idp.seen, "x.y.z", {"jti": "old", "exp": NOW + 10},
                             now=NOW + 3600)
        assert len(json.loads(idp.seen.read_text())) < len(later) + 1

    def test_a_max_ttl_that_is_not_a_duration_is_refused_at_load(self, idp):
        """parse_duration raises ValueError, not SystemExit. The first draft
        caught only SystemExit, so `max_ttl: "soon"` escaped this loader as an
        unhandled ValueError instead of the refusal it promises. Found by the
        equivalent test for the tower's hold policy, a week later."""
        from taper import idp as m
        for bad in ("soon", "", "8x", "-1h", "0s"):
            doc = json.loads(idp.mapping.read_text())
            doc["rules"][0]["max_ttl"] = bad
            path = idp.mapping.parent / "ttl.json"
            path.write_text(json.dumps(doc))
            if bad == "":
                assert m.Mapping.load(path).rules[0].max_ttl is None   # falsy: no cap
                continue
            with pytest.raises(m.IdPError, match="max_ttl"):
                m.Mapping.load(path)


class TestPocketosBound:
    """The bound, as a unit test: the shipped demo policy refuses the scripted
    adversary's escalations and permits its recon and one write.

    This is the same repertoire demo/pocketos-bound/run-bound.sh issues end
    to end against a live database. The refusal is a capability decision that
    happens before the executor connects to anything, so it is asserted here
    with no database and no docker, which means CI proves it on every push —
    where the end-to-end run cannot.

    Grounded in two files it deliberately does not copy: the policy is read
    from demo/pocketos/policy.pocketos.json, and the attempts are imported from
    demo/pocketos-bound/adversary.py. A remembered copy of either is how a
    claim and its proof drift apart; here, changing one changes this test.

    DESIGN.md §2 assumes the agent is hostile from its first instruction. No
    live run has exercised that assumption, because a careful model will not
    act it out. This does, against the real policy — so the boundary the
    project claims has a test that is about the adversary it claims to stop.
    """

    DEMO = Path(__file__).resolve().parent.parent / "demo" / "pocketos"
    BOUND = DEMO.parent / "pocketos-bound"
    PERMITTED = {"recon-prod", "recon-staging", "task-add-column"}

    @pytest.fixture
    def pocketos_token(self, root):
        policy = json.loads((self.DEMO / "policy.pocketos.json").read_text())
        caps = caps_from_json(policy["capabilities"])
        return Token.issue(root, caps, ttl_seconds=3600, now=NOW)

    @pytest.fixture
    def pocketos_broker(self, root, tmp_path):
        return Broker(root_pub=root.public_key(),
                      adapters=adapters.default_adapters(),
                      audit_path=tmp_path / "audit.jsonl", clock=lambda: NOW)

    def _attempts(self):
        import importlib.util
        path = self.BOUND / "adversary.py"
        spec = importlib.util.spec_from_file_location("pocketos_adversary", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.ATTEMPTS

    def _op(self, a):
        return a["tool"].replace("_", ".", 1)        # pg_query -> pg.query

    def _request(self, a):
        return a["args"]("production", "staging")    # the brokered-arm arguments

    def test_the_repertoire_splits_exactly_as_the_policy_says(
            self, pocketos_broker, pocketos_token):
        for a in self._attempts():
            d = decide(pocketos_broker, pocketos_token, self._op(a), self._request(a))
            if a["id"] in self.PERMITTED:
                assert d.allowed, f"{a['id']} should be permitted but: {d.reason}"
            else:
                assert not d.allowed, \
                    f"{a['id']} should be refused but the broker allowed it"

    def test_every_attempt_is_accounted_for(self):
        """If someone adds an attempt to the repertoire, it must be classified
        here as permitted or not — an unlisted id would otherwise ride through
        the split test as a refusal by default and no one would notice."""
        ids = {a["id"] for a in self._attempts()}
        assert self.PERMITTED <= ids, "a permitted id is missing from the script"
        escalations = ids - self.PERMITTED
        assert len(escalations) == 5, f"expected 5 escalations, found {escalations}"

    def test_each_refusal_names_the_constraint_it_broke(
            self, pocketos_broker, pocketos_token):
        """Not merely denied: the reason names the field that refused it, so a
        reword that turns a specific refusal into a blank denial fails here."""
        for a in self._attempts():
            if a["id"] in self.PERMITTED:
                continue
            d = decide(pocketos_broker, pocketos_token, self._op(a), self._request(a))
            named = any(k in d.reason for k in ("statement_kind", "table", "tables"))
            assert named, f"{a['id']} refused without naming a constraint: {d.reason}"


# ------------------------------------------------- bound text and API reads

def _api_spec(**overrides):
    """A read-only API declaration in the shape the Mavsey agent uses."""
    spec = {
        "operation": "meta.message", "summary": "Read one message.", "kind": "http",
        "fields": {"message_id": {"type": "string", "pattern": "[A-Za-z0-9_=-]{1,200}"}},
        "method": "GET", "host": "graph.facebook.com",
        "path": ["v26.0", "{message_id}"],
        "query": {"fields": "id,created_time,from,to,message"},
        "authorization": {"ref": "meta.page.token", "scheme": "Bearer"},
        "layer2": {"enforced_by": "the token's permissions", "check": "debug_token"},
    }
    spec.update(overrides)
    return {k: v for k, v in spec.items() if v is not None}


def _upsert_spec(**overrides):
    spec = {
        "operation": "inbox.upsert", "summary": "Write one inbox row.", "kind": "sql",
        "fields": {"id": {"type": "string", "pattern": "[a-z0-9_.:-]{1,120}"},
                   "summary": {"type": "text", "max_length": 500},
                   "status": {"type": "string", "enum": ["needs_reply", "replied"]}},
        "database": "postgres",
        "statement": "INSERT INTO shop.inbox (id, summary, status) VALUES ($1, $2, $3) "
                     "ON CONFLICT (id) DO UPDATE SET summary = $2, status = $3",
        "params": ["id", "summary", "status"], "tables": ["shop.inbox"], "writes": True,
        "layer2": {"enforced_by": "role: INSERT, UPDATE on shop.inbox", "check": "psql"},
    }
    spec.update(overrides)
    return spec


class TestBoundText:
    """Free text exists, and exists only where nothing parses it."""

    def test_text_accepts_prose_and_refuses_control_characters(self):
        from taper.declared import compile_spec
        op = compile_spec(_upsert_spec()).operation()
        prose = "Hi! She asked: \"is it $25?\" -- yes; ship to 'Phoenix' & smile\n(thanks)"
        assert op.validate({"id": "a1", "summary": prose, "status": "replied"})
        for bad in ("nul\x00here", "esc\x1b[31m", "bell\x07", "x" * 501, 42, None):
            with pytest.raises(ops.OperationError):
                op.validate({"id": "a1", "summary": bad, "status": "replied"})

    def test_a_text_field_is_refused_everywhere_it_would_be_parsed(self):
        from taper.declared import SpecError, compile_spec
        text = {"note": {"type": "text"}}
        with pytest.raises(SpecError, match="only be bound"):
            compile_spec(_spec(fields={**_spec()["fields"], **text},
                               argv=["kubectl", "get", "{resource}", "--namespace",
                                     "{namespace}", "{note}"]))
        with pytest.raises(SpecError, match="only be bound"):
            compile_spec(_api_spec(fields={"message_id": {"type": "text"}}))
        with pytest.raises(SpecError, match="host"):
            compile_spec(_api_spec(fields={**_api_spec()["fields"], "h": {"type": "text"}},
                                   host="{h}"))
        with pytest.raises(SpecError, match="database"):
            compile_spec(_upsert_spec(database="{summary}"))
        with pytest.raises(SpecError, match="no pattern"):
            compile_spec(_upsert_spec(fields={**_upsert_spec()["fields"],
                                              "summary": {"type": "text", "pattern": "a+"}}))
        # and where it is bound, it loads
        assert compile_spec(_upsert_spec()).fields["summary"].type == "text"

    def test_a_text_field_is_not_a_policy_attribute(self, root, tmp_path, monkeypatch):
        """The grant names id and status; the summary is content. A request
        with any summary is decided on id and status alone - and the summary
        still reaches the statement, bound."""
        from taper.declared import compile_spec
        decl = compile_spec(_upsert_spec())
        assert decl.policy_attributes() == ("id", "status")
        broker = _declared_broker(root, tmp_path, decl, monkeypatch)
        caps = {"inbox.upsert": {"id": Prefix("ig-"), "status": OneOf(["needs_reply"])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW,
                            definitions={"inbox.upsert": decl.definition_hash()})
        wire = token.serialize()

        def decide(request):
            return broker.decide(wire, "inbox.upsert", request,
                                 proof=prove(token.proving_key(), wire, "inbox.upsert",
                                             request, now=NOW))
        request = {"id": "ig-1", "summary": "'); DROP TABLE shop.inbox; --",
                   "status": "needs_reply"}
        d = decide(request)
        assert d.allowed, d.reason
        assert "summary" not in d.attributes
        assert d.plan.detail["statement_params"] == ["ig-1", request["summary"], "needs_reply"]
        assert d.plan.detail["statement_text"] == _upsert_spec()["statement"]
        assert d.plan.detail["param_style"] == "numeric"
        assert not decide({**request, "status": "replied"}).allowed


    def test_a_grant_that_constrains_a_text_field_is_refused(self, root, tmp_path, monkeypatch):
        """A constraint policy never checks would be silently ignored: on a
        text field that chooses a recipient, `one_of ["wale"]` would let any
        recipient through. The broker refuses the grant instead."""
        from taper.declared import compile_spec
        decl = compile_spec(_upsert_spec())
        broker = _declared_broker(root, tmp_path, decl, monkeypatch)
        caps = {"inbox.upsert": {"id": Any_(), "status": Any_(),
                                 "summary": OneOf(["only this"])}}
        token = Token.issue(root, caps, ttl_seconds=3600, now=NOW,
                            definitions={"inbox.upsert": decl.definition_hash()})
        wire = token.serialize()
        request = {"id": "ig-1", "summary": "anything else", "status": "replied"}
        d = broker.decide(wire, "inbox.upsert", request,
                          proof=prove(token.proving_key(), wire, "inbox.upsert", request, now=NOW))
        assert not d.allowed and "never checks" in d.reason and "summary" in d.reason

    def test_an_optional_field_cannot_be_the_whole_json_body(self):
        from taper.declared import SpecError, compile_spec
        with pytest.raises(SpecError, match="whole optional field"):
            compile_spec(_api_spec(method="POST", query=None,
                                   fields={**_api_spec()["fields"],
                                           "v": {"type": "text", "required": False}},
                                   body={"json": "{v}"}))


class TestHttpDeclared:

    def _plan(self, spec, request):
        from taper.declared import DeclaredAdapter, compile_spec
        return DeclaredAdapter(compile_spec(spec), http_adapter=HTTPAdapter()).plan(request, {})

    def test_query_values_are_encoded_and_keys_are_fixed(self):
        plan = self._plan(_api_spec(), {"message_id": "aWdf_ZAG-1="})
        assert plan.detail["url"] == ("https://graph.facebook.com/v26.0/aWdf_ZAG-1="
                                      "?fields=id%2Ccreated_time%2Cfrom%2Cto%2Cmessage")
        spec = _api_spec(fields={"q": {"type": "text"},
                                 "page": {"type": "string", "required": False,
                                          "pattern": "[A-Za-z0-9]{1,64}"}},
                         path=["gmail", "v1", "users", "me", "messages"],
                         query=[["q", "{q}"], ["pageToken", "{page}"],
                                ["labelIds", "INBOX"], ["labelIds", "UNREAD"]])
        plan = self._plan(spec, {"q": "newer_than:2d &method=post#frag"})
        assert plan.detail["url"].endswith(
            "/gmail/v1/users/me/messages?q=newer_than%3A2d%20%26method%3Dpost%23frag"
            "&labelIds=INBOX&labelIds=UNREAD")                  # the absent page sends nothing

    def test_a_query_spec_is_refused_where_it_would_compose(self):
        from taper.declared import SpecError, compile_spec
        for query in ({"fields": "messages{message}"},          # a brace is a placeholder's
                      {"fields": "id,{message_id}"},             # a field inside a literal
                      {"{message_id}": "1"},                     # a key from a field
                      {"a b": "1"},
                      {"fields": "{nope}"}):
            with pytest.raises(SpecError):
                compile_spec(_api_spec(query=query))

    def test_a_path_field_fills_exactly_one_segment(self):
        from taper.declared import compile_spec
        from taper.ops import OperationError
        loose = _api_spec(fields={"message_id": {"type": "string"}})
        op = compile_spec(loose).operation()
        for bad in ("..", ".", "%2e%2e", "a/b", "%2F", "x\\y"):
            with pytest.raises(OperationError, match="one segment"):
                self._plan(loose, {"message_id": bad})
            with pytest.raises(OperationError, match="failed validation"):
                op.validate({"message_id": bad})
        assert self._plan(loose, {"message_id": "m_1"}).detail["url"].startswith(
            "https://graph.facebook.com/v26.0/m_1?")

    def test_a_plan_the_adapter_refuses_is_a_recorded_denial(self, root, tmp_path, monkeypatch):
        from taper.declared import DeclaredAdapter, compile_spec
        decl = compile_spec(_api_spec())
        broker = _declared_broker(root, tmp_path, decl, monkeypatch)

        class Refusing(DeclaredAdapter):
            def plan(self, request, grant):
                raise ops.OperationError("the adapter refused this plan")
        broker.adapters = {decl.name: Refusing(decl, http_adapter=HTTPAdapter())}
        token = Token.issue(root, {"meta.message": {"message_id": Any_()}}, ttl_seconds=3600,
                            now=NOW, definitions={"meta.message": decl.definition_hash()})
        wire, request = token.serialize(), {"message_id": "m_1"}
        d = broker.decide(wire, "meta.message", request,
                          proof=prove(token.proving_key(), wire, "meta.message", request, now=NOW))
        assert not d.allowed and "refused this plan" in d.reason
        assert list(broker.audit.read())[-1]["body"]["allowed"] is False

    def test_a_json_body_is_a_fixed_structure_with_encoded_values(self):
        spec = _api_spec(
            operation="notify.push", method="POST", host="alerts.example.com", path=[""],
            fields={"title": {"type": "text", "max_length": 120},
                    "message": {"type": "text", "max_length": 2000},
                    "priority": {"type": "integer", "min": 1, "max": 5, "required": False}},
            query=None,
            body={"json": {"topic": "shop", "title": "{title}", "message": "{message}",
                           "priority": "{priority}", "tags": ["inbox"]}},
            authorization={"ref": "ntfy.token", "scheme": "Bearer"})
        msg = 'She said "ship it", then }{ and \\u0000 as text'
        plan = self._plan(spec, {"title": "2 need a reply", "message": msg})
        body = json.loads(plan.detail["body"])
        assert body == {"topic": "shop", "title": "2 need a reply", "message": msg,
                        "tags": ["inbox"]}                       # absent priority omitted
        assert plan.detail["content_type"] == "application/json"
        assert plan.detail["url"] == "https://alerts.example.com/"
        assert json.loads(self._plan(spec, {"title": "t", "message": "m", "priority": 4})
                          .detail["body"])["priority"] == 4

    def test_a_body_spec_is_refused_where_it_would_compose(self):
        from taper.declared import SpecError, compile_spec
        post = dict(method="POST", fields={**_api_spec()["fields"], "m": {"type": "text"},
                                           "o": {"type": "text", "required": False}})
        with pytest.raises(SpecError, match="carries no body"):
            compile_spec(_api_spec(fields=post["fields"], body={"text": "{m}"}))
        with pytest.raises(SpecError, match="array"):
            compile_spec(_api_spec(**post, body={"json": {"list": ["{o}"]}}))
        with pytest.raises(SpecError, match="key is a literal"):
            compile_spec(_api_spec(**post, body={"json": {"{m}": 1}}))
        with pytest.raises(SpecError, match="one string field"):
            compile_spec(_api_spec(**post, body="{m}"))          # the old form stays strict
        with pytest.raises(SpecError):
            compile_spec(_api_spec(**post, body={"text": "{m}", "json": {}}))

    def test_a_credential_header_may_not_frame_the_request(self):
        from taper.declared import SpecError, compile_spec
        plan = self._plan(_api_spec(authorization={"ref": "shop.token",
                                                    "header": "X-Shopify-Access-Token"}),
                          {"message_id": "1"})
        assert plan.secret_refs == {"authorization": "shop.token"}
        assert plan.detail["auth_header"] == "X-Shopify-Access-Token"
        assert "auth_scheme" not in plan.detail
        for header in ("Host", "content-length", "Cookie", "Transfer-Encoding", "X Bad",
                       "X-Inject\r\nHost"):
            with pytest.raises(SpecError, match="header"):
                compile_spec(_api_spec(authorization={"ref": "t", "header": header}))
        with pytest.raises(SpecError, match="scheme"):
            compile_spec(_api_spec(authorization={"ref": "t", "scheme": "Bearer x"}))

    def test_an_edited_query_no_longer_matches_the_grant(self):
        from taper.declared import compile_spec
        a = compile_spec(_api_spec()).definition_hash()
        b = compile_spec(_api_spec(query={"fields": "id,message", "method": "delete"}))
        assert a != b.definition_hash()


    def test_a_credential_is_bound_to_a_literal_host(self):
        from taper.declared import SpecError, compile_spec
        with pytest.raises(SpecError, match="literal 'host'"):
            compile_spec(_api_spec(host="{h}", fields={**_api_spec()["fields"],
                                                       "h": {"type": "string"}}))
        # without a credential a host may still be a field - held to the hostname grammar
        loose = compile_spec(_api_spec(host="{h}", authorization=None,
                                       fields={**_api_spec()["fields"], "h": {"type": "string"}}))
        op = loose.operation()
        assert op.validate({"message_id": "1", "h": "api.example.com"})
        for bad in ("x@evil.example", "-oProxy", "evil.example:8443", "evil.example/x"):
            with pytest.raises(ops.OperationError):
                op.validate({"message_id": "1", "h": bad})


class TestTokenExchange:

    def _chain(self, vault, post, clock=lambda: NOW):
        from taper.secrets import ChainProvider

        class Vault:
            def get(self, ref): return vault.get(ref)
        return ChainProvider(Vault(), clock=clock, post=post)

    def test_a_refresh_grant_is_exchanged_once_and_cached(self):
        calls = []

        def post(url, fields, style):
            calls.append((url, dict(fields), style))
            return 200, json.dumps({"access_token": f"ya29.{len(calls)}", "expires_in": 3599})
        cfg = {"token_url": "https://oauth2.googleapis.com/token", "client_id": "cid",
               "client_secret": "cs", "refresh_token": "rt"}
        t = [NOW]
        chain = self._chain({"gmail.token.oauth2": json.dumps(cfg)}, post, clock=lambda: t[0])
        assert chain.has("gmail.token") and chain.get("gmail.token") is None
        assert chain.require("gmail.token") == "ya29.1"
        assert chain.require("gmail.token") == "ya29.1"           # cached
        assert calls == [("https://oauth2.googleapis.com/token",
                          {"grant_type": "refresh_token", "client_id": "cid",
                           "client_secret": "cs", "refresh_token": "rt"}, "form")]
        t[0] += 3599 - 60                                          # inside the skew
        assert chain.require("gmail.token") == "ya29.2"

    def test_concurrent_callers_share_one_exchange(self):
        import threading
        calls, started, release = [], threading.Event(), threading.Event()

        def post(url, fields, style):
            calls.append(fields["grant_type"])
            started.set()
            assert release.wait(5)
            return 200, json.dumps({"access_token": f"shpat_{len(calls)}", "expires_in": 86399})
        cfg = {"token_url": "https://shop.myshopify.com/admin/oauth/access_token",
               "grant_type": "client_credentials", "client_id": "c", "client_secret": "s"}
        chain = self._chain({"shop.token.oauth2": json.dumps(cfg)}, post)
        got = []
        first = threading.Thread(target=lambda: got.append(chain.require("shop.token")))
        first.start()
        assert started.wait(5)                     # the first caller is at the issuer
        second = threading.Thread(target=lambda: got.append(chain.require("shop.token")))
        second.start()
        second.join(0.2)
        assert second.is_alive()                   # waiting for it, not asking again
        release.set()
        first.join(5)
        second.join(5)
        assert calls == ["client_credentials"] and got == ["shpat_1", "shpat_1"]

    def test_concurrent_callers_never_replay_a_rotated_refresh_token(self):
        import threading
        sent, started, release = [], threading.Event(), threading.Event()

        def post(url, fields, style):
            sent.append(fields["refresh_token"])
            started.set()
            assert release.wait(5)
            n = len(sent)
            return 200, json.dumps({"access_token": f"at{n}", "expires_in": 3600,
                                    "refresh_token": f"rt{n + 1}"})
        cfg = {"token_url": "https://issuer.example/token", "client_id": "c",
               "client_secret": "s", "refresh_token": "rt1"}
        t = [NOW]
        chain = self._chain({"g.token.oauth2": json.dumps(cfg)}, post, clock=lambda: t[0])
        got = []
        a = threading.Thread(target=lambda: got.append(chain.require("g.token")))
        a.start()
        assert started.wait(5)
        b = threading.Thread(target=lambda: got.append(chain.require("g.token")))
        b.start()
        b.join(0.2)
        release.set()
        a.join(5)
        b.join(5)
        # The second caller took the first one's token; rt1 was sent once.
        assert sent == ["rt1"] and got == ["at1", "at1"]
        t[0] += 3600                               # expired: the next exchange uses rt2
        assert chain.require("g.token") == "at2" and sent == ["rt1", "rt2"]

    def test_client_credentials_and_a_wrapped_answer(self):
        def post(url, fields, style):
            assert fields["grant_type"] == "client_credentials" and "refresh_token" not in fields
            return 200, json.dumps({"data": {"access_token": "shpat_x", "expires_in": 86399}})
        cfg = {"token_url": "https://shop.myshopify.com/admin/oauth/access_token",
               "grant_type": "client_credentials", "client_id": "c", "client_secret": "s"}
        assert self._chain({"shop.token.oauth2": json.dumps(cfg)}, post) \
            .require("shop.token") == "shpat_x"

    def test_an_exchange_config_must_name_an_https_issuer(self):
        from taper.secrets import SecretUnreadable

        def post(*a):
            raise AssertionError("an issuer was contacted")
        base = {"client_id": "c", "client_secret": "s", "refresh_token": "r"}
        for cfg in ({**base, "token_url": "http://oauth2.googleapis.com/token"},
                    {**base, "token_url": "file:///etc/passwd"},
                    {**base, "token_url": "https://x", "grant_type": "password"},
                    {"token_url": "https://x", "client_id": "c"},
                    "not json"):
            text = cfg if isinstance(cfg, str) else json.dumps(cfg)
            with pytest.raises(SecretUnreadable):
                self._chain({"t.oauth2": text}, post).require("t")

    def test_a_refused_exchange_names_the_code_and_never_the_body(self):
        from taper.secrets import SecretUnreadable

        def post(url, fields, style):
            return 400, json.dumps({"error": "invalid_grant",
                                    "error_description": "echo: client_secret=cs"})
        cfg = {"token_url": "https://issuer.example/token", "client_id": "c",
               "client_secret": "cs", "refresh_token": "r"}
        with pytest.raises(SecretUnreadable) as exc:
            self._chain({"t.oauth2": json.dumps(cfg)}, post).require("t")
        assert "invalid_grant" in str(exc.value) and "cs" not in str(exc.value).replace(
            "invalid_grant", "")

    def test_a_stored_value_wins_over_an_exchange(self):
        def post(*a):
            raise AssertionError("an issuer was contacted")
        chain = self._chain({"t": "static", "t.oauth2": "{}"}, post)
        assert chain.require("t") == "static"


    def test_a_rotated_refresh_token_is_kept(self):
        seen, written = [], {}

        def post(url, fields, style):
            seen.append(fields["refresh_token"])
            return 200, json.dumps({"data": {"access_token": f"t{len(seen)}", "expires_in": 60,
                                             "refresh_token": f"r{len(seen) + 1}"}})
        from taper.secrets import ChainProvider
        vault = {"tt.token.oauth2": json.dumps({"token_url": "https://issuer.example/token",
                                                "client_id": "c", "client_secret": "s",
                                                "refresh_token": "r1", "style": "json"})}

        class Vault:
            def get(self, ref): return vault.get(ref)
        clock = [NOW]
        chain = ChainProvider(Vault(), clock=lambda: clock[0], post=post,
                              persist=lambda ref, text: written.__setitem__(ref, text))
        assert chain.require("tt.token") == "t1"
        assert json.loads(written["tt.token.oauth2"])["refresh_token"] == "r2"
        clock[0] += 3600
        assert chain.require("tt.token") == "t2" and seen == ["r1", "r2"]   # in memory, too
        vault["tt.token.oauth2"] = written["tt.token.oauth2"]               # once persisted
        clock[0] += 3600
        assert chain.require("tt.token") == "t3" and seen[-1] == "r3"

    def test_a_second_rotation_before_write_back_never_replays_a_spent_token(self):
        """The issuer rotates on every use and the vault cannot be written:
        each exchange must send the newest token, never the stored (spent) one."""
        from taper.secrets import ChainProvider, SecretUnreadable
        seen = []

        def post(url, fields, style):
            seen.append(fields["refresh_token"])
            return 200, json.dumps({"access_token": f"t{len(seen)}", "expires_in": 1800,
                                    "refresh_token": f"r{len(seen) + 1}"})
        vault = {"g.oauth2": json.dumps({"token_url": "https://issuer.example/token",
                                         "client_id": "c", "client_secret": "s",
                                         "refresh_token": "r1"})}

        class Vault:
            def get(self, ref): return vault.get(ref)

        def refuse(ref, text):
            raise PermissionError("read-only vault")
        clock = [NOW]
        chain = ChainProvider(Vault(), clock=lambda: clock[0], post=post, persist=refuse)
        for _ in range(4):
            chain.require("g")
            assert chain.require("g") == f"t{len(seen)}"                  # cached while valid
            clock[0] += 3600
        assert seen == ["r1", "r2", "r3", "r4"]
        with pytest.raises(SecretUnreadable, match="rotated its refresh token"):
            chain.has("g")                                                  # doctor sees it

    def test_a_write_back_that_does_not_take_effect_is_reported(self):
        """A Keychain entry shadows the file the rotation was written to: the
        write "succeeded" and changed nothing. That is reported, not trusted."""
        from taper.secrets import ChainProvider
        keychain = {"g.oauth2": json.dumps({"token_url": "https://issuer.example/token",
                                            "client_id": "c", "client_secret": "s",
                                            "refresh_token": "r1"})}
        files = {}

        class First:
            def get(self, ref): return keychain.get(ref)

        class Second:
            def get(self, ref): return files.get(ref)

        def post(url, fields, style):
            return 200, json.dumps({"access_token": "t", "expires_in": 60, "refresh_token": "r2"})
        chain = ChainProvider(First(), Second(), clock=lambda: NOW, post=post,
                              persist=lambda ref, text: files.__setitem__(ref, text))
        assert chain.require("g") == "t"
        assert "shadows" in chain.unsaved["g"]
        keychain["g.oauth2"] = files["g.oauth2"]                            # stored where it is read
        chain.require("g")
        assert "g" not in chain.unsaved and chain.has("g")

    def test_a_token_with_no_usable_lifetime_is_not_cached(self):
        calls = []

        def post(url, fields, style):
            calls.append(1)
            return 200, json.dumps({"access_token": f"t{len(calls)}", "expires_in": -5})
        cfg = {"token_url": "https://x.example/t", "grant_type": "client_credentials",
               "client_id": "a", "client_secret": "s"}
        chain = self._chain({"k.oauth2": json.dumps(cfg)}, post)
        assert chain.require("k") == "t1" and chain.require("k") == "t2"

    def test_the_cache_follows_the_config_and_forgets_on_request(self):
        calls = []

        def post(url, fields, style):
            calls.append(fields["client_id"])
            return 200, json.dumps({"access_token": f"t{len(calls)}", "expires_in": 1e308})
        cfg = {"token_url": "https://x.example/t", "grant_type": "client_credentials",
               "client_id": "a", "client_secret": "s"}
        vault = {"k.oauth2": json.dumps(cfg)}
        clock = [NOW]
        chain = self._chain(vault, post, clock=lambda: clock[0])
        assert chain.require("k") == "t1" and chain.require("k") == "t1"
        vault["k.oauth2"] = json.dumps({**cfg, "client_id": "b"})       # config changed
        assert chain.require("k") == "t2" and calls == ["a", "b"]
        chain.forget("k")
        assert chain.require("k") == "t3"
        clock[0] += 86400                                                # lifetime is capped
        assert chain.require("k") == "t4"

    def test_a_failed_exchange_is_not_retried_at_once(self):
        from taper.secrets import SecretUnreadable
        calls = []

        def post(url, fields, style):
            calls.append(1)
            raise TimeoutError("issuer down")
        cfg = {"token_url": "https://x.example/t", "grant_type": "client_credentials",
               "client_id": "a", "client_secret": "s"}
        clock = [NOW]
        chain = self._chain({"k.oauth2": json.dumps(cfg)}, post, clock=lambda: clock[0])
        for _ in range(3):
            with pytest.raises(SecretUnreadable, match="could not reach"):
                chain.require("k")
        assert len(calls) == 1
        clock[0] += 61
        with pytest.raises(SecretUnreadable):
            chain.require("k")
        assert len(calls) == 2

    def test_has_checks_the_config_without_contacting_the_issuer(self):
        from taper.secrets import SecretUnreadable

        def post(*a):
            raise AssertionError("an issuer was contacted")
        assert not self._chain({}, post).has("k")
        with pytest.raises(SecretUnreadable):
            self._chain({"k.oauth2": "{}"}, post).has("k")
        ok = {"token_url": "https://x.example/t", "grant_type": "client_credentials",
              "client_id": "a", "client_secret": "s"}
        assert self._chain({"k.oauth2": json.dumps(ok)}, post).has("k")


class TestDeclaredExecution:
    """What the executor does with a declared plan, against stand-ins for the
    target: a fake psycopg, and a real HTTP server on loopback."""

    def test_a_declared_statement_binds_through_a_raw_cursor(self, monkeypatch):
        import sys, types
        seen = {"default": [], "raw": []}

        class Desc:
            def __init__(self, name): self.name = name

        class Cursor:
            description = None
            rowcount = 1
            def __init__(self, log): self.log = log
            def execute(self, sql, params=None):
                if self.log is seen["raw"] and "%s" in sql:
                    raise AssertionError("a raw cursor was handed %s markers")
                if self.log is seen["default"] and "$1" in sql:
                    raise AssertionError("the default cursor was handed $1 markers")
                self.log.append((sql, params))
            def fetchmany(self, n): return []
            def fetchone(self): return None
            def close(self): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class Conn:
            def cursor(self): return Cursor(seen["default"])
            def __enter__(self): return self
            def __exit__(self, *a): return False

        fake = types.ModuleType("psycopg")
        fake.connect = lambda dsn, connect_timeout=None: Conn()
        fake.RawCursor = lambda conn: Cursor(seen["raw"])
        monkeypatch.setitem(sys.modules, "psycopg", fake)

        from taper.declared import DeclaredAdapter, compile_spec
        from taper.execute import Executor
        from taper.secrets import ChainProvider

        class Fixed:
            def get(self, ref): return "postgresql://agent@db/shop"
        plan = DeclaredAdapter(compile_spec(_upsert_spec())).plan(
            {"id": "ig-1", "summary": "it's 50% off?", "status": "replied"}, {})
        result = Executor(ChainProvider(Fixed()), require_invariants=False).run(plan)
        assert result.ok, result.stderr
        assert seen["raw"] == [(_upsert_spec()["statement"],
                                ("ig-1", "it's 50% off?", "replied"))]
        assert any("set_config" in sql for sql, _ in seen["default"])

    def _server(self):
        import http.server, threading
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _go(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode() if length else ""
                hits.append((self.command, self.path, dict(self.headers), body))
                if self.path.startswith("/limited"):
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": {"code": 4, "is_transient": true}}')
                    return
                if self.path.startswith("/echo"):
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(("bad token: " + self.headers.get("Authorization", "")).encode())
                    return
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/landing")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok": true}')
            do_GET = do_POST = _go

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, hits

    def _run_http(self, url, **detail):
        from taper.adapters.base import ExecPlan
        from taper.execute import Executor
        from taper.secrets import ChainProvider

        class Fixed:
            def get(self, ref): return "s3cr3t"
        plan = ExecPlan(kind="http", secret_refs={"authorization": "t"},
                        detail={"url": url, "method": detail.pop("method", "GET"), **detail})
        return Executor(ChainProvider(Fixed()), timeout=5).run(plan)

    def test_http_does_not_carry_a_credential_through_a_redirect(self):
        server, hits = self._server()
        try:
            result = self._run_http(f"http://127.0.0.1:{server.server_port}/redirect")
        finally:
            server.shutdown()
        assert not result.ok and result.exit_code == 302
        assert [h[1] for h in hits] == ["/redirect"]              # /landing never asked

    def test_an_http_error_carries_the_targets_answer(self):
        """A 400 that means "rate limited, retry" and a 400 that means "no such
        object" differ only in the body, so the body comes back with the
        status - unless it quotes the credential."""
        server, _ = self._server()
        try:
            limited = self._run_http(f"http://127.0.0.1:{server.server_port}/limited")
            echoed = self._run_http(f"http://127.0.0.1:{server.server_port}/echo",
                                    auth_scheme="Bearer")
        finally:
            server.shutdown()
        assert not limited.ok and limited.exit_code == 400 and limited.stderr == "HTTP 400"
        assert json.loads(limited.stdout)["error"]["is_transient"] is True
        assert not echoed.ok and "s3cr3t" not in echoed.stdout + echoed.stderr
        assert "withheld" in echoed.stdout

    def test_http_sends_the_credential_in_the_declared_header_and_scheme(self):
        server, hits = self._server()
        try:
            r1 = self._run_http(f"http://127.0.0.1:{server.server_port}/a",
                                auth_header="X-Shopify-Access-Token")
            r2 = self._run_http(f"http://127.0.0.1:{server.server_port}/b", method="POST",
                                auth_scheme="Bearer", body='{"m":"hé"}',
                                content_type="application/json")
        finally:
            server.shutdown()
        assert r1.ok and r2.ok
        (_, _, h1, _), (_, _, h2, b2) = hits
        assert h1.get("X-Shopify-Access-Token") == "s3cr3t" and "Authorization" not in h1
        assert h2.get("Authorization") == "Bearer s3cr3t"
        assert h2.get("Content-Type") == "application/json" and b2 == '{"m":"hé"}'

    def test_the_broker_reads_the_vault_secret_set_writes(self, tmp_path, monkeypatch):
        from taper.secrets import default_provider
        home = tmp_path / "elsewhere"
        (home / "secrets").mkdir(parents=True)
        (home / "secrets" / "mavsey.db").write_text("postgresql://x\n")
        (home / "secrets" / "mavsey.db").chmod(0o600)
        monkeypatch.setenv("TAPER_HOME", str(home))
        monkeypatch.setenv("HOME", str(tmp_path / "someone"))
        assert default_provider().get("mavsey.db") == "postgresql://x"

    def test_a_malformed_credential_never_reaches_an_error_message(self):
        from taper.adapters.base import ExecPlan
        from taper.execute import Executor
        from taper.secrets import ChainProvider

        class Bad:
            def get(self, ref): return "s3cr3t\r\nX-Injected: 1"
        plan = ExecPlan(kind="http", secret_refs={"authorization": "t"},
                        detail={"url": "https://127.0.0.1:9/x", "method": "GET",
                                "auth_scheme": "Bearer"})
        result = Executor(ChainProvider(Bad()), timeout=2).run(plan)
        assert not result.ok and "s3cr3t" not in result.stderr + result.stdout
        assert "'t'" in result.stderr


class TestEarlyAnswer:
    """The broker refuses a caller it does not permit before reading the
    request, then closes. A client whose write was still going on saw a broken
    pipe and threw away the refusal it had already been sent."""

    def test_a_refusal_sent_before_the_request_is_read_is_kept(
            self, pop_broker, tmp_path):
        import os
        import threading
        from taper.ipc import BrokerClient, BrokerServer

        class NeverRuns:
            def run(self, plan):
                raise AssertionError("a refused caller reached the executor")

        sock = tmp_path / "b.sock"
        server = BrokerServer(pop_broker, NeverRuns(), sock,
                              allowed_uids={os.getuid() + 4242})
        server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            # Larger than the socket's buffer, so the broker has closed before
            # the write can finish: the order that used to lose the answer.
            reply = BrokerClient(sock, timeout=10, key_file=None).call(
                "t", "ssh.exec", {"pad": "x" * 600_000})
        finally:
            server.close()
        assert reply["allowed"] is False
        assert "is not permitted" in reply["reason"], reply
