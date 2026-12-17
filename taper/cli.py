"""taper — command line.

    taper init                      create the root keypair and directories
    taper secret set <ref>          read a secret from stdin into the vault
    taper grant <file> --key-file k [--ttl 1h]
                                    issue a token; proving key to k, 0600
    taper narrow <token> <file>     attenuate an existing token
    taper inspect <token>           show what a token actually permits
    taper doctor                    check the local setup
    taper audit [--verify]          read or verify the audit log
    taper broker | daemon           run the broker daemon on a unix socket
    taper serve                     run the MCP server on stdio

The two halves are meant to run as DIFFERENT USERS. `taper broker` holds the
vault and decides; `taper serve --socket` is what the agent runs and holds
nothing. Running `taper serve` without --socket puts the broker in the agent's
own process, which is fine for development and is not a boundary.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from .audit import AuditLog, BUCKETS, POLICY, summarize_refusals
from .caps import caps_from_json, caps_to_json, policy_pressure
from .chain import ChainError, Token, verify
from .secrets import SecretNotFound, SecretUnreadable
from .hints import broker_socket, broker_vault, mint_procedure

HOME = Path(os.environ.get("TAPER_HOME", "~/.taper")).expanduser()
ROOT_KEY = HOME / "root.key"
ROOT_PUB = HOME / "root.pub"
SECRETS = HOME / "secrets"
CA = HOME / "ca"
AUDIT = HOME / "audit.jsonl"
# Written by taper-cert-renew-failed.service, cleared by a renewal that
# succeeds. In /run, so a reboot clears it too. One name, because a marker
# written by one component and read by another that spell it differently is
# a warning nothing can ever turn off.
CERT_RENEW_FAILED = Path("/run/taper/cert-renew-FAILED")
# Default under TAPER_HOME so a single-user checkout works with no root. A real
# deployment sets TAPER_SOCKET=/run/taper/broker.sock, where the directory is
# owned by the broker user and the socket's group is the agent's.
SOCKET = Path(os.environ.get("TAPER_SOCKET", str(HOME / "broker.sock"))).expanduser()
# Declared operations: one JSON file each. The broker, the MCP server, grant
# and inspect all read the same directory, so a grant is minted against the
# definitions the broker will serve.
OPS = Path(os.environ.get("TAPER_OPS", str(HOME / "ops"))).expanduser()
# The identity provider: which groups may mint what. Three files, beside the
# policies they name, root-owned - `taper/hardening.py` refuses them otherwise.
# The mapping and the key set are configuration; the seen-file is state the
# mint writes, and is deliberately not in the same place as the mapping when
# TAPER_IDP names one.
IDP_MAP = Path(os.environ.get("TAPER_IDP", str(HOME / "idp.json"))).expanduser()
IDP_JWKS = IDP_MAP.with_name(IDP_MAP.stem + ".jwks.json")
IDP_SEEN = HOME / "idp.seen.json"


def _catalog(fatal: bool = True):
    """Load and register the declared operations. A file that does not
    compile is fatal for anything that would serve or mint against it, and
    a warning for anything that only reads."""
    from .declared import load_dir

    catalog = load_dir(OPS)
    for line in catalog.errors:
        print(f"{RED}declared operation refused:{OFF} {line}", file=sys.stderr)
    if catalog.errors and fatal:
        sys.exit(f"{len(catalog.errors)} declared operation(s) in {OPS} did not "
                 f"compile; fix or remove them. `taper ops check` explains each.")
    catalog.register()
    return catalog


def _adapters(fatal: bool = True):
    """The built-in five plus every declared operation, as one registry."""
    from .adapters import default_adapters

    adapters = default_adapters()
    catalog = _catalog(fatal=fatal)
    adapters.update(catalog.adapters(ssh_adapter=adapters["ssh.exec"],
                                     http_adapter=adapters["http.request"]))
    return adapters


def _warn_layer1_only(caps, catalog) -> None:
    """Condition 3 of DESIGN.md §7: a grant that includes a declared
    operation with nothing on the target refusing it says so, every time.
    verified-by: tests/test_integration.py::TestDeclaredCLI::test_grant_and_inspect_say_layer_1_only
    """
    for name in sorted(caps):
        decl = catalog.declarations.get(name)
        if decl is not None and decl.layer1_only():
            print(f"{YELLOW}layer 1 only:{OFF} {name} is declared with layer2: null - "
                  f"nothing on the target refuses it on its own; the broker is the "
                  f"only thing saying no. Name what enforces it, or accept that.",
                  file=sys.stderr)

GREEN, RED, YELLOW, DIM, BOLD, OFF = (
    "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[1m", "\033[0m")


def load_root_private() -> Ed25519PrivateKey:
    if not ROOT_KEY.is_file():
        vault = broker_vault()
        if vault is None:
            sys.exit(f"no root key at {ROOT_KEY} — run: taper init")
        # On a split install `taper init` is the one thing that must not be
        # done here: it would mint a SECOND root keypair under this uid and
        # fork the trust root. Tokens signed by it verify against a public key
        # the running broker has never seen, so every request comes back a
        # signature failure that says nothing about the cause. This branch
        # exists because the generic message above sent people there.
        # verified-by: tests/test_integration.py::TestMintHint::test_grant_refuses_without_sending_you_to_taper_init
        # verified-by: tests/test_integration.py::TestMintHint::test_a_box_with_no_broker_still_says_taper_init
        sys.exit(f"no root key at {ROOT_KEY} — and it is not yours to hold: "
                 f"the root key is in the broker's vault at {vault}.\n"
                 f"Do NOT run `taper init` here; it would fork the trust "
                 f"root.\n\n" + mint_procedure())
    if ROOT_KEY.stat().st_mode & 0o077:
        sys.exit(f"{ROOT_KEY} is readable by others — run: chmod 600 {ROOT_KEY}")
    return serialization.load_pem_private_key(ROOT_KEY.read_bytes(), password=None)


def load_root_public():
    """The trust set - one public key, or several during a rotation. Every
    verifier (broker, tower, inspect) takes it in place of a single key."""
    from .rootkey import TrustSet
    if not ROOT_PUB.is_file():
        sys.exit(f"no root public key at {ROOT_PUB} — run: taper init")
    try:
        return TrustSet.load(ROOT_PUB)
    except ValueError as exc:
        sys.exit(str(exc))


def root_signer():
    """How `taper grant` signs: the key file, or an SSH agent when
    TAPER_ROOT_AGENT is set - a key this process never reads, hardware if
    the agent is. Returns (signer, public_key, description)."""
    from .rootkey import AgentError, SSHAgent, kid_of
    if os.environ.get("TAPER_ROOT_AGENT", "").strip():
        trust = load_root_public()
        try:
            agent = SSHAgent()
            held = agent.keys()
        except AgentError as exc:
            sys.exit(f"TAPER_ROOT_AGENT is set but: {exc}")
        for pub, comment in held:
            if kid_of(pub) in trust.keys:
                return agent.signer(pub), pub, f"ssh-agent key {kid_of(pub)} ({comment})"
        sys.exit(f"TAPER_ROOT_AGENT is set but the agent holds no key in the trust set "
                 f"{ROOT_PUB}. `taper root status --agent` lists both sides.")
    key = load_root_private()
    return key.sign, key.public_key(), f"root.key ({kid_of(key.public_key())})"


def _sha256_file(path: Path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _idp_authorize(args):
    """Turn an OIDC ID token into the rule it entitles the holder to.

    Everything that could be got wrong here is got wrong loudly: the mapping
    and the pinned key set must be root-owned like any other configuration,
    the key set must not be stale, the token must verify, and the token is
    spent whether or not the mint that follows succeeds - a token that can be
    retried is a bearer credential with a second life.

    verified-by: tests/test_taper.py::TestIdP::test_a_token_mints_the_policy_its_group_maps_to
    verified-by: tests/test_integration.py::TestIdPCLI::test_a_flag_cannot_override_what_the_provider_said
    """
    from .hardening import WritableConfig, require as _require_owned
    from .idp import IdPError, Mapping, authorize, jwks_age_days, load_jwks

    if args.policy is not None:
        sys.exit(f"{RED}refused:{OFF} --id-token and a policy file name two different "
                 f"authorities. The mapping in {IDP_MAP} decides which policy this "
                 f"person's group may mint.")
    if args.subject is not None:
        sys.exit(f"{RED}refused:{OFF} --subject cannot override an identity provider. "
                 f"The subject is the claim {IDP_MAP} names.")
    try:
        _require_owned([IDP_MAP, IDP_JWKS], None,
                       allow_writable=args.allow_writable_config,
                       what="the IdP mapping or its key set",
                       warn=lambda m: print(f"{YELLOW}!{OFF} {m}", file=sys.stderr))
    except WritableConfig as exc:
        sys.exit(f"{RED}refused:{OFF} {exc}")

    source = Path(args.id_token).expanduser()
    try:
        token = source.read_text().strip() if source.is_file() else args.id_token.strip()
    except OSError as exc:
        sys.exit(f"{RED}cannot read the ID token:{OFF} {exc}")
    if not token:
        sys.exit(f"{RED}refused:{OFF} the ID token is empty")

    try:
        mapping = Mapping.load(IDP_MAP)
        keys = load_jwks(IDP_JWKS)
        age = jwks_age_days(IDP_JWKS)
        if age > mapping.max_age_days:
            sys.exit(f"{RED}refused:{OFF} the pinned key set is {age:.1f} days old and "
                     f"{IDP_MAP} allows {mapping.max_age_days:g}. Run `taper idp refresh`.")
        authorized = authorize(token, mapping, keys, IDP_SEEN)
    except IdPError as exc:
        sys.exit(f"{RED}refused:{OFF} {exc}")
    print(f"{GREEN}authenticated{OFF} {authorized.subject} by {authorized.issuer} "
          f"{DIM}(group {authorized.rule.group} → {authorized.rule.policy}){OFF}",
          file=sys.stderr)
    return authorized


def parse_duration(text: str) -> float:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text and text[-1] in units:
        return float(text[:-1]) * units[text[-1]]
    return float(text)


# ------------------------------------------------------------------- commands

def cmd_init(args) -> int:
    HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(HOME, 0o700)
    SECRETS.mkdir(exist_ok=True)
    os.chmod(SECRETS, 0o700)

    if ROOT_KEY.exists() and not args.force:
        print(f"{YELLOW}root key already exists{OFF} at {ROOT_KEY}")
        print(f"{DIM}Re-initialising invalidates every token ever issued. "
              f"Use --force if that is what you want.{OFF}")
        return 1

    key = Ed25519PrivateKey.generate()
    ROOT_KEY.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()))
    os.chmod(ROOT_KEY, 0o600)
    ROOT_PUB.write_bytes(key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo))
    os.chmod(ROOT_PUB, 0o644)

    print(f"{GREEN}initialised{OFF} {HOME}")
    print(f"  root key : {ROOT_KEY} (0600)")
    print(f"  public   : {ROOT_PUB}")
    print(f"  secrets  : {SECRETS} (0700)")
    print(f"\n{DIM}The root key signs every token. Anyone holding it can issue "
          f"any authority.{OFF}")
    return 0


def cmd_secret_set(args) -> int:
    if "/" in args.ref or ".." in args.ref:
        sys.exit(f"unsafe reference: {args.ref!r}")
    SECRETS.mkdir(parents=True, exist_ok=True)
    os.chmod(SECRETS, 0o700)
    value = sys.stdin.read()
    if not value.strip():
        sys.exit("nothing on stdin")
    path = SECRETS / args.ref
    path.write_text(value)
    os.chmod(path, 0o600)
    print(f"{GREEN}stored{OFF} {args.ref} ({len(value)} bytes, 0600)")
    if sys.stdin.isatty():
        print(f"{YELLOW}!{OFF} you typed that into a terminal — it may be in your "
              f"shell history")
    return 0


def _warn_policy_pressure(caps) -> int:
    """Print the wildcard/missing-field warnings for a grant. Returns the count.

    Always stderr, never stdout: `taper grant` promises that stdout is the token
    and nothing else, and a warning on the token's channel would break every
    `$(taper grant ...)` in every unit file.

    verified-by: tests/test_integration.py::TestPolicyPressureWarnings::test_grant_warns_on_stderr_and_keeps_stdout_clean
    verified-by: tests/test_integration.py::TestPolicyPressureWarnings::test_inspect_warns_on_the_effective_capabilities
    """
    lines = policy_pressure(caps)
    if not lines:
        return 0
    print(f"{YELLOW}policy pressure:{OFF} {len(lines)} "
          f"{'field' if len(lines) == 1 else 'fields'} to look at", file=sys.stderr)
    for line in lines:
        print(f"  {YELLOW}!{OFF} {line}", file=sys.stderr)
    print(f"{DIM}# DESIGN.md, \"What would falsify this design\", item 2. "
          f"A grant that keeps drifting to `any` is the design telling you "
          f"something.{OFF}", file=sys.stderr)
    return len(lines)


def cmd_grant(args) -> int:
    """Mint a token, and write its proving key to a file of its own.

    The two outputs go to two places on purpose. The token goes to stdout, where
    it will be captured into a variable or a unit file. The proving key goes to
    a path named on the command line, at 0600, and never to a stream — because
    the entire benefit of proof-of-possession is that capturing the token does
    not also hand over the key. Printing both would let one `$(taper grant ...)`
    collect them together, and the design would quietly become bearer again
    while every test still passed.

    --key-file is required rather than optional for the same reason: a token
    minted without one cannot be used, so there is no such thing as forgetting.

    verified-by: tests/test_integration.py::TestProvingKeyDelivery::test_stdout_carries_the_token_and_no_key_material
    verified-by: tests/test_integration.py::TestProvingKeyDelivery::test_the_key_file_is_required
    """
    from .pop import PopError, write_proving_key

    # An OIDC login decides three things the command line otherwise asserts:
    # which policy, for whom, and how long at most. Done before anything
    # else, so a refused token never reaches the minting code.
    authorized = _idp_authorize(args) if getattr(args, "id_token", None) else None
    if authorized is not None:
        args.policy = str(authorized.rule.policy)
    elif args.policy is None:
        sys.exit(f"{RED}nothing to mint:{OFF} name a policy file, or --id-token FILE "
                 f"to let {IDP_MAP} decide which policy this person's group allows.")

    # Configuration the agent can write is not configuration. Refuse a
    # policy file or an ops directory the agent's uid owns or anyone can
    # write; --allow-writable-config warns instead, for a laptop checkout.
    # verified-by: tests/test_integration.py::TestConfigOwnership::test_a_world_writable_policy_is_refused_at_mint
    from .hardening import WritableConfig, require as _require_owned
    try:
        _require_owned([Path(args.policy).expanduser(), OPS], None,
                       allow_writable=args.allow_writable_config, what="the policy or ops directory",
                       warn=lambda m: print(f"{YELLOW}!{OFF} {m}", file=sys.stderr))
    except WritableConfig as exc:
        sys.exit(f"{RED}refused:{OFF} {exc}")

    policy = json.loads(Path(args.policy).read_text())
    caps = caps_from_json(policy["capabilities"])
    ttl = parse_duration(args.ttl)
    # The subject is who this authority acts FOR - a human, in whatever form
    # the identity provider names them. The flag wins over the policy file so
    # one policy can be minted for many people. Neither is required; a token
    # with no subject is recorded as acting for nobody in particular, and
    # inspect says so, because that is the honest description of it.
    subject = args.subject if args.subject is not None else policy.get("subject", "")
    # Which workload may hold this authority. The flag wins over the policy
    # file, as --subject does, so one policy can be minted for several.
    workload = args.workload if args.workload is not None else policy.get("workload", "")
    if authorized is not None:
        # The provider's answer wins over both. The subject is the claim the
        # mapping names, never a flag; the TTL is the smaller of what was
        # asked for and what the rule allows; the workload is the rule's when
        # it names one. A ceiling that can be raised from the command line is
        # not a ceiling.
        # verified-by: tests/test_taper.py::TestIdP::test_a_token_mints_the_policy_its_group_maps_to
        subject = authorized.subject
        if authorized.rule.workload:
            workload = authorized.rule.workload
        if authorized.rule.max_ttl is not None and ttl > authorized.rule.max_ttl:
            print(f"{YELLOW}!{OFF} {args.ttl} exceeds the ceiling for group "
                  f"{authorized.rule.group}; minting for "
                  f"{int(authorized.rule.max_ttl)}s instead", file=sys.stderr)
            ttl = authorized.rule.max_ttl
    # Condition 4 of DESIGN.md §7: the grant commits to the definition of every
    # declared operation it names. An operation nobody serves is minted anyway
    # - the broker refuses it, fail closed - but the operator is told now.
    # verified-by: tests/test_integration.py::TestDeclaredCLI::test_grant_commits_to_the_definition
    from . import ops as _ops
    catalog = _catalog(fatal=True)
    hashes = catalog.hashes()
    definitions = {name: hashes[name] for name in caps if name in hashes}
    for name in sorted(caps):
        if name not in _ops.REGISTRY:
            print(f"{YELLOW}!{OFF} {name}: no built-in or declared operation by that "
                  f"name; the broker will refuse it. Declare it in {OPS}.",
                  file=sys.stderr)
        # verified-by: tests/test_taper.py::TestBoundText::test_a_grant_that_constrains_a_text_field_is_refused
        from .broker import GRANT_ONLY_ATTRIBUTES
        unchecked = sorted(set(caps[name]) - set(_ops.POLICY_ATTRIBUTES.get(name, ()))
                           - GRANT_ONLY_ATTRIBUTES)
        if unchecked and name in _ops.POLICY_ATTRIBUTES:
            sys.exit(f"{RED}refused:{OFF} the policy constrains {name}."
                     f"{', '.join(unchecked)}, which the broker never checks (a text "
                     f"field is content, not an attribute). Remove the constraint, or "
                     f"make the field a string with a pattern if it chooses a target.")
    signer, root_pub, how = root_signer()
    try:
        token = Token.issue(None, caps, ttl_seconds=ttl,
                            note=policy.get("note", ""), subject=subject,
                            definitions=definitions, signer=signer, root_pub=root_pub,
                            workload=workload)
    except ChainError as exc:
        sys.exit(str(exc))
    from .rootkey import AgentError

    key = token.proving_key()
    if key is None:                        # cannot happen for a freshly issued token
        sys.exit("issued token carries no proving key")
    try:
        path = write_proving_key(key, Path(args.key_file).expanduser())
    except PopError as exc:
        sys.exit(str(exc))

    # An IdP-driven mint goes on the tape. `taper grant` is otherwise silent,
    # and deliberately so - a mint from a policy file is an operator act with
    # a shell history. A mint from an identity provider is an automated act
    # whose only account of itself is this record.
    # verified-by: tests/test_integration.py::TestIdPCLI::test_an_idp_mint_is_recorded_on_the_audit_log
    if authorized is not None:
        body = authorized.as_record(_sha256_file(Path(args.policy).expanduser()))
        body.update({"t": round(time.time(), 3), "ttl": int(ttl),
                     "revocation_id": token.revocation_ids()[0]})
        AuditLog(AUDIT).append(body)
        print(f"{DIM}# recorded on {AUDIT}: {authorized.subject} authenticated by "
              f"{authorized.issuer}, group {authorized.rule.group}{OFF}", file=sys.stderr)

    # stdout: the token, and nothing else. Everything below is stderr, so that
    # `taper grant p.json --key-file k > token.txt` captures only the token.
    print(token.serialize())
    print(f"{DIM}# expires in {args.ttl}, revocation id "
          f"{token.revocation_ids()[0]}; signed by {how}{OFF}", file=sys.stderr)
    if subject:
        print(f"{DIM}# acts for {subject}; every narrowing inherits that and "
              f"none can change it{OFF}", file=sys.stderr)
    else:
        print(f"{YELLOW}!{OFF} no subject: this token acts for nobody in "
              f"particular. --subject names the human it is issued for.",
              file=sys.stderr)
    print(f"{GREEN}proving key{OFF} written to {path} (0600)", file=sys.stderr)
    print(f"{DIM}# point the caller at it with TAPER_KEY_FILE={path}{OFF}",
          file=sys.stderr)
    print(f"{DIM}# the key is not printed anywhere and cannot be recovered from "
          f"the token — keep it, or mint again{OFF}", file=sys.stderr)
    if definitions:
        print(f"{DIM}# commits to the definition of {', '.join(sorted(definitions))}; "
              f"an edited file is refused until re-minted{OFF}", file=sys.stderr)
    if workload:
        print(f"{DIM}# may be held only by {workload}, attested by SPIFFE; the broker "
              f"needs TAPER_SPIFFE_BUNDLE to check{OFF}", file=sys.stderr)
        if workload.count("/") <= 2 or workload == workload.split("//")[0] + "//" + \
                workload.split("//")[1].split("/")[0] + "/*":
            print(f"{YELLOW}!{OFF} {workload} matches every workload in the trust "
                  f"domain; name the path the agent runs as.", file=sys.stderr)
    else:
        print(f"{DIM}# no workload named: any process holding the token and its key "
              f"may use it. --workload spiffe://… binds it to an attested one{OFF}",
              file=sys.stderr)
    _warn_layer1_only(caps, catalog)
    _warn_policy_pressure(caps)
    return 0


def cmd_narrow(args) -> int:
    token = Token.deserialize(args.token)
    # A received token carries no ephemeral key, so narrowing must be done by
    # whoever created the last block. This path exists for the holder process.
    print(f"{RED}cannot narrow a serialized token{OFF}", file=sys.stderr)
    print(f"{DIM}Attenuation happens in-process, by the holder, before handing "
          f"the token to a subagent. See Token.attenuate() — the ephemeral "
          f"signing key is deliberately never written to the wire format.{OFF}",
          file=sys.stderr)
    _ = token
    return 1


def cmd_inspect(args) -> int:
    try:
        token = Token.deserialize(args.token)
        caps = verify(token, load_root_public())
    except ChainError as exc:
        print(f"{RED}invalid:{OFF} {exc}")
        return 1
    except Exception as exc:                            # noqa: BLE001
        print(f"{RED}unreadable:{OFF} {exc}")
        return 1

    import time
    print(f"{BOLD}blocks{OFF}  {len(token.blocks)}")
    for block in token.blocks:
        label = block.note or "(no note)"
        print(f"  {block.index}. {label}  {DIM}id={token.revocation_ids()[block.index]}{OFF}")
    remaining = int(token.expires_at() - time.time())
    colour = GREEN if remaining > 0 else RED
    print(f"\n{BOLD}expires{OFF} in {colour}{remaining}s{OFF}")
    if token.workload():
        print(f"{BOLD}held by{OFF} {token.workload()}  {DIM}(root-signed; the broker "
              f"refuses any caller SPIFFE does not attest as this){OFF}")
    if token.subject():
        print(f"{BOLD}acts for{OFF} {token.subject()}  {DIM}(root-signed; "
              f"inherited by every block){OFF}")
    else:
        print(f"{BOLD}acts for{OFF} {YELLOW}nobody in particular{OFF}  "
              f"{DIM}(no subject was named at mint){OFF}")
    print(f"\n{BOLD}effective capabilities{OFF}  {DIM}(intersection of all blocks){OFF}")
    print(json.dumps(caps_to_json(caps), indent=2))
    catalog = _catalog(fatal=False)
    definitions = token.definitions()
    if definitions:
        print(f"\n{BOLD}definitions{OFF}  {DIM}(root-signed; the broker refuses an "
              f"operation whose file no longer matches){OFF}")
        known = catalog.hashes()
        for name, digest in sorted(definitions.items()):
            if name not in known:
                state = f"{YELLOW}not declared here{OFF}"
            elif known[name] == digest:
                state = f"{GREEN}matches{OFF}"
            else:
                state = f"{RED}changed since mint{OFF}"
            print(f"  {name}  {DIM}{digest[:16]}{OFF}  {state}")
    _warn_layer1_only(caps, catalog)
    _warn_policy_pressure(caps)
    return 0




# ------------------------------------------------------------------ the root key

def cmd_root_status(args) -> int:
    """The trust set, the signing key, and what the agent holds."""
    from .rootkey import SSHAgent, AgentError, kid_of
    trust = load_root_public()
    signing = None
    if ROOT_KEY.is_file():
        try:
            signing = kid_of(load_root_private().public_key())
        except SystemExit:
            signing = None
    import datetime as _dt
    print(f"{BOLD}trusted roots{OFF}  {DIM}({ROOT_PUB}){OFF}")
    for kid in trust.keys:
        tag = f"  {GREEN}signing key{OFF}" if kid == signing else ""
        prev = HOME / f"root.key.{kid}.retired"
        print(f"  {kid}{tag}")
    if signing is None:
        print(f"  {YELLOW}no signing key on disk{OFF} — mint with TAPER_ROOT_AGENT=1, "
              f"or this host only verifies")
    if getattr(args, "agent", False):
        try:
            held = SSHAgent().keys()
        except AgentError as exc:
            print(f"{YELLOW}agent:{OFF} {exc}")
            return 0
        print(f"\n{BOLD}ssh-agent{OFF}  {DIM}({os.environ.get('SSH_AUTH_SOCK')}){OFF}")
        for pub, comment in held:
            k = kid_of(pub)
            mark = f"{GREEN}in the trust set{OFF}" if k in trust.keys else f"{DIM}not trusted{OFF}"
            print(f"  {k}  {comment}  {mark}")
        if not held:
            print(f"  {DIM}no Ed25519 keys{OFF}")
    return 0


def cmd_root_rotate(args) -> int:
    """A new signing key; the old public key stays trusted until retired.

    Grants minted before this keep verifying. Grants minted after are signed
    by the new key. Restart the broker (and the tower) so they read the new
    trust set; until they do, new grants fail with "not trusted".
    """
    from .rootkey import TrustSet, kid_of
    trust = load_root_public()
    if args.agent_key:
        # Rotate TO a key an agent holds: no private key lands on disk.
        from .rootkey import SSHAgent, AgentError
        try:
            held = {kid_of(p): p for p, _ in SSHAgent().keys()}
        except AgentError as exc:
            sys.exit(str(exc))
        pub = held.get(args.agent_key)
        if pub is None:
            sys.exit(f"the agent holds no Ed25519 key with kid {args.agent_key}; "
                     f"`taper root status --agent` lists them")
        new_kid = kid_of(pub)
        if ROOT_KEY.is_file():
            old_kid = kid_of(load_root_private().public_key())
            ROOT_KEY.rename(HOME / f"root.key.{old_kid}.previous")
        print(f"{GREEN}signing key is now the agent's{OFF} {new_kid}; set TAPER_ROOT_AGENT=1 to mint")
    else:
        new = Ed25519PrivateKey.generate()
        pub = new.public_key()
        new_kid = kid_of(pub)
        if ROOT_KEY.is_file():
            old_kid = kid_of(load_root_private().public_key())
            ROOT_KEY.rename(HOME / f"root.key.{old_kid}.previous")
            print(f"{DIM}previous signing key moved to root.key.{old_kid}.previous — "
                  f"delete it once every grant it signed has expired{OFF}")
        fd = os.open(ROOT_KEY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(new.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        print(f"{GREEN}new signing key{OFF} {new_kid} at {ROOT_KEY} (0600)")
    trust.keys[new_kid] = pub
    trust.save(ROOT_PUB)
    print(f"trust set now: {', '.join(trust.keys)}")
    print(f"{YELLOW}restart the broker{OFF} (and the tower) so they read {ROOT_PUB}; "
          f"grants signed by the old key keep verifying until `taper root retire <kid>`")
    return 0


def cmd_root_retire(args) -> int:
    """Drop a public key from the trust set. Every chain it signed stops
    verifying at the next broker start. Deliberate, and the only way to
    make a stolen root key worthless."""
    from .rootkey import kid_of
    trust = load_root_public()
    if args.kid not in trust.keys:
        sys.exit(f"{args.kid} is not in the trust set: {', '.join(trust.keys)}")
    if ROOT_KEY.is_file() and kid_of(load_root_private().public_key()) == args.kid \
            and not args.force:
        sys.exit(f"{args.kid} is the current signing key; `taper root rotate` first, "
                 f"or --force to leave this host unable to mint")
    if len(trust.keys) == 1 and not args.force:
        sys.exit("that is the only trusted root; retiring it leaves nothing that "
                 "verifies. --force if that is what you want")
    del trust.keys[args.kid]
    trust.save(ROOT_PUB)
    prev = HOME / f"root.key.{args.kid}.previous"
    if prev.is_file():
        prev.unlink()
        print(f"{DIM}deleted {prev}{OFF}")
    print(f"{GREEN}retired{OFF} {args.kid}; trust set now: {', '.join(trust.keys)}")
    print(f"{YELLOW}restart the broker{OFF} — every chain {args.kid} signed is refused from then on")
    return 0


# ------------------------------------------------------------ declared operations

def cmd_ops_list(args) -> int:
    """Every operation the broker here would serve: the built-in five and the
    declared ones, with what enforces each on the target."""
    from . import ops as _ops

    catalog = _catalog(fatal=False)
    print(f"{BOLD}built-in{OFF}")
    for name in sorted(_ops.BUILTIN):
        print(f"  {name:<18} {DIM}{_ops.get(name).summary}{OFF}")
    print(f"\n{BOLD}declared{OFF}  {DIM}({OPS}){OFF}")
    if not catalog.declarations:
        print(f"  {DIM}none. A declaration is one JSON file; `taper ops example` "
              f"prints one.{OFF}")
    for name, decl in sorted(catalog.declarations.items()):
        l2 = (f"{YELLOW}layer 1 only{OFF}" if decl.layer1_only()
              else f"{GREEN}layer 2:{OFF} {decl.layer2.enforced_by}")
        print(f"  {name:<18} {decl.kind:<8} {DIM}{decl.definition_hash()[:12]}{OFF}  {l2}")
        print(f"  {'':<18} {DIM}{decl.summary}{OFF}")
    for line in catalog.warnings:
        print(f"{YELLOW}!{OFF} {line}", file=sys.stderr)
    return 1 if catalog.errors else 0


def cmd_ops_check(args) -> int:
    """Compile one file, or every file in the directory, and say exactly why
    any of them is refused. The same compiler the broker runs."""
    from .declared import SpecError, load_dir, load_file

    targets = [Path(t).expanduser() for t in (args.path or [str(OPS)])]
    failed = 0
    for target in targets:
        if target.is_dir():
            catalog = load_dir(target)
            for name, decl in sorted(catalog.declarations.items()):
                print(f"{GREEN}ok{OFF}  {decl.source}  {name}  "
                      f"{DIM}{decl.definition_hash()[:12]}{OFF}")
            for line in catalog.warnings:
                print(f"{YELLOW}!{OFF}   {line}")
            for line in catalog.errors:
                print(f"{RED}refused{OFF}  {line}")
            failed += len(catalog.errors)
            continue
        try:
            decl = load_file(target)
        except (SpecError, OSError) as exc:
            print(f"{RED}refused{OFF}  {exc}")
            failed += 1
            continue
        print(f"{GREEN}ok{OFF}  {target}  {decl.name}  {DIM}{decl.definition_hash()}{OFF}")
        for line in decl.warnings:
            print(f"{YELLOW}!{OFF}   {line}")
    return 1 if failed else 0


EXAMPLE_DECLARATION = {
    "operation": "kubectl.get",
    "summary": "List one kind of resource in one namespace, as JSON. Read-only.",
    "kind": "process",
    "fields": {
        "namespace": {"type": "string",
                      "pattern": "[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?",
                      "describe": "the namespace; policy names which"},
        "resource": {"type": "string",
                     "enum": ["pods", "deployments", "services", "configmaps", "jobs"]},
        "name": {"type": "string", "required": False,
                 "pattern": "[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?",
                 "describe": "one object, or all of the kind when absent"},
    },
    "argv": ["kubectl", "get", "{resource}", "{name}", "--namespace", "{namespace}",
             "--output", "json"],
    "secrets": {"env": {"KUBECONFIG": {"file": "kube.config"}}},
    "layer2": {
        "enforced_by": "Kubernetes RBAC: the kubeconfig's ServiceAccount is bound "
                       "to a Role with get and list only, on the listed kinds.",
        "check": "kubectl auth can-i delete pods --namespace <ns>  ->  no",
    },
}


def cmd_ops_example(args) -> int:
    print(json.dumps(EXAMPLE_DECLARATION, indent=2))
    return 0


# ------------------------------------------------------------ identity provider

EXAMPLE_MAPPING = {
    "issuer": "https://login.example.com/",
    "audience": "taper",
    "subject_claim": "email",
    "groups_claim": "groups",
    "max_age_days": 7,
    "rules": [
        {"group": "sre", "policy": "/etc/taper/sre.json", "max_ttl": "8h",
         "workload": "spiffe://example.org/agent/deploy"},
        {"group": "dev", "policy": "/etc/taper/dev.json", "max_ttl": "1h"},
    ],
}


def cmd_idp_example(args) -> int:
    print(json.dumps(EXAMPLE_MAPPING, indent=2))
    print(f"{DIM}# write it to {IDP_MAP}, root-owned 0644, beside the policies it "
          f"names; then `taper idp refresh`{OFF}", file=sys.stderr)
    return 0


def cmd_idp_check(args) -> int:
    """What would mint, and what would stop it - read from the same two files
    the mint reads, so this answers for the mint and not for a copy of it.

    verified-by: tests/test_integration.py::TestIdPCLI::test_check_names_every_rule_and_the_key_set_age
    """
    from .idp import IdPError, Mapping, jwks_age_days, load_jwks

    ok = True
    try:
        mapping = Mapping.load(IDP_MAP)
    except IdPError as exc:
        print(f"{RED}mapping{OFF}  {exc}")
        print(f"{DIM}# `taper idp example` prints one{OFF}")
        return 1
    print(f"{BOLD}mapping{OFF}   {IDP_MAP}")
    print(f"{BOLD}issuer{OFF}    {mapping.issuer}")
    print(f"{BOLD}audience{OFF}  {mapping.audience}")
    print(f"{BOLD}subject{OFF}   the {mapping.subject_claim!r} claim; groups from "
          f"{mapping.groups_claim!r}")

    try:
        keys = load_jwks(IDP_JWKS)
        age = jwks_age_days(IDP_JWKS)
        colour = RED if age > mapping.max_age_days else GREEN
        print(f"{BOLD}key set{OFF}   {len(keys)} key(s), {colour}{age:.1f} days old"
              f"{OFF} (max {mapping.max_age_days:g})")
        if age > mapping.max_age_days:
            print(f"{RED}!{OFF} stale: every mint is refused until `taper idp refresh`")
            ok = False
        for kid, (_, jwk) in sorted(keys.items()):
            print(f"  {DIM}{kid}{OFF}  {jwk.get('kty')} {jwk.get('alg') or jwk.get('crv') or ''}")
    except IdPError as exc:
        print(f"{RED}key set{OFF}   {exc}")
        ok = False

    print(f"\n{BOLD}rules{OFF}  {DIM}(first match wins, in this order){OFF}")
    for rule in mapping.rules:
        ttl = f"≤{int(rule.max_ttl)}s" if rule.max_ttl is not None else f"{YELLOW}no ceiling{OFF}"
        print(f"  {rule.group:<16} {rule.policy}  {DIM}{ttl}{OFF}"
              + (f"  {DIM}held by {rule.workload}{OFF}" if rule.workload else ""))
        if not rule.policy.is_file():
            print(f"    {RED}!{OFF} no such policy file; this group could authenticate "
                  f"and still not mint")
            ok = False
        # Both are worth saying, and a missing file is not a reason to stop
        # saying the other: a rule can be broken and unbounded at once.
        if rule.max_ttl is None:
            print(f"    {YELLOW}!{OFF} no max_ttl: --ttl on the command line is the only "
                  f"limit, and that is the person's to choose")
    from .hardening import check_tree
    reasons = check_tree(IDP_MAP, None) + check_tree(IDP_JWKS, None)
    if reasons:
        print(f"\n{RED}writable configuration{OFF}")
        for reason in reasons:
            print(f"  {reason}")
        ok = False
    if IDP_SEEN.is_file():
        try:
            spent = len(json.loads(IDP_SEEN.read_text()))
            print(f"\n{DIM}# {spent} unexpired ID token(s) already spent, in {IDP_SEEN}{OFF}")
        except ValueError:
            pass
    return 0 if ok else 1


def cmd_idp_refresh(args) -> int:
    """Fetch the discovery document and the key set, and pin them.

    Run by an operator, never by the mint: the host that holds the root key
    does not make an outbound request while signing. A refresh that would
    drop a key stops and says so, because that is how a provider's rotation
    looks halfway through and how an attacker's would look all the way.

    verified-by: tests/test_integration.py::TestIdPCLI::test_refresh_pins_the_key_set_and_refuses_to_drop_a_key
    """
    from .idp import IdPError, Mapping, fetch_jwks

    try:
        mapping = Mapping.load(IDP_MAP)
    except IdPError as exc:
        sys.exit(f"{RED}{exc}{OFF}")
    try:
        doc = fetch_jwks(mapping.issuer)
    except IdPError as exc:
        sys.exit(f"{RED}refused:{OFF} {exc}")
    except Exception as exc:                                   # noqa: BLE001
        sys.exit(f"{RED}cannot reach {mapping.issuer}:{OFF} {exc}")

    fresh = {k.get("kid") for k in doc["keys"] if k.get("kid")}
    if IDP_JWKS.is_file():
        try:
            old = {k.get("kid") for k in json.loads(IDP_JWKS.read_text()).get("keys", [])
                   if k.get("kid")}
        except ValueError:
            old = set()
        dropped = old - fresh
        if dropped and not args.force:
            print(f"{RED}refused:{OFF} the provider no longer publishes "
                  f"{', '.join(sorted(dropped))}.", file=sys.stderr)
            print(f"{DIM}# Tokens signed by those keys stop verifying the moment this "
                  f"is written. That is correct after a rotation completes and wrong "
                  f"in the middle of one. --force when you mean it.{OFF}", file=sys.stderr)
            return 1
    IDP_JWKS.parent.mkdir(parents=True, exist_ok=True)
    tmp = IDP_JWKS.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True))
    os.replace(tmp, IDP_JWKS)
    os.chmod(IDP_JWKS, 0o644)
    print(f"{GREEN}pinned{OFF} {len(fresh)} key(s) from {mapping.issuer} to {IDP_JWKS}")
    print(f"{DIM}# the mint reads this file and never the network; refresh again "
          f"within {mapping.max_age_days:g} days or mints are refused{OFF}", file=sys.stderr)
    return 0


def cmd_coverage(args) -> int:
    """Which of an agent's actual commands the operations here cover.

    Input: one command per line - a tool list, a transcript's commands, a
    shell history. Output: each line with the operation that would carry it,
    or nothing. The match is by program and leading literals only; it says
    an operation EXISTS for the command's shape, not that a grant permits
    the values. That is the adoption question - "will this cover what my
    agent does?" - answered before anything is installed.
    verified-by: tests/test_integration.py::TestDeclaredCLI::test_coverage_names_the_operation_or_the_gap
    """
    import shlex
    from . import ops as _ops

    catalog = _catalog(fatal=False)
    def leading(template: list[str]) -> list[str]:
        # the program and the literal words before the first field: the
        # verb of the operation, which is what a command line is matched on.
        # Flags after that vary by spelling (-n, --namespace) and are not.
        out = []
        for element in template:
            if element.startswith("{") or element.startswith("-"):
                break
            out.append(element)
        return out

    shapes: list[tuple[str, list[str]]] = []
    for name, decl in catalog.declarations.items():
        spec = decl.spec
        if decl.kind == "process":
            shapes.append((name, leading(spec["argv"])))
        elif decl.kind == "ssh":
            shapes.append((name, leading([spec["program"], *spec.get("args", [])])))
    builtin_programs = {"ssh": "ssh.exec", "psql": "pg.query", "curl": "http.request",
                        "wget": "http.request", "http": "http.request"}

    text = Path(args.file).expanduser().read_text() if args.file != "-" else sys.stdin.read()
    covered = gaps = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            words = line.split()
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        hit = None
        for name, leading in shapes:
            if not leading or leading[0].rsplit("/", 1)[-1] != program:
                continue
            # every literal of the shape must appear, in order, in the line
            pos, ok = 0, True
            for lit in leading:
                try:
                    pos = words.index(lit, pos) + 1
                except ValueError:
                    ok = False
                    break
            if ok:
                hit = name
                break
        if hit is None and program in builtin_programs:
            hit = builtin_programs[program]
        if hit:
            covered += 1
            print(f"{GREEN}{hit:<18}{OFF} {line}")
        else:
            gaps += 1
            print(f"{RED}{'-':<18}{OFF} {line}")
    total = covered + gaps
    if total:
        print(f"\n{BOLD}{covered} of {total}{OFF} covered; {gaps} "
              f"{'gap' if gaps == 1 else 'gaps'}. A gap is one JSON file: "
              f"`taper ops example`.", file=sys.stderr)
    return 0 if gaps == 0 else 1


# ------------------------------------------------------------------ certificates

SHIM_PATH = "/usr/local/libexec/taper-shim"


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    """ssh-keygen, always as an argv array and never through a shell.

    Same rule as execute.py: there is no command string anywhere in this file
    for anything to be smuggled into.
    """
    return subprocess.run(argv, capture_output=True, text=True, shell=False,
                          timeout=60)


def cert_validity(cert: Path) -> tuple[Optional[datetime], Optional[datetime]]:
    """(from, to) for a certificate, or (None, None) if it cannot be read.

    ssh-keygen prints local time with no offset, so these are naive datetimes in
    the local zone and are compared against datetime.now() — never utcnow(),
    which would be wrong by the offset and silently so.
    """
    if not cert.is_file():
        return None, None
    result = _run(["ssh-keygen", "-L", "-f", str(cert)])
    if result.returncode != 0:
        return None, None
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("Valid:"):
            continue
        if "forever" in line:
            return datetime.min, datetime.max
        try:
            _, _, rest = line.partition("from ")
            start, _, end = rest.partition(" to ")
            return (datetime.strptime(start.strip(), "%Y-%m-%dT%H:%M:%S"),
                    datetime.strptime(end.strip(), "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            return None, None
    return None, None


def cmd_cert_status(args) -> int:
    """What the broker is holding, and how long it has left."""
    cert = SECRETS / "ssh.cert.pub"
    start, end = cert_validity(cert)
    if end is None:
        print(f"{RED}no readable certificate{OFF} at {cert}")
        print(f"{DIM}# run as the broker user, e.g. "
              f"sudo -u taper-broker TAPER_HOME=/home/taper-broker/.taper "
              f"taper cert status{OFF}")
        return 2

    remaining = (end - datetime.now()).total_seconds()
    colour = GREEN if remaining > 900 else (YELLOW if remaining > 0 else RED)
    print(f"{BOLD}certificate{OFF} {cert}")
    print(f"  valid from  {start}")
    print(f"  valid until {end}")
    if remaining > 0:
        print(f"  {colour}{int(remaining // 60)}m {int(remaining % 60)}s "
              f"remaining{OFF}")
        return 0
    print(f"  {RED}expired {int(-remaining // 60)}m ago{OFF}")
    return 1


def cmd_cert_renew(args) -> int:
    """Issue a fresh certificate into the vault, in one command.

    This exists because renewing by hand is four steps (keygen, sign, load into
    the vault, delete the copy on disk), the third of which needs the broker's
    uid — so it gets skipped, and an expired certificate becomes the first thing
    blocking the morning. A command that can be put behind a timer does not.

    Must run as the user that owns the vault: the CA private key is 0600 in
    there, and the certificate has to land in the same place.

    verified-by: tests/test_integration.py::TestCertRenew::test_renew_installs_both_halves_at_0600
    verified-by: tests/test_integration.py::TestCertRenew::test_the_certificate_grants_nothing_it_was_not_asked_to
    verified-by: tests/test_integration.py::TestCertRenew::test_the_private_key_never_reaches_stdout
    verified-by: tests/test_integration.py::TestCertRenew::test_no_copy_of_the_key_is_left_on_disk
    verified-by: tests/test_integration.py::TestCertRenew::test_the_lifetime_is_what_was_asked_for
    verified-by: tests/test_integration.py::TestCertRenew::test_if_expiring_within_is_a_no_op_while_time_remains
    """
    if not CA.is_file():
        print(f"{RED}no CA private key{OFF} at {CA}", file=sys.stderr)
        print(f"{DIM}# the CA lives in the broker's vault. Run as that user:{OFF}",
              file=sys.stderr)
        print(f"{DIM}#   sudo -u taper-broker TAPER_HOME=/home/taper-broker/.taper "
              f"taper cert renew{OFF}", file=sys.stderr)
        return 2

    cert = SECRETS / "ssh.cert.pub"
    if args.if_expiring_within is not None:
        _, end = cert_validity(cert)
        if end is not None:
            left = (end - datetime.now()).total_seconds()
            if left > args.if_expiring_within * 60:
                print(f"{DIM}certificate has {int(left // 60)}m left, more than "
                      f"{args.if_expiring_within}m — nothing to do{OFF}")
                return 0

    SECRETS.mkdir(parents=True, exist_ok=True)
    os.chmod(SECRETS, 0o700)

    # A private key must never exist in a world- or group-readable place, not
    # even for the moment between writing and moving it. mkdtemp is 0700.
    # verified-by: tests/test_integration.py::TestCertRenew::test_no_copy_of_the_key_is_left_on_disk
    workdir = Path(tempfile.mkdtemp(prefix="taper-cert-"))
    key = workdir / "id"
    try:
        gen = _run(["ssh-keygen", "-t", "ed25519", "-f", str(key), "-N", "",
                    "-C", f"taper-{args.host}", "-q"])
        if gen.returncode != 0:
            print(f"{RED}ssh-keygen failed:{OFF} {gen.stderr.strip()}", file=sys.stderr)
            return 1

        # -O clear drops every default permission and nothing is granted back:
        # no pty, no forwarding, no agent. force-command pins the session to the
        # shim whatever the client asks for. Critical options make an older sshd
        # REFUSE a certificate it does not understand rather than ignore it.
        # verified-by: tests/test_integration.py::TestCertRenew::test_the_certificate_grants_nothing_it_was_not_asked_to
        sign = ["ssh-keygen", "-s", str(CA), "-I", f"taper-{int(time.time())}",
                "-n", args.principal, "-V", f"+{args.minutes}m",
                "-O", "clear", "-O", f"force-command={args.shim}"]
        if args.source_cidr:
            sign += ["-O", f"source-address={args.source_cidr}"]
        sign.append(str(key) + ".pub")
        signed = _run(sign)
        if signed.returncode != 0:
            print(f"{RED}signing failed:{OFF} {signed.stderr.strip()}", file=sys.stderr)
            return 1

        # Install both halves at 0600, created at that mode rather than chmod'd
        # afterwards. The private half is the whole asset.
        for src, dst in ((key, SECRETS / "ssh.cert"),
                         (Path(str(key) + "-cert.pub"), SECRETS / "ssh.cert.pub")):
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, src.read_bytes())
            finally:
                os.close(fd)
            os.chmod(dst, 0o600)
    finally:
        # The vault is meant to be the only copy that persists.
        shutil.rmtree(workdir, ignore_errors=True)

    # Read back what actually landed rather than trusting the exit statuses
    # above. A renewal that reports success while leaving the vault unchanged is
    # exactly the failure the timer exists to prevent, and it is the one a
    # functional check cannot see — the old certificate keeps working until it
    # does not. Anything wrong here exits non-zero so systemd marks the unit
    # failed and OnFailure fires.
    # verified-by: tests/test_integration.py::TestRenewalFailsLoudly::test_a_certificate_that_cannot_be_read_back_exits_non_zero
    # verified-by: tests/test_integration.py::TestRenewalFailsLoudly::test_a_vault_left_group_readable_exits_non_zero
    # verified-by: tests/test_integration.py::TestRenewalFailsLoudly::test_an_unwritable_vault_exits_non_zero
    # verified-by: tests/test_integration.py::TestRenewalFailsLoudly::test_a_ca_that_is_not_a_key_exits_non_zero
    cert = SECRETS / "ssh.cert.pub"
    key_path = SECRETS / "ssh.cert"
    start, end = cert_validity(cert)
    if end is None:
        print(f"{RED}renewal wrote a certificate that cannot be read back{OFF} "
              f"at {cert}", file=sys.stderr)
        return 1
    if end <= datetime.now():
        print(f"{RED}renewed certificate is already expired{OFF} (valid until "
              f"{end})", file=sys.stderr)
        return 1
    for path in (cert, key_path):
        if not path.is_file():
            print(f"{RED}missing after renewal:{OFF} {path}", file=sys.stderr)
            return 1
        if path.stat().st_mode & 0o077:
            print(f"{RED}{path} is readable by others{OFF} "
                  f"({oct(path.stat().st_mode & 0o777)})", file=sys.stderr)
            return 1

    print(f"{GREEN}certificate renewed{OFF}")
    print(f"  principal  {args.principal}")
    print(f"  command    {args.shim}")
    if args.source_cidr:
        print(f"  from       {args.source_cidr}")
    print(f"  valid until {end}  {DIM}({args.minutes}m){OFF}")
    print(f"{DIM}# the broker picks this up on its next request — no restart "
          f"needed, the vault is read per call{OFF}")

    # The alarm has to be able to turn itself off. Every check above has passed,
    # so whatever the last failure was, it is not true now — and a marker that
    # only ever gets written makes doctor report FAILED forever, which is a
    # warning people learn to scroll past. Cleared here rather than in the unit
    # so a renewal by hand clears it too.
    #
    # Best effort on purpose: the certificate IS renewed by this point, and
    # failing the command over a stale marker would turn a good renewal into a
    # unit failure that writes the marker straight back.
    # verified-by: tests/test_integration.py::TestCertRenew::test_a_successful_renewal_clears_the_failure_marker
    try:
        CERT_RENEW_FAILED.unlink()
        print(f"{DIM}# cleared {CERT_RENEW_FAILED}{OFF}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        print(f"{YELLOW}!{OFF} renewed, but could not clear {CERT_RENEW_FAILED}: "
              f"{exc} — doctor will keep reporting a failure that is over",
              file=sys.stderr)
    return 0


def cmd_audit_forward(args) -> int:
    """Ship the tape. See taper/forward.py for the targets and the alert set."""
    from .forward import ALERTS, Forwarder, make_sink
    from .secrets import default_provider
    token = default_provider().get("audit.forward.token") if args.forward.startswith("http") else None
    try:
        sink = make_sink(args.forward, token)
    except ValueError as exc:
        sys.exit(str(exc))
    cursor = Path(args.cursor) if args.cursor else AUDIT.with_suffix(".jsonl.cursor")
    fw = Forwarder(AUDIT, cursor, sink, alerts=not args.no_alerts)
    if args.follow:
        print(f"{DIM}forwarding {AUDIT} to {args.forward}; alerts: "
              f"{'off' if args.no_alerts else ', '.join(ALERTS)}{OFF}", file=sys.stderr)
        try:
            fw.follow()
        except KeyboardInterrupt:
            pass
    else:
        n = fw.once()
        print(f"{DIM}shipped {n} record{'s' if n != 1 else ''}, {fw.alerted} alert"
              f"{'s' if fw.alerted != 1 else ''}; cursor at {cursor}{OFF}", file=sys.stderr)
    return 0


def cmd_audit(args) -> int:
    if getattr(args, "forward", None):
        return cmd_audit_forward(args)
    log = AuditLog(AUDIT)
    if args.verify:
        intact, index = log.verify()
        if intact:
            count = sum(1 for _ in log.read())
            print(f"{GREEN}intact{OFF}  {count} records")
            return 0
        print(f"{RED}BROKEN{OFF} at record {index} — the log has been altered")
        return 1

    if args.refusals:
        return _print_refusals(summarize_refusals(log.read()))

    for record in log.read():
        body = record["body"]
        mark = f"{GREEN}allow{OFF}" if body["allowed"] else f"{RED}deny {OFF}"
        who = body.get("subject") or "-"
        print(f"{mark} {who:<20} {body['operation']:<14} {body.get('reason','')[:60]}")
    return 0


def _print_refusals(summary: dict) -> int:
    """The policy-pressure report.

    Four buckets, one of which matters for the design question: `policy` is a
    well-formed request from a legitimate task that the grant did not cover.
    Its share of all refusals, tracked over weeks, is the number DESIGN.md's
    second falsification criterion asks for. The report ends with the grouped
    view - which field, wanting which value, how many times - because that is
    what an operator changes, and a count alone is not actionable.

    verified-by: tests/test_integration.py::TestRefusalsReport::test_the_report_names_the_gap
    """
    total, refused = summary["decisions"], summary["refused"]
    print(f"{BOLD}decisions{OFF}  {total}   {GREEN}allowed{OFF} {summary['allowed']}   "
          f"{RED}refused{OFF} {refused}")
    if refused == 0:
        print(f"{DIM}no refusals recorded{OFF}")
        return 0
    print(f"\n{BOLD}refusals by kind{OFF}")
    for name in BUCKETS:
        count = summary["buckets"][name]
        if count == 0:
            continue
        share = 100 * count / refused
        mark = YELLOW if name == POLICY else RED if name == "invariant" else DIM
        print(f"  {mark}{name:<14}{OFF} {count:>5}  {DIM}{share:5.1f}%{OFF}")
    policy = summary["policy"]
    if not policy:
        print(f"\n{DIM}# no policy refusals: nothing legitimate fell outside a grant{OFF}")
        _print_invariant_refusals(summary)
        return 0
    print(f"\n{BOLD}policy pressure{OFF}  {DIM}(what a legitimate request wanted and "
          f"the grant did not cover){OFF}")
    for (op, field), entry in sorted(policy.items(), key=lambda kv: -kv[1]["count"]):
        print(f"  {YELLOW}{op}.{field}{OFF}  ×{entry['count']}")
        for wanted, n in sorted(entry["wanted"].items(), key=lambda kv: -kv[1]):
            print(f"      wanted {wanted}  ×{n}")
    print(f"{DIM}# a field that keeps appearing here is a grant that is too narrow "
          f"for the job, or a job the grant was never meant to cover. Decide "
          f"which. DESIGN.md, falsification item 2.{OFF}")
    _print_invariant_refusals(summary)
    return 0


def _print_invariant_refusals(summary: dict) -> None:
    inv = summary.get("invariants") or {}
    if not inv:
        return
    print(f"\n{BOLD}refused by the target{OFF}  {DIM}(the grant permitted it; the "
          f"resource's own invariants did not){OFF}")
    for (op, name), entry in sorted(inv.items(), key=lambda kv: -kv[1]["count"]):
        print(f"  {RED}{op}: {name}{OFF}  ×{entry['count']}")
        for subject, n in sorted(entry["subjects"].items(), key=lambda kv: -kv[1]):
            print(f"      on {subject}  ×{n}")
    print(f"{DIM}# these are not policy pressure. Read what the target said before "
          f"deciding whether the grant should name the invariant.{OFF}")


def cmd_doctor(args) -> int:
    problems = 0

    def check(ok: bool, good: str, bad: str) -> None:
        nonlocal problems
        if ok:
            print(f"  {GREEN}✓{OFF} {good}")
        else:
            print(f"  {RED}✗{OFF} {bad}")
            problems += 1

    print(f"{BOLD}taper doctor{OFF}\n" + "─" * 56)
    check(HOME.is_dir(), f"{HOME} exists", f"{HOME} missing — run: taper init")
    if HOME.is_dir():
        check(not (HOME.stat().st_mode & 0o077), f"{HOME} is 0700",
              f"{HOME} is world/group readable — chmod 700 {HOME}")
    vault = broker_vault()
    if not ROOT_KEY.is_file() and vault is not None:
        # Not a fault: this is exactly what a correctly split install looks
        # like from the agent's side. It gets its own branch because the
        # generic "run: taper init" below is actively wrong here, and doctor
        # is where an operator looks before they go hunting in error strings.
        # verified-by: tests/test_integration.py::TestMintHint::test_doctor_names_the_state_instead_of_calling_it_a_fault
        print(f"  {GREEN}✓{OFF} no root key here — it is in the broker's vault "
              f"at {vault}, which is correct")
        print(f"  {DIM}to mint a token, run the two-step mint "
              f"(`taper init` would fork the trust root):{OFF}")
        print(f"{DIM}{mint_procedure(indent='    ')}{OFF}")
    else:
        check(ROOT_KEY.is_file(), "root key present",
              "no root key — run: taper init")
    if ROOT_KEY.is_file():
        check(not (ROOT_KEY.stat().st_mode & 0o077), "root key is 0600",
              f"root key readable by others — chmod 600 {ROOT_KEY}")

    if SECRETS.is_dir():
        loose = [p for p in SECRETS.iterdir()
                 if p.is_file() and p.stat().st_mode & 0o077]
        check(not loose, f"{len(list(SECRETS.iterdir()))} secrets, all 0600",
              f"secrets readable by others: {[p.name for p in loose]}")

    # Which credentials a policy needs, against which the vault actually holds.
    # Without this the first sign of a missing secret is an agent failing at
    # execution time, on the far side of a socket, with the operator reading a
    # reason that names no cause. A grant is not usable just because it verifies.
    # verified-by: tests/test_integration.py::TestMintHint::test_doctor_names_policy_secrets_the_vault_lacks
    if getattr(args, "policy", None):
        from .secrets import default_provider

        adapters = _adapters(fatal=False)
        provider = default_provider()
        for policy_path in args.policy:
            path = Path(policy_path).expanduser()
            try:
                capabilities = json.loads(path.read_text()).get("capabilities", {})
            except (OSError, json.JSONDecodeError) as exc:
                check(False, "", f"cannot read policy {path}: {exc}")
                continue

            unknown = sorted(set(capabilities) - set(adapters))
            if unknown:
                check(False, "", f"{path.name}: no adapter serves {', '.join(unknown)}")

            refs: set[str] = set()
            for operation in capabilities:
                if operation in adapters:
                    refs |= adapters[operation].declared_secret_refs()

            if not refs:
                print(f"  {DIM}{path.name}: references no secrets{OFF}")
                continue

            missing, unusable = [], []
            for ref in sorted(refs):
                try:
                    # has(), not get(): a ref minted by token exchange is
                    # present when its `.oauth2` is, and doctor must not
                    # contact an issuer to find that out.
                    if not provider.has(ref):
                        missing.append(ref)
                except SecretUnreadable as exc:
                    unusable.append(f"{ref} ({exc})")
                except SecretNotFound:
                    missing.append(ref)

            check(not missing,
                  f"{path.name}: vault has all {len(refs)} referenced secret(s)",
                  f"{path.name}: referenced but not in this vault: "
                  f"{', '.join(missing)} — provision with: "
                  f"taper secret set {missing[0] if missing else '<ref>'}")
            for entry in unusable:
                check(False, "", f"{path.name}: {entry}")

    if AUDIT.is_file():
        intact, index = AuditLog(AUDIT).verify()
        check(intact, "audit chain intact", f"audit chain broken at record {index}")

    check(os.geteuid() != 0, "not running as root", "running as root — do not")

    # Configuration ownership: the policy and the ops directory belong to
    # root, not to the agent.
    from .hardening import check_tree
    agent_uids = None
    if getattr(args, "agent_user", None):
        import pwd as _pwd
        try:
            agent_uids = {_pwd.getpwnam(args.agent_user).pw_uid}
        except KeyError:
            agent_uids = None
    if OPS.exists():
        reasons = check_tree(OPS, agent_uids)
        check(not reasons, f"{OPS} is not writable by the agent",
              f"{OPS} is writable by the agent — the broker refuses to start: "
              + (reasons[0] if reasons else ""))
    for policy_path in (getattr(args, "policy", None) or ()):
        from .hardening import check_path
        reasons = check_path(Path(policy_path).expanduser(), agent_uids)
        check(not reasons, f"{policy_path} is not writable by the agent",
              f"{policy_path} is writable by the agent — `taper grant` refuses it: "
              + (reasons[0] if reasons else ""))

    # SPIFFE: is there a bundle, and does this host hold an SVID?
    from .spiffe import SpiffeError, bundle_path, load_bundle, load_files
    bp = bundle_path()
    if bp is not None:
        try:
            anchors = load_bundle(bp)
            check(True, f"SPIFFE trust bundle at {bp} ({len(anchors)} anchor"
                        f"{'s' if len(anchors) != 1 else ''})", "")
        except SpiffeError as exc:
            check(False, "", str(exc))
    if os.environ.get("TAPER_SVID_DIR", "").strip():
        try:
            files = load_files()
            check(True, f"SVID present: {files.spiffe_id}", "")
        except SpiffeError as exc:
            check(False, "", f"TAPER_SVID_DIR is set but: {exc}")

    # The identity provider, when one drives the mint. Silent where no
    # mapping exists: `--id-token` is one way to mint, not the only one.
    if IDP_MAP.is_file():
        from .idp import IdPError, Mapping, jwks_age_days, load_jwks
        try:
            mapping = Mapping.load(IDP_MAP)
            check(True, f"IdP mapping at {IDP_MAP}: {len(mapping.rules)} rule"
                        f"{'s' if len(mapping.rules) != 1 else ''} from {mapping.issuer}", "")
            unbounded = [r.group for r in mapping.rules if r.max_ttl is None]
            check(not unbounded, "every IdP rule names a max_ttl",
                  f"no max_ttl for {', '.join(unbounded)} — a person in that group "
                  f"chooses their own lifetime with --ttl")
            try:
                keys = load_jwks(IDP_JWKS)
                age = jwks_age_days(IDP_JWKS)
                check(age <= mapping.max_age_days,
                      f"pinned key set: {len(keys)} key(s), {age:.1f} days old",
                      f"the pinned key set is {age:.1f} days old and the mapping allows "
                      f"{mapping.max_age_days:g} — every IdP mint is refused: "
                      f"`taper idp refresh`")
            except IdPError as exc:
                check(False, "", str(exc))
            reasons = check_tree(IDP_MAP, agent_uids) + check_tree(IDP_JWKS, agent_uids)
            check(not reasons, f"{IDP_MAP.name} and its key set are not writable by "
                               f"the agent",
                  f"the IdP mapping decides which policy a login mints, and: "
                  + (reasons[0] if reasons else ""))
        except IdPError as exc:
            check(False, "", f"{IDP_MAP}: {exc}")

    # Declared operations: every file compiles, or the broker will not start.
    if OPS.is_dir():
        from .declared import load_dir
        catalog = load_dir(OPS)
        n = len(catalog.declarations)
        layer1 = sorted(d.name for d in catalog.declarations.values() if d.layer1_only())
        check(not catalog.errors,
              f"{n} declared operation{'s' if n != 1 else ''} in {OPS} compile"
              + (f"; layer 1 only: {', '.join(layer1)}" if layer1 else ""),
              f"{len(catalog.errors)} declared operation(s) in {OPS} refused — "
              f"the broker will not start: `taper ops check`")

    # Certificate validity, read from the certificate itself. Deliberately
    # independent of the renewal timer: two signals, so a timer that silently
    # stops firing is still caught by the thing an operator runs by hand. Only
    # meaningful where the vault is — run it as the broker user to see this.
    # verified-by: tests/test_integration.py::TestCertRenew::test_status_reports_remaining_life_and_exits_nonzero_when_absent
    cert = SECRETS / "ssh.cert.pub"
    if cert.is_file():
        _, expires = cert_validity(cert)
        if expires is None:
            check(False, "", f"{cert} is not a readable certificate")
        else:
            left = (expires - datetime.now()).total_seconds()
            check(left > 0,
                  f"certificate valid for {int(left // 60)}m more",
                  f"certificate EXPIRED {int(-left // 60)}m ago ({expires}) — "
                  f"run: taper cert renew")
            if 0 < left < 900:
                print(f"  {YELLOW}!{OFF} certificate expires in "
                      f"{int(left // 60)}m — is taper-cert-renew.timer running?")
    else:
        print(f"  {DIM}no certificate at {cert} — this is the agent's home, not "
              f"the broker's vault{OFF}")

    # The renewal timer's failure marker. Not a substitute for the check above:
    # that one asks the certificate, this one reports that a renewal already
    # failed. It lives in /run and is cleared when the broker restarts.
    marker = CERT_RENEW_FAILED
    if marker.exists():
        # The age matters: a marker older than the certificate in the vault is
        # a failure that has since been recovered from, and saying so is the
        # difference between an alarm and noise.
        age = int((time.time() - marker.stat().st_mtime) // 60)
        check(False, "", f"certificate renewal FAILED {age}m ago (marker at "
                         f"{marker}) — run: systemctl status "
                         f"taper-cert-renew.service. A successful `taper cert "
                         f"renew` clears this.")

    # The socket only exists while the broker runs; its absence is not a fault.
    sock = broker_socket()
    if sock.exists():
        mode = sock.stat().st_mode & 0o777
        check(not (mode & 0o007), f"broker socket is {oct(mode)}",
              f"broker socket is world-accessible ({oct(mode)}) — any local user "
              f"can spend your capabilities")
        # Whether there is separation is a question about the AGENT's uid, not
        # about whichever uid happens to be running doctor. Comparing against
        # the invoker made this fire every time doctor was run as taper-broker
        # — which is the documented way to run it, because that is where the
        # vault is. A warning that is guaranteed on the supported path is one
        # people learn to ignore.
        # verified-by: tests/test_integration.py::TestMintHint::test_doctor_compares_the_socket_owner_against_the_agent_not_the_invoker
        owner = sock.stat().st_uid
        agents = _agent_uids(getattr(args, "agent_user", None), sock.stat().st_gid)
        if agents:
            shared = sorted(agents & {owner})
            check(not shared,
                  f"socket owned by {_username(owner)}, agent is "
                  f"{', '.join(_username(u) for u in sorted(agents))} — "
                  f"separate uids",
                  f"the broker runs as {_username(owner)}, which is also the "
                  f"agent's uid — the vault is not actually out of reach")
        else:
            print(f"  {DIM}cannot tell which uid the agent runs as: no members "
                  f"in the socket's group ({_groupname(sock.stat().st_gid)}). "
                  f"Pass --agent-user NAME to check for separation.{OFF}")
    else:
        print(f"  {DIM}no broker socket at {sock} (not running, or in-process "
              f"mode){OFF}")

    print("─" * 56)
    if problems:
        print(f"{RED}{problems} problems{OFF}")
        return 1
    print(f"{GREEN}all clear{OFF}")
    return 0


def _agent_uids(explicit: Optional[str], socket_gid: int) -> set[int]:
    """Which uid(s) the agent runs as, without asking the running broker.

    `--agent-user` wins when given. Otherwise the socket's own group is the
    answer: the deployment puts the agent in that group and nothing else, which
    is what makes mode 0660 a gate rather than decoration (see
    scripts/setup-broker-user.sh). Supplementary members only — the broker's
    own primary group does not list it, which is exactly the distinction
    wanted here.
    """
    import grp
    import pwd

    if explicit:
        try:
            return {pwd.getpwnam(explicit).pw_uid}
        except KeyError:
            return set()
    try:
        members = grp.getgrgid(socket_gid).gr_mem
    except KeyError:
        return set()
    uids = set()
    for name in members:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            continue
    return uids


def _groupname(gid: int) -> str:
    import grp
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _username(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return "?"


def _spiffe_bundle():
    """The trust domain's CA certificates, when the operator gave them.
    None means a grant that names a workload is refused - "I cannot check"
    is not "it is fine"."""
    from .spiffe import SpiffeError, bundle_path, load_bundle
    path = bundle_path()
    if path is None:
        return None
    try:
        return load_bundle(path)
    except SpiffeError as exc:
        sys.exit(f"{RED}refused to start:{OFF} {exc}")


def _broker_and_executor(root_pub, adapters, audit_path, secrets, require_proof=True):
    """A plain Broker and Executor - or, when TAPER_TOWER or TAPER_TOWER_SOCKET
    is set and the tower package is installed, cleared ones. Tower is a
    separate track and an optional import; Taper without it is unchanged.

    require_proof defaults ON, as Broker's does. This is what `taper broker`
    runs; a default of False here made the daemon accept a token with no proof
    of possession, and only a tower behind it (when attached) noticed.

    The tower is attached when EITHER variable is set. Stage 2 is documented as
    TAPER_TOWER_SOCKET alone (README, setup-tower-user.sh, the unit file), and
    attach() honours the socket first - but this gate used to look at
    TAPER_TOWER only, so the documented setup started a plain broker with no
    tower and said nothing.

    verified-by: tests/test_tower.py::TestAttach::test_the_broker_command_attaches_with_the_socket_alone
    verified-by: tests/test_tower.py::TestAttach::test_the_broker_command_requires_proof_by_default
    """
    from .broker import Broker
    from .execute import Executor
    bundle = _spiffe_bundle()
    if os.environ.get("TAPER_TOWER", "").strip() or os.environ.get("TAPER_TOWER_SOCKET", "").strip():
        try:
            from tower.attach import attach
        except ImportError:
            sys.exit("TAPER_TOWER is set but the tower package is not installed")
        return attach(root_pub, adapters, audit_path, secrets, require_proof=require_proof,
                      spiffe_bundle=bundle)
    broker = Broker(root_pub=root_pub, adapters=adapters, audit_path=audit_path,
                    secrets=secrets.get, require_proof=require_proof,
                    spiffe_bundle=bundle)
    return broker, Executor(secrets), None


def cmd_broker(args) -> int:
    """The trusted half. Run this as the broker user, not as the agent."""
    from .adapters import default_adapters
    from .broker import Broker
    from .execute import Executor
    from .ipc import BrokerServer
    from .secrets import default_provider

    import pwd

    socket_path = Path(args.socket).expanduser()

    # Names are resolved here, once, at startup — never per connection. The gate
    # itself compares uids, because SO_PEERCRED reports a uid and a name is only
    # ever a lookup away from it. Resolving early also means a typo'd username is
    # a startup error rather than a silent deny-everything at 3am.
    allowed = set(args.allow_uid or ())
    for name in args.allow_user or ():
        try:
            allowed.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            sys.exit(f"no such user: {name!r} — --allow-user takes an account "
                     f"name that exists on this machine")
    allowed = allowed or None

    # verified-by: tests/test_integration.py::TestConfigOwnership::test_an_ops_directory_the_agent_owns_stops_the_broker
    from .hardening import WritableConfig, require as _require_owned
    try:
        _require_owned([OPS], allowed, allow_writable=args.allow_writable_config,
                       what="the declared-operations directory",
                       warn=lambda m: print(f"{YELLOW}!{OFF} {m}", file=sys.stderr))
    except WritableConfig as exc:
        sys.exit(f"{RED}refused to start:{OFF} {exc}")

    secrets = default_provider()
    broker, executor, tower = _broker_and_executor(
        load_root_public(), _adapters(), AUDIT, secrets)
    server = BrokerServer(
        broker, executor, socket_path,
        allowed_uids=allowed,
        socket_mode=int(args.socket_mode, 8),
        log=lambda message: print(message, file=sys.stderr, flush=True),
    )
    server.start()
    if allowed is None:
        print(f"{YELLOW}!{OFF} no --allow-uid/--allow-user given: anyone who can "
              f"open the socket may ask. The socket mode is the only gate.",
              file=sys.stderr)
    else:
        who = ", ".join(f"{_username(uid)}({uid})" for uid in sorted(allowed))
        print(f"{DIM}accepting: {who}{OFF}", file=sys.stderr)
    if broker.spiffe_bundle:
        from .spiffe import bundle_path
        print(f"{GREEN}SPIFFE bundle loaded{OFF} ({len(broker.spiffe_bundle)} anchor"
              f"{'s' if len(broker.spiffe_bundle) != 1 else ''} from {bundle_path()}) — "
              f"a grant naming a workload is checked against it", file=sys.stderr)
    else:
        print(f"{DIM}# no SPIFFE trust bundle: a grant that names a workload is "
              f"refused outright. TAPER_SPIFFE_BUNDLE points at one{OFF}", file=sys.stderr)
    if tower is not None:
        print(f"{GREEN}tower attached{OFF} — Postgres decisions carry a clearance; "
              f"the DSN must carry no password", file=sys.stderr)
    if executor.require_invariants:
        print(f"{GREEN}invariants required{OFF} — a write to a target that declares "
              f"none is refused", file=sys.stderr)
    else:
        print(f"{YELLOW}!{OFF} TAPER_REQUIRE_INVARIANTS is not set: a target with no "
              f"taper.invariants function is treated as having no objection to a "
              f"write. Set it for anything that matters.", file=sys.stderr)
    print(f"{GREEN}broker ready{OFF} — ^C to stop", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.close()
        print("\nstopped", file=sys.stderr)
    return 0


def cmd_serve(args) -> int:
    from .mcp import serve
    # TAPER_SOCKET selects socket mode on its own, not just the path: a unit file
    # that exports it for the broker gets the same boundary here without also
    # remembering a flag, and the safer mode is the one you fall into. An
    # explicit --socket still wins, so a one-off can override the environment.
    socket = args.socket or os.environ.get("TAPER_SOCKET", "").strip()
    if socket:
        # Deliberately does not load the root key: this half should not be able to.
        return serve(token_env=args.token_env,
                     socket_path=Path(socket).expanduser())

    # No socket configured. In-process mode puts the broker inside the agent's
    # own process: same uid, same memory, the vault reachable by anything that
    # can read the agent. It is useful for development and it is NOT a boundary,
    # which is the one thing the README's opening sentence claims.
    #
    # So it has to be asked for. `taper serve` is the obvious command, and the
    # obvious command must not silently hand back the version with the boundary
    # removed — a default that is safe only when someone remembered a flag is
    # the same defect as a permission prompt: it works until the day it is
    # skipped.
    # verified-by: tests/test_integration.py::TestServeRefusesInProcess::test_plain_serve_with_no_socket_exits_non_zero
    if not (args.in_process
            or os.environ.get("TAPER_INSECURE_IN_PROCESS", "").strip() == "1"):
        print(f"{RED}refusing to run the broker inside the agent's process"
              f"{OFF}", file=sys.stderr)
        print(file=sys.stderr)
        print("No socket is configured, so this would run in-process: the "
              "broker\nwould share a uid and an address space with the agent it "
              "is meant to\nbe a boundary against, and the vault would be "
              "readable by anything that\ncan read the agent. That is fine for "
              "development and it is not a\nboundary.", file=sys.stderr)
        print(file=sys.stderr)
        print("Point it at the broker instead:", file=sys.stderr)
        print(f"    taper serve --socket            "
              f"{DIM}# {broker_socket()}{OFF}", file=sys.stderr)
        print(f"    TAPER_SOCKET={broker_socket()} taper serve", file=sys.stderr)
        print(file=sys.stderr)
        print("The broker half runs separately, as its own user:", file=sys.stderr)
        print(f"    sudo -u taper-broker taper daemon --socket "
              f"{broker_socket()} --allow-user \"$USER\"", file=sys.stderr)
        print(file=sys.stderr)
        print("If you really want the development mode, ask for it:",
              file=sys.stderr)
        print("    taper serve --in-process", file=sys.stderr)
        print("    TAPER_INSECURE_IN_PROCESS=1 taper serve", file=sys.stderr)
        return 2

    print(f"{YELLOW}!{OFF} in-process mode: the broker is inside the agent's "
          f"process and is not a boundary", file=sys.stderr)
    return serve(root_pub=load_root_public(), audit_path=AUDIT,
                 token_env=args.token_env)


# --------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="taper", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create root keypair and directories")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)

    secret = sub.add_parser("secret", help="manage the vault").add_subparsers(
        dest="secret_command", required=True)
    p = secret.add_parser("set", help="read a secret from stdin")
    p.add_argument("ref")
    p.set_defaults(func=cmd_secret_set)

    p = sub.add_parser("grant", help="issue a token from a policy file")
    p.add_argument("--allow-writable-config", action="store_true",
                   help="warn instead of refusing a policy or ops directory the agent "
                        "can write (a development checkout)")
    p.add_argument("--workload", default=None, metavar="SPIFFE_ID",
                   help="bind this grant to an attested workload: spiffe://domain/path, "
                        "or a /* pattern. The broker refuses any caller SPIFFE does "
                        "not attest as it.")
    # Optional, because --id-token names the policy through the person's group
    # instead. One of the two must be given; cmd_grant says so.
    p.add_argument("policy", nargs="?", default=None)
    p.add_argument("--id-token", default=None, metavar="FILE",
                   help="mint from an OIDC ID token instead of naming a policy: the "
                        "subject, the policy and the TTL ceiling come from the "
                        "person's group in the IdP mapping")
    p.add_argument("--ttl", default="1h")
    # Required: the proving key must land somewhere that is not stdout, and
    # making the caller name it is what keeps the key off the token's channel.
    p.add_argument("--key-file", required=True,
                   help="where to write the proving key (0600, never stdout)")
    p.add_argument("--subject", default=None,
                   help="the human this token acts for, e.g. alice@example.com; "
                        "signed by the root, inherited by every narrowing")
    p.set_defaults(func=cmd_grant)

    p = sub.add_parser("narrow", help="attenuate a token")
    p.add_argument("token")
    p.add_argument("policy")
    p.set_defaults(func=cmd_narrow)

    p = sub.add_parser("inspect", help="show what a token permits")
    p.add_argument("token")
    p.set_defaults(func=cmd_inspect)

    cert = sub.add_parser("cert", help="manage the broker's SSH certificate")
    cert_sub = cert.add_subparsers(dest="cert_cmd", required=True)

    p = cert_sub.add_parser("renew", help="issue a fresh certificate into the vault")
    p.add_argument("--host", default="localhost",
                   help="comment on the generated key; identifies the target")
    p.add_argument("--minutes", type=int, default=60,
                   help="certificate lifetime (default 60)")
    p.add_argument("--principal", default="taper-agent",
                   help="certificate principal (default taper-agent)")
    p.add_argument("--source-cidr", default="",
                   help="restrict the certificate to this source address")
    p.add_argument("--shim", default=SHIM_PATH,
                   help="force-command the certificate pins the session to")
    # For a timer: run it every N minutes unconditionally and let it decide.
    p.add_argument("--if-expiring-within", type=int, default=None, metavar="MINUTES",
                   help="renew only if less than this many minutes remain")
    p.set_defaults(func=cmd_cert_renew)

    p = cert_sub.add_parser("status", help="show the certificate's remaining life")
    p.set_defaults(func=cmd_cert_status)

    p = sub.add_parser("audit", help="read or verify the audit log")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--refusals", action="store_true",
                   help="summarize denials by kind; the policy bucket is the "
                        "policy-pressure metric")
    p.add_argument("--forward", metavar="TARGET",
                   help="ship records since the cursor to stdout, syslog://host:514, "
                        "syslog+tcp://host:6514 or https://collector/path")
    p.add_argument("--follow", action="store_true", help="keep forwarding (a service)")
    p.add_argument("--no-alerts", action="store_true",
                   help="ship records only; no alert records beside them")
    p.add_argument("--cursor", default=None,
                   help=f"cursor file (default: <audit log>.cursor)")
    p.set_defaults(func=cmd_audit)

    root_p = sub.add_parser("root", help="the root of trust: status, rotate, retire")
    root_sub = root_p.add_subparsers(dest="root_cmd", required=True)
    p = root_sub.add_parser("status", help="trusted roots and the signing key")
    p.add_argument("--agent", action="store_true", help="also list what the ssh-agent holds")
    p.set_defaults(func=cmd_root_status)
    p = root_sub.add_parser("rotate", help="new signing key; the old one stays trusted until retired")
    p.add_argument("--agent-key", metavar="KID",
                   help="rotate to a key the ssh-agent holds (no private key on disk)")
    p.set_defaults(func=cmd_root_rotate)
    p = root_sub.add_parser("retire", help="drop a root from the trust set")
    p.add_argument("kid"); p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_root_retire)

    ops_p = sub.add_parser("ops", help="declared operations: list, check, example")
    ops_sub = ops_p.add_subparsers(dest="ops_cmd", required=True)
    p = ops_sub.add_parser("list", help="every operation the broker here would serve")
    p.set_defaults(func=cmd_ops_list)
    p = ops_sub.add_parser("check", help="compile declarations and explain refusals")
    p.add_argument("path", nargs="*", help="files or directories (default: $TAPER_OPS)")
    p.set_defaults(func=cmd_ops_check)
    p = ops_sub.add_parser("example", help="print an example declaration")
    p.set_defaults(func=cmd_ops_example)

    idp_p = sub.add_parser("idp", help="identity-provider mints: check, refresh, example")
    idp_sub = idp_p.add_subparsers(dest="idp_cmd", required=True)
    p = idp_sub.add_parser("check", help="read the mapping and the pinned key set, say what would mint")
    p.set_defaults(func=cmd_idp_check)
    p = idp_sub.add_parser("refresh", help="fetch the provider's key set and pin it")
    p.add_argument("--force", action="store_true",
                   help="write the new set even when it drops a key the old one had")
    p.set_defaults(func=cmd_idp_refresh)
    p = idp_sub.add_parser("example", help="print an example mapping")
    p.set_defaults(func=cmd_idp_example)

    p = sub.add_parser("coverage", help="which of an agent's commands an operation covers")
    p.add_argument("file", help="one command per line, or - for stdin")
    p.set_defaults(func=cmd_coverage)

    p = sub.add_parser("doctor", help="check the local setup")
    p.add_argument("--agent-user", metavar="NAME",
                   help="the account the agent runs as. Only needed when it "
                        "cannot be read from the broker socket's group.")
    p.add_argument("--policy", action="append", metavar="FILE",
                   help="also check that this policy's secret references are "
                        "present in the vault (repeatable). Run as the broker "
                        "user to check the vault that actually serves them.")
    p.set_defaults(func=cmd_doctor)

    # "daemon" because that is what it is in a unit file, "broker" because that
    # is what it is in the design. Same command.
    p = sub.add_parser("broker", aliases=["daemon"],
                       help="run the broker daemon on a unix socket")
    p.add_argument("--socket", default=str(SOCKET))
    p.add_argument("--socket-mode", default="660",
                   help="octal mode for the socket (default 660: owner and group)")
    p.add_argument("--allow-uid", type=int, action="append", metavar="UID",
                   help="only accept connections from this uid; repeatable. "
                        "Checked against SO_PEERCRED, which cannot be forged.")
    p.add_argument("--allow-user", action="append", metavar="NAME",
                   help="same, by account name; repeatable. Resolved to a uid at "
                        "startup, so it survives nothing — if the account is "
                        "recreated with a new uid, restart the service.")
    p.add_argument("--allow-writable-config", action="store_true",
                   help="warn instead of refusing to start on an ops directory the "
                        "agent can write (a development checkout)")
    p.set_defaults(func=cmd_broker)

    p = sub.add_parser("serve", help="run the MCP server on stdio")
    p.add_argument("--token-env", default="TAPER_TOKEN")
    # Bare `--socket` means "the deployed one", not one under this user's home:
    # connecting is a find-side question. `daemon --socket` below keeps SOCKET,
    # which is bind-side and deliberately dev-friendly.
    p.add_argument("--socket", nargs="?", const=str(broker_socket()), default=None,
                   help="reach the broker over this unix socket instead of "
                        "running it in-process (the real trust boundary)")
    p.add_argument("--in-process", action="store_true",
                   help="run the broker inside this process. Development only: "
                        "same uid, same memory, no boundary. Without this (or "
                        "TAPER_INSECURE_IN_PROCESS=1) a serve with no socket "
                        "configured refuses to start.")
    p.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
