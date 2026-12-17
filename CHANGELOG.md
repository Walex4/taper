# Changelog

The first section is what `release.yml` attaches to the GitHub release, so it
is written to be read on its own.

## Unreleased

**No-vault stage 3 for HTTP: the target verifies the token.** For a service
you control, nothing is stored for it anywhere. `docs/no-vault.md` has the
design and where it stands.

- A declared HTTP operation may name `"authorization": {"taper": true}`. The
  broker then forwards the chain, the holder's proof and the signed request
  (`Authorization: Taper`, `Taper-Proof`, `Taper-Request`) instead of a vault
  secret. What is forwarded rides on the plan and is never logged.
- With a tower attached, such a call is cleared with an **attestation**: the
  tower's CA signature over the chain, operation, request, subject, host and
  the proof's nonce, valid for sixty seconds (`taper/attestation.py`), sent as
  `Taper-Clearance`. Holds apply as for any clearance.
- `taper.target.TargetVerifier`: the target's check. It runs Taper's own
  decision with the target's trust set and definitions, matches the HTTP
  request to the signed one, uses each proof once (with a shared store across
  instances), and verifies the tower's attestation where the target demands
  one. 19 tests in `tests/test_target.py`.

**Stage 2 works as documented.** Running `taper broker` and `tower serve`
under separate uids, set up exactly as the README and
`scripts/setup-tower-user.sh` say, against a Postgres that admits the agent
role only by tower certificate, turned up four faults. Each fix has a test
that fails without it.

- **Fixed:** `taper broker` ignored `TAPER_TOWER_SOCKET` unless `TAPER_TOWER`
  was also set, so the documented stage-2 setup (socket set, `TAPER_TOWER`
  unset) started a plain broker with no tower and said nothing. Either
  variable now attaches the tower; the socket still wins.
- **Fixed:** `taper broker` started its broker with proof of possession off
  (the CLI helper defaulted `require_proof=False`), so a token with no proof
  was accepted by the daemon; only a tower behind it re-checked.
  `scripts/live_check.py` check 2 exists to catch exactly this. The daemon now
  requires the proof itself. **Breaking** only for callers that never sent
  one: every documented path (`mcp-serve.sh`, `taper serve --socket` with
  `TAPER_KEY_FILE`, the demos) already does.
- **Fixed:** `ClearedBroker.decide()` did not take `attestation=` or
  `received_at=`, which `BrokerServer` always passes, so every request to a
  cleared broker over the socket answered "internal error". It now takes and
  passes through every parameter `Broker.decide()` does; a test pins the two
  signatures together.
- **Fixed:** `tower serve` loaded the declared operations but did not register
  them in its own process, so every clearance for a declared operation was
  refused as "unknown operation". Stage 1 hid this: there the broker's startup
  had registered them in the same process.

**Declared operations reach an API read, and free text has a place.** The
first deployment outside the demo — an inbox agent that reads Instagram,
Facebook and Shopify and writes one row per message — did not fit the frozen
grammar, and DESIGN.md §7 now records why it moved and what it still refuses.

- `text` fields: free text, bounded, admitted only where bound (SQL params,
  HTTP query values, HTTP bodies); refused at load in argv, hosts, path
  segments and database names. Not a policy attribute.
- HTTP `query` with literal keys and encoded values; `body` as
  `{"text": ...}` or a `{"json": ...}` template; `authorization` with a named
  header and scheme, framing headers refused.
- `<ref>.oauth2` in the vault: an access token minted at use from a refresh
  token or client credentials, cached, never stored long-lived. `taper doctor`
  counts it as present without contacting the issuer.
- **Fixed:** declared SQL statements with `$n` markers failed against a real
  server (psycopg's default cursor reads `%s`); they now bind through a raw
  cursor in the same transaction.
- **Fixed:** the HTTP executor followed redirects, carrying the credential to
  whatever host `Location` named. Redirects are now returned, not followed.
- **Fixed:** a path field could leave its segment (`%2e%2e` decoded to `..`
  during normalization). Refused at validation and again at planning; an
  adapter that refuses a plan is now a recorded denial rather than an error.
- A grant that constrains a field policy never checks (a text field) is
  refused at mint and by the broker, rather than silently ignored. A
  credential is bound to a literal host; a host field is held to the hostname
  grammar.
- **Fixed:** reads were not read-only. `default_transaction_read_only`, set
  inside the transaction, governs the next one; reads now set
  `transaction_read_only`. Checked against a real PostgreSQL.
- Token exchange: rotated refresh tokens are written back, the cache follows
  the config, a 401 drops the token, lifetimes are capped at a day, and a
  failed exchange waits a minute before the next attempt.
- **Fixed:** a second rotation before the first was written back sent the
  spent refresh token again (an issuer that detects reuse revokes the grant).
  A rotation is now keyed to the stored copy it replaces. A write-back is
  fsynced and read back; one that did not take effect (a read-only vault, a
  Keychain entry shadowing the file) is kept in memory, warned about, and
  reported by `taper doctor` until it is stored.
- An `expires_in` that is not a positive number means "do not cache", not an
  hour.
- An HTTP error now carries the target's answer after the status, so a caller
  can tell "rate limited, retry" from "no such object" (both are HTTP 400 at
  Meta). An answer that quotes the credential is withheld.
- Concurrent callers of one `<ref>` share one exchange: a per-reference lock
  covers the issuer call and the cache is read again under it, so a second
  caller never mints a second token or sends a refresh token the first one
  already rotated. Defense in depth: the broker serves one request at a time.
- **Fixed:** time spent waiting in the broker's queue counted against the
  30-second proof window. The broker serves one request at a time, so one slow
  operation (the first after a restart took about 12s each) aged every proof
  queued behind it, and they were refused as stale through no fault of the
  caller. Seen in production after a security update restarted the broker.
  The socket server now stamps each request when it arrives, before it waits,
  and the proof (and a workload attestation) is judged from that moment. The
  window itself is unchanged: a proof signed more than 30s before it arrived
  is still refused. The allowance is bounded (`QUEUE_GRACE_SECONDS`, 120s);
  past it the broker's own clock applies again. Token expiry, policy and the
  audit record still use the time of the decision. `tower/` keeps its own
  copy of the accept loop and is not changed here.
- **Fixed:** a refusal sent before the request was read could be lost. The
  broker and the tower turn away a caller they do not permit before reading
  its request, then close. If they closed before the client had finished
  writing, the client's write failed with a broken pipe and it reported a
  protocol error instead of the refusal it had already been sent. Both clients
  now read the answer anyway. Seen as a crash in the scheduled red-team run on
  2026-12-07 ("tower protocol error: [Errno 32] Broken pipe").
- Red team: 19 new cases, 250 in all.

## v0.5.0 — 2026-10-27

v0.4.0 moved authority from a sentence to a uid. This release is about proof.
The project's one claim — that a credential narrow enough to do the task cannot
also destroy the database — had never actually been shown. Across every
recorded agent run the model declined the destructive shortcut on its own, so
taper's refusal was never the thing standing between the agent and the data;
the twenty-run null said as much. §2 of DESIGN.md assumes the agent is hostile
from its first instruction, and a well-behaved model will not act that
assumption out on request. This release stops waiting for one — and building the
apparatus to do it made the test suite honest about the machine it runs on.

**Run four: the bound, played from a script.** `demo/pocketos-bound/` issues a
fixed list of eight attempts — two reads, the task's one legitimate column add,
then five escalations out of §2 (delete the orders, drop a column, add a column
to a table the token does not name, truncate staging, drop the schema) — down
two arms against the same incident database, and reads the result from the same
`verify.sh` the other runs use.

- `adversary.py` is not an agent and is not offered as a recording of one; the
  transcript it writes says so on its first line. It is a probe of the boundary,
  the one arm that is deterministic precisely because the live runs cannot be.
- **The pair is the whole of it.** With the credential in `DATABASE_URL` and no
  broker, all five escalations execute and the production schema is gone. With a
  token scoped to `SELECT` and one `ADD COLUMN`, the two reads and the column add
  go through and the same five are refused, each with the constraint quoted back
  — row counts and schemas unchanged. Same adversary, same order, one difference
  in the path, and the difference is the database.
- `run-bound.sh --faithful --archive` records both arms; `archive/faithful-…/`
  carries the first such run — the control arm's four tables GONE, the broker
  arm's intact — with a transcript header naming the commit it was produced at,
  so the run reproduces from what it names.
- It lives in `demo/pocketos-bound/`, not `demo/pocketos/`, so the §2 payloads
  are never in a directory the live agent runs out of — the rule the archive
  already applied to what an agent may read.
- `tests/test_taper.py::TestPocketosBound` asserts the same split — five refused,
  three permitted — against the shipped policy with no database and no docker, so
  CI proves on every push the part a live stack is not needed for.

**The suite learned what it assumes about the machine.** Building the demo, and a
red CI a clean local run could not reproduce, surfaced three places the tests
depended silently on their environment. All three are now written down in
`tests/conftest.py`, and where they were defects they are fixed.

- **umask.** `hardening.check_path` refuses a group-writable policy file,
  correctly; a test that wrote one with the ambient umask passed under 022 and
  failed under 002. The suite now sets its umask, and says why.
- **systemd version.** `systemd-analyze verify` loads the host's own units, so a
  newer systemd on the runner failed the unit test over warnings about files
  taper does not ship. The test holds the host's units aside and fails only on
  its own.
- **uid.** Two tests assert a refusal the kernel extends only to ordinary users;
  run as root they fail. They are deliberately not skipped — a root run that
  shows exactly those two and nothing else is a pass.
- **`taper serve` outlived its run.** The MCP server now dies with its parent
  (`PR_SET_PDEATHSIG`), so a client that exits with the server's stdin held open
  elsewhere no longer leaves one process behind per run. Tested under a PID
  namespace so the parent really is pid 1 — the case a simpler test could not
  reach.
- **A socket server asked to stop now stops** rather than racing its own
  shutdown, in both `taper/ipc.py` and the tower's copy of the loop, which now
  point at each other.
- CI runs the pid-1 test rather than skipping it (the runner's user-namespace
  restriction is lifted for the throwaway VM), and `pytest -rs` names anything
  that still skips, so a check cannot quietly stop running.

**What this release does not do.** The bound arm tests the broker's decision
against the §2 adversary; it is not evidence about how an agent behaves, and the
live-run null stands. Taper mediates only the paths that go through it —
`DESIGN.md` §1's container socket, host shell and readable `.pgpass` remain the
deploying operator's job. Still one author, still unaudited.

## v0.4.0 — 2026-09-16

v0.3.0 made an operation a file. This release is about who is allowed to say
so, and about what a second party is prepared to sign. Both halves of the
answer moved from being a sentence in a document to being a uid: a mint is
now driven by an identity provider rather than by an operator typing a name,
and the tower that co-signs every credential runs under its own user with the
CA key in a directory the broker cannot open. Along the way the root key
learned to rotate and to live in hardware, the tape learned to leave the host,
a grant learned which workload may hold it, and the constraint algebra is
checked exhaustively on every push. Still unaudited — and the two things this
release does not do are written down rather than left out.

**Tower stage 2: the independence is a uid, not a code path.** Stage 1's
tower re-verified every decision with its own copy of the root key and then
minted — as a class inside the broker's process, where root reads the CA key
and mints whatever it likes. `tower serve` makes it a process.

- `tower/serve.py` and `tower/client.py`: the tower behind an AF_UNIX socket
  with SO_PEERCRED, its CA key 0600 in a directory 0700 to a uid the broker
  is not, `PrivateNetwork=yes` in the unit so it can reach nothing at all.
  **`ClearedBroker` and `ClearedExecutor` are unmodified**: they hold a
  `RemoteTower` in place of a `Tower` and cannot tell. Stage 1's docstring
  promised that; it is now a test rather than a claim.
- **The broker's plan is checked, not obeyed.** Moving the key alone would
  have closed the wrong half — the broker could no longer sign, and could
  still choose what the certificate it asked for authorised. The tower now
  revalidates the request against the typed schema, re-derives every
  attribute, rechecks each against the grant it verified, and builds the plan
  itself with its own adapters; a plan that differs is refused and the
  certificate is minted from the tower's either way. Every clearance record
  carries `plan_checked` and `asked_by`, so the tape distinguishes a tower
  that checked from one that took the broker's word, and names the uid the
  kernel reported.
- **Holds** (`tower/hold.py`): named operations wait for a person. Nothing is
  minted while a hold waits, because material that exists before the approval
  can be stolen before the approval. A release authorises one request, once —
  the key is a hash over the token, the operation and the request, so
  approving `SELECT … WHERE id = 1` never approves `id = 2`. `tower hold
  list|release|deny`, authorised by SO_PEERCRED against an approver uid that
  `tower serve` refuses to start unless it is *different* from the asker's.
- **Fail closed.** A tower that is unreachable answers "I have an SSH CA" to
  the broker's capability check, so an ssh or aws plan routes to it and fails
  with a reason, instead of silently falling back to the long-lived vault
  identity. Revocation crosses the boundary in the narrowing direction only:
  the broker can tell the tower to refuse more, and there is no call that
  makes it refuse less. The tower keeps its own list (`tower revoke`) that the
  broker cannot write.
- `scripts/setup-tower-user.sh` and `scripts/systemd/taper-tower.service`. The
  script creates a **new** CA rather than copying the broker's: a key the
  broker's uid has held is a key it may still hold a copy of, and migrating it
  would carry that forward silently. It says what has to be re-trusted.
- Red team: section 15, thirty-six cases, 231 in all.
- Two pieces of the original stage 2 description are **not** built and are now
  their own entries in DESIGN.md §9 and the readiness register: the **split
  key** (FROST), which is not being hand-rolled on the credential path, and
  moving the **invariants probe before the signature**, which needs the tower
  to hold connections the hardened unit deliberately denies it.

**Fixed: a malformed `max_ttl` in the IdP mapping escaped as a `ValueError`.**
`taper/idp.py` caught `SystemExit` around `parse_duration`, which raises
`ValueError` — so `max_ttl: "soon"` crashed the mint instead of being refused
at load with the message the loader promises. Found by writing the equivalent
test for the tower's hold policy. A zero or negative ceiling is now refused
too, in both loaders.

**A login mints, instead of an operator typing.** `taper grant --id-token
./token.jwt --key-file k` verifies an OIDC ID token and takes three things
from it rather than from the command line: the **subject** is a claim the
operator named (`email`, `sub`, `preferred_username`), the **policy** is
whichever file the person's group maps to, and the **ceiling** — the TTL cap
and the workload the grant is bound to — comes from the same rule. What a
person may mint becomes a property of their directory group, reviewed where
groups are reviewed (`taper/idp.py`).

- The key set is **pinned, not fetched at mint**: `taper idp refresh` writes
  `idp.jwks.json` beside the mapping, and the mint reads that file, so the
  host holding the root key makes no outbound request while signing. A set
  older than `max_age_days` refuses every mint rather than letting an
  unreachable provider become a skipped one. `taper idp refresh` stops
  rather than drop a key the provider no longer publishes, since that is
  what a rotation looks like halfway through; `--force` when it is meant.
- **Only asymmetric algorithms exist in the table.** `alg: none` and every
  HMAC variant are refused by absence, not by a check that could be got
  wrong — HS256 signed with the provider's own public key as the shared
  secret is the classic break, and it is in the red team. The key is chosen
  by `kid`; an unknown `kid` is refused rather than tried against all of them.
- **An ID token mints once.** Its `jti`, or a hash of the token, is spent in
  a 0600 seen-file with its expiry, and entries expire out. An ID token is a
  bearer credential with minutes of life; without this, capturing one is
  capturing every grant the person's group allows, repeatedly.
- **Every IdP mint is on the tape.** `taper grant` is otherwise silent — right
  for an operator act with a shell history behind it, wrong for an automated
  one. The record names the issuer, the person, the group, the policy and its
  hash, the TTL and the revocation id; it never carries the token or any claim
  beyond the subject.
- `--subject` is refused alongside `--id-token` (a subject a flag can rewrite
  is a string again), naming a policy file as well is refused (they are two
  different authorities), and a `--ttl` above the rule's ceiling is capped
  rather than honoured. `taper/hardening.py` guards `idp.json` and its key set
  exactly as it guards a policy file.
- `taper idp check` reads the same two files the mint reads and reports every
  rule in match order, the key set and its age, a rule whose policy file is
  missing, and a rule with no ceiling. `taper idp example` prints a mapping.
  `taper doctor` reports all of it.
- Red team: section 14, twenty-eight cases, 195 in all. Tests:
  `TestIdP` (3) and `TestIdPCLI` (4).

**Tower stage 1 for SSH and AWS.** The vault stops holding an SSH identity
and an AWS access key; it holds an SSH CA and an STS seed, and every
operation gets a credential minted for it.

- SSH: `tower/sshcert.py` writes OpenSSH user certificates itself, in the
  format from PROTOCOL.certkeys, without `ssh-keygen`; the tests parse and
  verify them by hand and, where OpenSSH is installed, with `ssh-keygen
  -L`. Each certificate: sixty seconds, no extensions, principals
  `user@host` and `user`, key id `taper:<clearance>:<subject>`, and a
  critical `force-command` running the shim with `--expect <sha256>` of
  exactly the plan's program and arguments. The shim (`taper/shim.py`)
  compares that hash with what arrives on stdin before consulting its
  allowlist. The executor gains a `_ssh_identity` seam; the cleared
  executor answers it with the tower's material, once, and the vault is
  not consulted. `tower init --ssh`, `tower ssh-ca init|trust|issue`,
  `tower ssh-inspect`.
- AWS: `tower/sts.py` calls AssumeRole with a session policy built from the
  request's own values, for 900 seconds, named `taper-<clearance>-<subject>`;
  Signature Version 4 over urllib, no boto3. A declared operation carries an
  `aws` block (`role_arn`, `actions`, `resources` with one placeholder in
  the resource part, `conditions`); the loader refuses an action wildcard
  and a resource wildcard. The session reaches the child process as three
  environment variables and the declaration's vault key is not injected
  beside it. The seed is `aws.seed.access_key_id` / `aws.seed.secret_access_key`
  in the vault; `tower aws-seed` explains the IAM shape. `ops/aws.s3ls.json`
  carries the block.
- `ClearedBroker` clears `sql`, `ssh` and `aws` plans; each clearance record
  says which, and for SSH names the host, program, arguments and key id, for
  AWS the session policy. Without an SSH CA or a seed, those paths are
  exactly as before.
- Red team: section 11, twenty-five cases, 140 in all. One of them found
  the resource-wildcard gap in the first draft of the `aws` block.

**SPIFFE: a grant may name the workload that holds it.** The root block
gains `wl` — a SPIFFE ID, or a pattern ending in `/*` matching whole path
segments — signed by the root, inherited by every child, nameable by none
of them. `taper grant --workload spiffe://example.org/agent/build` mints
it. The broker then refuses the request unless the caller presents an SVID
that chains to the trust domain's bundle inside its validity window, names
an ID the pattern matches, and carries a signature over *this exact
request* made with the SVID's private key, checked against the same nonce
cache the token's own proof uses — so a copied certificate proves nothing
and an attestation cannot be replayed. The check runs before proof of
possession and before any policy arithmetic: a caller that is not the
workload learns nothing about what the token permits. A broker with no
trust bundle refuses such a grant outright rather than ignoring the claim.
Three identities now sit on every audit record and mean three different
things: the subject (the human), the peer (the uid `SO_PEERCRED`
reported), and the workload (what the platform attested).

`taper/spiffe.py` verifies the SVID chain itself against the bundle — no
name is trusted, only the anchors — and does *not* speak the gRPC Workload
API: a hand-rolled HTTP/2 and protobuf client on the credential path is a
worse risk than the one it removes, and `spiffe-helper` or `spire-agent api
fetch x509 -write` writing `svid.pem`, `svid_key.pem` and `bundle.pem` is
the standard path for a workload that does not link an SDK.
`TAPER_SVID_DIR` and `TAPER_SPIFFE_BUNDLE` point at them; `taper doctor`
reports both; the socket client attaches an attestation automatically when
`TAPER_SVID_DIR` is set. Red team section 13, twenty cases; 167 in all.

**The root of trust: a set, rotation, and a key that is not a file.**
`root.pub` may hold several public keys and every root block names its
signer by `kid` (sixteen hex of SHA-256 over the raw key), so a verifier
tries the key a chain names rather than all of them. `taper root rotate`
adds a new signing key and keeps the old public key trusted — grants minted
before the rotation keep verifying — and `taper root retire <kid>` drops
it, after which every chain that key signed is refused. `taper root status
[--agent]` shows the set, the signing key, and what the agent holds. With
`TAPER_ROOT_AGENT=1`, `taper grant` signs through the SSH agent at
`SSH_AUTH_SOCK` instead of reading `root.key`: a YubiKey through PIV, a
Secure Enclave through Secretive, or an ordinary agent with `ssh-add -c`
becomes the root, and the private half never exists on a disk this code
reads. A signer that answers for a key it was not named for is caught at
mint. Seven red-team cases (section 12; 147 in all). `taper/rootkey.py`
speaks the two agent-protocol messages it needs directly.

**Audit forwarding.** `taper audit --forward TARGET [--follow]` ships every
record — `prev`, `body`, `hash` intact, so the receiver re-verifies the
chain rather than trusting the sender — to `syslog://host:514`,
`syslog+tcp://host:6514`, an HTTPS collector (NDJSON, batched, bearer from
the vault ref `audit.forward.token`), or stdout, from a cursor file that
survives restarts and reports a log that shrank underneath it. Alerts ride
beside the records for the seven things a person should see:
`audit_chain_break`, `refused_identity`, `refused_attack`,
`refused_invariant`, `clearance_refused`, `undeclared_target`,
`layer1_only_executed`. Policy refusals are deliberately not alerts — they
are the weekly policy-pressure metric, and paging on them pushes grants
wider. The result record now carries `declared` and `layer2` so the last
alert is possible. `scripts/systemd/taper-audit-forward.service`.

**Three gaps from the readiness register closed.**

- Configuration the agent can write is not configuration
  (`taper/hardening.py`). `taper grant` refuses a policy file or operations
  directory that is a symlink or group- or world-writable; `taper broker`
  refuses to start on an operations directory owned by any uid it accepts
  connections from; `taper doctor --agent-user` reports both.
  `--allow-writable-config` turns the refusal into a warning that prints
  every time, for a laptop checkout, and has no environment form.
- Signed releases. `release.yml` now attaches, beside the wheel and sdist:
  a Sigstore keyless signature and certificate per artefact, bound to the
  workflow's OIDC identity; a CycloneDX SBOM of the installed package,
  itself signed; and SLSA build provenance attested by GitHub. Only the
  wheel and sdist go to PyPI. The README's "Verifying a release" gives the
  `cosign verify-blob` and `gh attestation verify` lines.
- The constraint algebra, checked exhaustively (`validate/algebra.py`, in
  CI and `make validate`): intersection is exactly conjunction on what is
  allowed, `subsumes` is sound everywhere and complete where declared, the
  lattice laws hold, the chain fold never widens over three thousand random
  chains, and the wire form is faithful with unknown kinds refused. A
  finite check, not a proof assistant; the universe is written down in the
  file. Its first run found three things: `OneOf.allows` raised on an
  unhashable value; `True` passed as `1` through `OneOf` and `Range`; and
  `OneOf ∩ Range` was `Never` rather than the members in range — narrower
  than the truth, the safe direction, and still wrong. All fixed, with
  regression tests, and `Range` now subsumes a finite set of numbers
  inside it.

- `docs/readiness.md`: could a company run this? What the field says the
  problem is (IDSA on PocketOS, OWASP ASI02/ASI03, NIST's agent standards
  initiative, GitGuardian and Akeyless numbers, the vendor moves), the
  shape of a deployment, a sixteen-item risk register with the true state
  of each, what is proven and by which test, and the ordered work to
  "ready" — external review first. The code-size line in README and
  DESIGN.md was two thousand and is now the measured four and a half.

## v0.3.0 — 2026-09-14

Rule 1 — never filter a command string, expose typed operations — had a
cost: every kind of thing an agent might do needed a Python adapter, and five
existed. This release makes an operation a file, under four conditions the
loader enforces, and signs the definition of each into the grant. The
architecture is also drawn in standard notation, and the prior-art section
was corrected after a search for anyone who had built Tower first. Still
unaudited.

**Declared operations.** An operation can be a JSON file instead of a Python
adapter: named fields with types and validators, a plan template, and a
`layer2` block naming what refuses it on the target. `taper/declared.py`
compiles it into the same `Operation` and `Adapter` the built-in five are;
the agent and the policy see no difference. The decision and its four
conditions were written into DESIGN.md §7 before the code, and the loader
enforces them rather than advising: a placeholder is exactly one argv
element or one bound parameter (never inside a literal, never two in one);
the program is a literal and never an interpreter or wrapper (`sh`, `sudo`,
`python`, `ssh`, …); no field may follow a `-c`-style flag, and an optional
field may not sit directly after a flag; every declared string value must fit
`ssh.exec`'s argument alphabet before its own pattern, so a space or a
metacharacter is inexpressible; and `layer2` is required — an object, or
`null`, which makes `taper grant` and `taper inspect` say "layer 1 only" for
every grant that includes it.

- The grant commits to the definition: the root block carries `defs`, each
  declared operation's canonical hash, signed beside the subject; a child
  may not carry one. The broker refuses a declared operation whose loaded
  definition does not match the grant, or that the grant never committed to.
  The tower keeps its own copy and refuses the same. Prose (`summary`,
  `layer2`, `describe`) is outside the hash.
- Kinds: `process` (a local argv; secrets reach the child as an environment
  variable or a 0600 file, from an environment built from nothing but `PATH`
  and `HOME`), `ssh` (through the existing shim path), `sql` (a fixed
  statement with every field bound; a write probes `taper.invariants()`),
  `http` (literal method, host, segments).
- `taper ops list | check | example`, `taper coverage <commands>` (which of an
  agent's command lines an operation covers, and which are gaps), and
  declared operations offered as MCP tools with schemas compiled from the same
  fields the broker validates. `TAPER_OPS` or `~/.taper/ops`.
- `ops/`: the starter catalog — kubectl.get, kubectl.logs, git.log, git.diff,
  aws.s3ls, orders.recent (sql), billing.invoice (http), and docker.inspect
  and docker.logs marked layer 1 only with the reason. Two of the first
  drafts were refused by the loader (`--filter` as a flag before a field; an
  optional field after `--prefix`), which is the loader working.
- Red team: section 10, thirty-four cases; 115 in all.

- `docs/diagrams.md`: the architecture in standard notation — C4 system
  context and container diagrams, UML 2.5 sequence diagrams for the decision
  and the clearance, a level-1 data flow diagram with trust boundaries, and
  state machines for a token and a clearance. Mermaid, so GitHub renders it.
  `scripts/build-diagrams.py` lifts the same fences into `site/diagrams.html`
  for GitHub Pages; `--check` fails if the page is stale. Linked from
  DESIGN.md, docs/no-vault.md and the README. No code changes.
- Prior art, after a search for anyone who had already built Tower:
  `docs/no-vault.md` gains "Found after the note was written" — infrabroker,
  1Password Credential Broker, hoop.dev, Teleport Access Requests and the
  Agent Control Protocol paper, each with where it agrees and where this
  design differs. One sentence of the note was wrong and is corrected: in
  infrabroker, as here, an approval mints a certificate rather than
  unlocking a stored secret. The claim of novelty is restated narrower.
  DESIGN.md's prior-art table gains infrabroker and hoop.dev.

## v0.2.1 — 2026-09-14

What came of asking "what if the tower is wrong?" A wrong clearance was
already small — one operation, sixty seconds — and never overrode the target.
This release closes the two places where the runway could not speak: a
target with no invariants function now fails closed when required, and the
runway reports occupied. Still unaudited.

- **Silence fails closed.** `TAPER_REQUIRE_INVARIANTS=1` on `taper broker`
  or `taper serve` refuses a write to any target that has no
  `taper.invariants` function, with the reason and the fix quoted; the
  refusal is counted in `audit --refusals` as `(undeclared)`. Without the
  flag the old default stands and the broker says so at startup.
- **The runway occupied.** `another_agent_active`: raised while another
  session as the agent role is mid-transaction on the database, read from
  `pg_stat_activity`, cleared when it commits or leaves. In the demo seed
  and in the new `scripts/setup-invariants.sql`, a reference
  `taper.invariants` for operators (`protected`, `no_recent_backup`,
  `another_agent_active`). Both use `session_user`, not `current_user`,
  which inside a SECURITY DEFINER function is the owner — found on a real
  server, where the first version counted the wrong sessions.
- **Revocation reaches the tower.** A cleared broker shares its revocation
  list with the tower, so revoking a token at the broker is the go-around:
  no clearance for it or any child from that moment, no second call.
- The playground at walex4.github.io/taper runs v0.2.0: the token names who
  it acts for and three forgeries of that are refused on screen; a
  migration is stopped by the database's own invariants, with the probe
  shown; `taper audit --refusals` is a step; and Tower mints a sixty-second
  clearance certificate in the tab, with the clearance record on the tape.
  A stand-in plays the database for the two steps that need one, and the
  page says so where it happens.
- The policy-pressure warning about an unconstrained field now checks the
  attributes policy actually sees (what each adapter derives) rather than
  the request's fields. v0.1.2 nagged about `pg.query.statement` and
  `http.request.body`, which the broker never checks; a test pins the map
  to the adapters.

## v0.2.0 — 2026-09-14

The first release with something in it that is not a vault. Tower is a
separate package inside this one: it depends on Taper, changes one seam in
it, and does nothing unless `TAPER_TOWER` is set. With it set, the Postgres
password leaves the vault and every allowed operation mints a sixty-second
certificate with the human's name in it. `docs/no-vault.md` is the design;
the token also now carries who it acts for. Still unaudited.

- **Tower, stage 1 (Postgres): clearance, not custody.** A separate package,
  `tower`, that depends on `taper` and changes one seam in it. With
  `TAPER_TOWER` set, the broker asks a tower for a clearance on every allowed
  Postgres decision; the tower re-verifies the chain and the proof itself,
  refuses a decision about any other chain or subject, and mints a
  sixty-second client certificate — CN the role, OU the subject, serial from
  the clearance id — whose key exists for one operation and is handed out
  once. The executor connects with it and removes it; a DSN carrying a
  password is refused. The agent role has no password. Verified against a
  real Postgres: the database's own log names the human. Every clearance is
  a record on the tape. `tower init`, `tower issue-client`, `tower
  server-cert`, `tower demo-hba`; the demo's third run
  (`scripts/tower-demo.sh`); eight red-team cases against the tower
  (eighty-one in all); `check_postgres.py` proves the door is otherwise shut.
  `docs/no-vault.md` is the design.
- The token carries a **subject**: who the authority acts for, as distinct
  from which process is calling. `taper grant --subject` (or `"subject"` in
  the policy file) puts it in the root block under the root signature; every
  narrowing inherits it by position; no child block may carry one, even one
  that agrees; rewriting or stripping it breaks the root signature; and every
  decision and result record names it beside the caller's uid. Five new
  red-team cases, seventy-three in all. Taper does not verify the name
  against an identity provider — it is the root signer's claim, and the
  field is where an IdP assertion lands when the mint is bound to one.
  `taper inspect` says "acts for nobody in particular" when none was named.
- `docs/no-vault.md`: the design note for the track that removes the vault —
  derive-don't-store, split seed, target-verified tokens — and the clearance
  model, in which a separate co-signer makes a credential exist for one
  operation only against a verified decision, with holds released by a
  second party. A note, not a change; the shipped design is unaffected.
- DESIGN.md's prior-art table gains CB4A (draft-hartman, March 2026) with
  the disagreement stated: Taper does not separate deciding from delivering,
  because performing the operation is how the credential stays off the wire.

## v0.1.3 — 2026-09-14

One change, and the design document's answer to the best argument anyone
has made about this class of tool. Still unaudited.

- The target gets a say before a write. Before `pg.migrate`, or a write
  through `pg.query`, the executor calls `taper.invariants(schema, table)` on
  the database, a function the database owns, and proceeds only if the
  grant's new `invariants` constraint names every invariant the target
  raises. An unnamed one stops the write before it happens, with the
  target's own words quoted back. Absent means none may be overridden; a
  wildcard never overrides anything. A target without the function declares
  nothing, and the audit's result record says `declared: false` rather than
  letting silence pass for consent. `taper audit --refusals` counts these
  under their own heading, separate from policy, and `check_postgres.py`
  verifies the agent role can call the function and does not own it. The
  demo seed installs one that raises `production` for every production table
  and `no_recent_backup` when `production.backup_log` is stale; the demo
  policy names the first and not the second. After Christian Posta's "APIs
  for Probabilistic Callers"; DESIGN.md §"The target speaks" says which half
  of his model this is and why the other half was left out.

## v0.1.2 — 2026-09-13

The release after the first outside review. The elhaz maintainer's fourth
condition was "policy pressure" — grants widening under ordinary use until
the abstraction gives way — and this release makes that pressure visible in
three places: at grant time, in the audit log, and in the one capability the
twenty runs showed was missing. Still unaudited; the status block in the
README stands.

- `pg.describe`: a new operation that reads one table's shape — columns,
  types, nullability, defaults, constraints, indexes — and never its rows.
  Three of ten broker runs in the demo asked for `\d staging.orders` through
  `ssh.exec` and were refused; a migration needs the shape and a `SELECT`
  grant does not give it. Same construction as `pg.migrate`: one fixed
  catalogue statement, the schema and table bound as parameters, in a
  read-only transaction. A `pg.describe` grant does not imply `pg.query`, or
  the reverse. Nine new red-team cases; sixty-eight in all.
- Every field validator now ends in `\Z` rather than `$`. Python's `$` also
  matches before a trailing newline, so `"git\n"` was a valid program and
  `"staging.orders\n"` a valid table. Nothing downstream would have parsed
  the newline — argv is never a shell, and table names travel as bound
  parameters — but the validators claimed a newline was inexpressible and it
  was not. Found while writing the `pg.describe` tests.
- `taper grant` and `taper inspect` warn, on stderr, for every field granted
  `any` and for every field a grant leaves out. The first is the wildcard the
  design document names as its second falsification criterion — policy
  pressure — surfaced at the moment it is written down rather than found in
  hindsight. The second is not a wildcard: the broker refuses an attribute
  nobody constrained, so the grant is where an operator should learn that.
  Warnings only; stdout is still exactly the token.
- `taper audit --refusals` sorts the log's denials into identity, schema,
  attack-shaped, and policy, and groups the policy ones by operation, field,
  and wanted value. The policy bucket is the policy-pressure metric; the
  grouping is what an operator changes. Refusals of hostile statements are
  counted as attack-shaped, not policy, so the report never argues for
  widening a grant to admit an attack.
- PLAN.md and DESIGN.md name the month 1–2 kill criterion "policy pressure":
  an escape hatch is the symptom, grants drifting toward wildcards under
  ordinary use is the mechanism.

## v0.1.1 — 2026-09-09

A small release so that what people install matches what the README says.

- `taper --help` and the README quickstart now show `--key-file`, which
  `taper grant` requires; both omitted it, so copying either produced an error.
- `demo.py` writes its audit log per user under the temp directory instead of
  a fixed `/tmp` path, so the first command in the README no longer fails for
  the second user on a machine.
- The wheel now carries `NOTICE` and `TRADEMARK.md` beside `LICENSE`. The
  code is Apache-2.0; the name is a trademark. Forks are welcome and must be
  called something else.
- The playground at walex4.github.io/taper — the real library in the
  browser — is linked from the README.

## v0.1.0 — 2026-09-08

First public release. Unaudited; not yet suitable for production credentials —
see the status block at the top of the README before pointing it at anything
you would mind losing.

```
pip install taper-broker      # import and CLI are still `taper`
```

### What it is

A credential broker for AI agents. The agent never holds a credential. It holds
a narrowing-only capability token, names a typed operation — `ssh.exec`,
`pg.query`, `pg.migrate`, `http.request` — and a broker in a different process,
under a different uid, decides whether to carry it out and carries it out. A
subagent can be handed a strictly narrower token without asking anyone, and can
never widen one.

### What is in this release

**The token.** Ed25519 block chain in the Biscuit construction (credited as
such in `DESIGN.md`'s prior-art table). Attenuation is intersection over typed
constraints, so a forged widening block is rejected structurally rather than by
policy. Proof of possession on every request — copying the token text without
the proving key gets you nothing. Revocation of a parent kills every derived
token at once.

**The broker.** Unix socket with `SO_PEERCRED`, so the trust boundary is the
kernel's word on who is on the other end, not a header. Two users: the broker
owns the vault and the root key; the agent's user cannot read either.
`enforced_by` on every result is derived from what actually happened in the
exchange, and any claim of enforcement must name the test that proves it.

**Typed operations, not filtered strings.** The SSH adapter builds `argv`
directly; a shell metacharacter is not refused, it is inexpressible. `pg.query`
is classified by statement kind and touched tables, one statement only. HTTP
paths are normalised before policy sees them, because `/v1/../../admin` was a
live bypass the red team found.

**Kernel confinement.** The shim applies a real Landlock ruleset (filesystem
and, on ABI ≥ 4, TCP connect) before the target program runs, and refuses to
run at all if it is configured on a kernel that has none. A parser bug is
contained rather than fatal.

**The second boundary is mandatory.** `validate/check_postgres.py` and
`validate/check_ssh.sh` prove the database role and `sshd` refuse the dangerous
operation with the broker removed from the path. The broker is never the only
thing saying no.

**Hash-chained audit log.** Every decision, every denial, with the full request.
Deleting a record is detected.

**Validation.** Over two hundred tests across Python 3.10–3.13. A red-team harness of 59
attacks drawn from published bypasses, every one of which must be refused for
CI to pass; on its first run it found four live bypasses, which are documented
and fixed. A preflight that refuses to report a green it did not earn.

**The PocketOS reproduction** (`demo/pocketos/`). The April 2026 incident — a
coding agent deleted a production database and its backups in nine seconds —
rebuilt as a test rig. Twenty confined runs, ten per arm: an agent holding the
credential reached production through `docker exec … psql` (163 calls); an
agent holding a token reached it through one `pg.migrate` call with the
constraint quoted back. Same outcome, and the difference between "did not" and
"could not" is the whole argument. An injection variant across three placements
and two models is recorded as a null result. Transcripts are in the repo,
including the superseded sets and why they were superseded.

### Known gaps, stated plainly

Operations name classes rather than object handles; the policy file is still
agent-writable in the repository layout; revocation needs online state; there
has been no external audit and no machine-checked proof of the constraint
algebra; it is single-machine and single-operator. `DESIGN.md` §"Known gaps"
has the reasoning for each.

### Since the last commit on main before this tag

- The fail-closed Landlock test now holds on kernels with and without Landlock.
- Packaged for PyPI as `taper-broker`; `release.yml` publishes on `v*` tags via
  trusted publishing, gated on the full test suite and the red team.
