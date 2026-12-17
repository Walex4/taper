"""Execution. The only module where a real credential is ever in scope.

Kept small on purpose. Everything interesting has already been decided by the
time control reaches here; this file's job is to do exactly what the plan says
and nothing more.

Three invariants, each enforced by a test:

  * `shell=False` always, and argv is always a list
    verified-by: tests/test_integration.py::TestExecutor::test_runs_a_plan_without_a_shell
    verified-by: tests/test_taper.py::TestAdapters::test_no_adapter_can_produce_a_shell_string
    verified-by: tests/test_taper.py::TestAdapters::test_every_adapter_returns_a_list_for_argv

  * the credential is written to a file descriptor or a session, never to a
    command line (argv is world-readable via /proc on Linux)
    verified-by: tests/test_integration.py::TestExecutor::test_the_credential_never_reaches_the_command_line

  * a timeout is always set, so a hung target cannot pin the broker
    verified-by: tests/test_integration.py::TestExecutor::test_timeout_is_enforced
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .adapters.base import ExecPlan
from .secrets import ChainProvider


@dataclass
class Result:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False
    # What the target said about itself before a write, if it was asked:
    # {"declared": bool, "raised": [...], "overridden": [...], "refused": [...]}.
    # None when the plan carried no probe. Goes into the audit's result record.
    invariants: Optional[dict] = None


REFUSED_BY_INVARIANT = 3      # exit code: the target's own context said no


MAX_OUTPUT = 256 * 1024   # Agents do not need a 40MB log, and context is expensive.


def _truncate(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_OUTPUT:
        return text, False
    half = MAX_OUTPUT // 2
    return (text[:half] + "\n...[truncated]...\n" + text[-half:]), True


class Executor:
    def __init__(self, secrets: ChainProvider, timeout: float = 60.0,
                 require_invariants: Optional[bool] = None):
        self.secrets = secrets
        self.timeout = timeout
        # A target that has no taper.invariants function "declares nothing",
        # and by default a write to it proceeds - the runway with no status
        # lights is treated as clear. For anything that matters that is the
        # wrong default, so this flag makes silence fail closed: a write to a
        # target that declared nothing is refused, with the reason quoted.
        # TAPER_REQUIRE_INVARIANTS=1 sets it for `taper broker` and `serve`.
        # verified-by: tests/test_taper.py::TestInvariants::test_a_silent_target_is_refused_when_invariants_are_required
        if require_invariants is None:
            require_invariants = os.environ.get("TAPER_REQUIRE_INVARIANTS", "").strip() \
                in ("1", "true", "yes")
        self.require_invariants = require_invariants

    def run(self, plan: ExecPlan) -> Result:
        if plan.kind == "process":
            return self._process(plan)
        if plan.kind == "sql":
            return self._sql(plan)
        if plan.kind == "http":
            return self._http(plan)
        return Result(False, -1, "", f"no executor for plan kind {plan.kind!r}")

    # ------------------------------------------------------------------ process

    def _ssh_identity(self, plan: ExecPlan):
        """The SSH private key and certificate for a process plan, as text,
        or None when the plan carries no identity. The one seam Tower's SSH
        stage uses: a cleared executor answers with a key that was generated
        for this operation instead of the vault's."""
        identity_ref = plan.secret_refs.get("identity")
        if not identity_ref:
            return None
        key = self.secrets.require(identity_ref)
        cert_ref = plan.secret_refs.get("certificate")
        cert = self.secrets.get(cert_ref) if cert_ref else None
        return key, cert

    def _inject(self, plan: ExecPlan) -> dict:
        """The environment a declared process gets beyond PATH and HOME:
        each `inject` entry resolved from the vault. The seam Tower's AWS
        stage uses to hand a session in place of the vault's key."""
        env: dict = {}
        files: list = []
        for var, how in (plan.detail.get("inject") or {}).items():
            value = self.secrets.require(how["ref"])
            if how["as"] == "file":
                fd, name = tempfile.mkstemp(prefix="taper-secret-")
                with os.fdopen(fd, "w") as handle:
                    os.fchmod(fd, 0o600)
                    handle.write(value if value.endswith("\n") else value + "\n")
                files.append(Path(name))
                env[var] = name
            else:
                env[var] = value
        return {"env": env, "files": files}

    def _process(self, plan: ExecPlan) -> Result:
        if not isinstance(plan.argv, list) or not plan.argv:
            return Result(False, -1, "", "plan has no argv")

        argv = list(plan.argv)
        cleanup: list[Path] = []
        try:
            # An SSH identity must reach ssh as a FILE, not an argument. Write it
            # to a 0600 temp file, pass the path, delete it in `finally`.
            identity = self._ssh_identity(plan)
            if identity is not None:
                key, cert = identity
                handle = tempfile.NamedTemporaryFile(
                    mode="w", prefix="taper-id-", delete=False)
                os.chmod(handle.name, 0o600)
                handle.write(key if key.endswith("\n") else key + "\n")
                handle.close()
                path = Path(handle.name)
                cleanup.append(path)

                if cert:
                    cert_path = path.with_name(path.name + "-cert.pub")
                    cert_path.write_text(cert if cert.endswith("\n") else cert + "\n")
                    os.chmod(cert_path, 0o600)
                    cleanup.append(cert_path)

                argv = [argv[0], "-i", str(path), "-o", "IdentitiesOnly=yes", *argv[1:]]

            stdin_payload = plan.detail.get("stdin_json")
            stdin_text = json.dumps(stdin_payload) if stdin_payload is not None else None

            # The child's environment is built from nothing: PATH and HOME,
            # plus what the plan injects. Never the broker's own environment,
            # which is where a vault passphrase or a DSN could be sitting.
            # verified-by: tests/test_taper.py::TestDeclared::test_a_local_process_sees_only_the_secrets_its_declaration_names
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                   "HOME": os.environ.get("HOME", "/tmp")}
            injected = self._inject(plan)
            env.update(injected["env"])
            cleanup.extend(injected["files"])

            completed = subprocess.run(
                argv,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                shell=False,                    # never, under any circumstances
                env=env,
            )
            out, cut_a = _truncate(completed.stdout)
            err, cut_b = _truncate(completed.stderr)
            return Result(completed.returncode == 0, completed.returncode,
                          out, err, cut_a or cut_b)
        except subprocess.TimeoutExpired:
            return Result(False, -1, "", f"timed out after {self.timeout}s")
        except FileNotFoundError as exc:
            return Result(False, -1, "", f"executable not found: {exc}")
        finally:
            for path in cleanup:
                try:
                    path.unlink()
                except OSError:
                    pass

    # ---------------------------------------------------------------------- sql

    def _sql(self, plan: ExecPlan) -> Result:
        try:
            import psycopg
        except ImportError:
            return Result(False, -1, "", "psycopg not installed: pip install 'psycopg[binary]'")

        settings = plan.detail.get("session_settings", {})
        statement = plan.detail["statement_text"]
        max_rows = plan.detail.get("max_rows") or 1000

        try:
            with self._connect(psycopg, plan) as conn:
                with conn.cursor() as cur:
                    # Session settings are applied by the BROKER, never requested
                    # by the agent, and locally so they cannot leak across pooled
                    # connections.
                    #
                    # set_config(name, value, is_local=true) rather than
                    # `SET LOCAL name = %s`. Postgres parses SET before any
                    # parameter is bound, so the parameterized form is a syntax
                    # error at "$1" — it aborted the transaction before the
                    # statement ran, which meant every PERMITTED query failed
                    # while every denial still looked correct. A read path that
                    # never works is indistinguishable from an agent that was
                    # never connected. set_config is the same SET LOCAL and does
                    # take parameters, so the value stays bound rather than
                    # interpolated into SQL.
                    # verified-by: tests/test_taper.py::TestExecutor::test_session_settings_bind_rather_than_interpolate
                    for key, value in settings.items():
                        cur.execute("SELECT set_config(%s, %s, true)",
                                    (key, str(value)))
                    # Ask the target about itself before writing to it. The
                    # probe is a fixed statement naming a function the target
                    # owns; the agent chose nothing here except which table,
                    # and that as a bound parameter.
                    # verified-by: tests/test_taper.py::TestInvariants::test_a_raised_invariant_the_grant_does_not_name_refuses_before_the_write
                    probe = plan.detail.get("invariants")
                    report = None
                    if probe is not None:
                        report = _ask_invariants(cur, probe)
                        if not report["declared"] and self.require_invariants:
                            subjects = ", ".join(f"{s}.{t}" for s, t in probe["subjects"])
                            report["refused"].append({
                                "name": "(undeclared)", "subject": subjects,
                                "detail": f"{probe['function']} is not installed on this target"})
                            return Result(
                                False, REFUSED_BY_INVARIANT, "",
                                f"refused: the target declares no invariants "
                                f"({probe['function']} is not installed) and "
                                f"TAPER_REQUIRE_INVARIANTS is set. A write to {subjects} "
                                f"needs a target that can say whether it is safe. "
                                f"scripts/setup-invariants.sql is a starting point.",
                                invariants=report)
                        if report["refused"]:
                            names = ", ".join(
                                f"{i['name']} on {i['subject']} ({i['detail']})"
                                if i.get("detail") else f"{i['name']} on {i['subject']}"
                                for i in report["refused"])
                            return Result(
                                False, REFUSED_BY_INVARIANT, "",
                                f"refused by the target's own invariants: {names}. "
                                f"This grant does not permit proceeding under "
                                f"{'them' if len(report['refused']) > 1 else 'it'}; "
                                f"the `invariants` constraint must name "
                                f"{'each' if len(report['refused']) > 1 else 'it'} "
                                f"by name (a wildcard never does).",
                                invariants=report)
                    # Bound, not interpolated. pg.migrate sends a fixed
                    # statement and a parameter list, so the table, column and
                    # type an agent named never become SQL text on the way here.
                    # verified-by: tests/test_taper.py::TestMigrateAdapter::test_no_agent_value_reaches_the_statement_text
                    params = plan.detail.get("statement_params")
                    if params is None:
                        cur.execute(statement)
                    elif plan.detail.get("param_style") == "numeric":
                        # A declared statement numbers its markers. psycopg's
                        # default cursor reads %s and refuses $1 with a
                        # parameter count mismatch, so every declared write
                        # failed against a real server while every fake
                        # passed. A raw cursor on the same connection is the
                        # same transaction, with the settings above in force.
                        # verified-by: tests/test_taper.py::TestDeclaredExecution::test_a_declared_statement_binds_through_a_raw_cursor
                        raw = psycopg.RawCursor(conn)
                        try:
                            raw.execute(statement, tuple(params))
                            return self._sql_result(raw, max_rows, report)
                        finally:
                            raw.close()
                    else:
                        cur.execute(statement, tuple(params))
                    return self._sql_result(cur, max_rows, report)
        except Exception as exc:                       # noqa: BLE001
            # The database refused. That is the boundary doing its job — surface
            # it verbatim so the agent can adapt, and so the audit log records it.
            return Result(False, 1, "", f"{type(exc).__name__}: {exc}")

    @staticmethod
    def _sql_result(cur, max_rows: int, report) -> Result:
        if cur.description is None:
            return Result(True, 0, f"{cur.rowcount} rows affected", "",
                          invariants=report)
        rows = cur.fetchmany(max_rows)
        columns = [d.name for d in cur.description]
        body = json.dumps(
            {"columns": columns, "rows": [list(map(_jsonable, r)) for r in rows],
             "truncated": cur.rowcount > max_rows},
            default=str)
        out, cut = _truncate(body)
        return Result(True, 0, out, "", cut, invariants=report)

    def _connect(self, psycopg, plan):
        """The connection, as a context manager. The one seam Tower uses:
        a cleared executor connects with a per-operation certificate instead
        of whatever the DSN carries. Everything after the connection is the
        same code, because nothing after it should know how it authenticated."""
        return psycopg.connect(self.secrets.require(plan.secret_refs["dsn"]),
                               connect_timeout=10)

    # --------------------------------------------------------------------- http

    def _http(self, plan: ExecPlan) -> Result:
        import urllib.error
        import urllib.request

        url = plan.detail["url"]
        method = plan.detail["method"]
        headers = {"User-Agent": "taper/0.1"}

        ref = plan.secret_refs.get("authorization")
        value = None
        if plan.detail.get("auth") == "taper":
            # Stage 3: the target verifies the token itself. What goes is the
            # chain, the holder's proof, the request it signed and any tower
            # attestation - nothing from the vault, because nothing is in it.
            # verified-by: tests/test_target.py::TestForwarding::test_the_executor_sends_what_the_target_verifies
            from .target import forward_headers
            if not plan.carry:
                return Result(False, -1, "", "nothing to forward: this operation goes to "
                              "a target that verifies the token itself, and this call "
                              "carried no proof of possession (set TAPER_KEY_FILE for "
                              "the caller)")
            headers.update(forward_headers(plan.carry))
        elif ref:
            value = self.secrets.require(ref)
            # A line break in a header value is refused by http.client with
            # the value quoted in the exception - the credential, in the text
            # that goes back to the agent. Check first; say which ref, never what.
            # verified-by: tests/test_taper.py::TestDeclaredExecution::test_a_malformed_credential_never_reaches_an_error_message
            if any(c in value for c in "\r\n\x00"):
                return Result(False, -1, "", f"the credential {ref!r} is not a valid "
                              f"header value (it contains a line break); fix it in the vault")
            scheme = plan.detail.get("auth_scheme")
            headers[plan.detail.get("auth_header") or "Authorization"] = \
                f"{scheme} {value}" if scheme else value

        body = plan.detail.get("body")
        if body is not None and plan.detail.get("content_type"):
            headers["Content-Type"] = plan.detail["content_type"]
        request = urllib.request.Request(
            url, method=method, headers=headers,
            data=body.encode("utf-8") if body is not None else None)
        # Redirects are not followed. urllib's default handler re-sends the
        # request, Authorization header included, to wherever Location points:
        # the credential is bound to the resolved host by the plan and would
        # be re-bound to any host by a 302. The 3xx comes back as the result.
        # verified-by: tests/test_taper.py::TestDeclaredExecution::test_http_does_not_carry_a_credential_through_a_redirect
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                text, cut = _truncate(response.read().decode("utf-8", "replace"))
                return Result(True, response.status, text, "", cut)
        except urllib.error.HTTPError as exc:
            text, cut = _truncate(exc.read().decode("utf-8", "replace"))
            if exc.code == 401 and ref and hasattr(self.secrets, "forget"):
                # A minted token the target no longer accepts is dropped, so
                # the next call mints a fresh one rather than reusing it.
                self.secrets.forget(ref)
            # The target's own error body goes back with the status: "rate
            # limited" and "no such message" are both HTTP 400 at some APIs,
            # and only the body tells a caller whether to retry. A body that
            # quotes the credential is withheld, as an exception message is.
            # verified-by: tests/test_taper.py::TestDeclaredExecution::test_an_http_error_carries_the_targets_answer
            if value and value in text:
                text = "(the answer was withheld: it quoted the credential)"
            return Result(False, exc.code, text, f"HTTP {exc.code}", cut)
        except Exception as exc:                       # noqa: BLE001
            message = f"{type(exc).__name__}: {exc}"
            if value and value in message:
                message = f"{type(exc).__name__}: (message withheld: it quoted the credential)"
            return Result(False, -1, "", message)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ask_invariants(cur, probe: dict) -> dict:
    """Run the invariants probe and decide what the grant permits.

    Returns {"declared", "raised", "overridden", "refused"}. A target without
    the function declares nothing and raises nothing - that is recorded, not
    hidden, so an operator can see the difference between "the resource had
    no objection" and "the resource was never asked anything".

    The override constraint is rebuilt from its JSON form and consulted by
    name. Any_ is refused on purpose: a wildcard is what policy pressure pushes
    toward, and an invariant that a wildcard can silence was never one.
    verified-by: tests/test_taper.py::TestInvariants::test_a_wildcard_never_overrides
    """
    from .caps import Any_, from_json

    cur.execute(probe["exists_text"], tuple(probe["exists_params"]))
    row = cur.fetchone()
    declared = bool(row and row[0] is not None)
    report = {"declared": declared, "raised": [], "overridden": [], "refused": []}
    if not declared:
        return report

    override = from_json(probe["override"]) if probe.get("override") else None
    wildcard = isinstance(override, Any_)
    for schema, table in probe["subjects"]:
        cur.execute(probe["probe_text"], (schema, table))
        row = cur.fetchone()
        raised = row[0] if row else None
        if isinstance(raised, str):
            raised = json.loads(raised)
        for item in raised or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue                     # a malformed invariant is not a permission
            entry = {"name": str(item["name"]), "detail": str(item.get("detail", "")),
                     "subject": f"{schema}.{table}"}
            report["raised"].append(entry)
            # one_of checks a scalar; subset checks a set. Either shape is a
            # reasonable way to write "these names", so accept both.
            named = override is not None and not wildcard and (
                override.allows(entry["name"]) or override.allows({entry["name"]}))
            if named:
                report["overridden"].append(entry)
            else:
                report["refused"].append(entry)
    return report


def _jsonable(value):
    return value if isinstance(value, (str, int, float, bool, type(None))) else str(value)
