"""The preflight gate folded into the server: 21 tools, enforced refusal, provable receipts.

Every test here started as a live probe during the consolidation and is kept because each
pins a CONTRACT, not an implementation detail:

- the tool count and names are the mount story ("one server, 21 tools");
- the producer id `sagrada-mcp/0.3` and the reason-code vocabulary are frozen with the
  demo page (glass-box plan, master-sequence contract 2);
- every receipt must verify under the INSTALLED PUBLISHED er1-verify — producer against
  independent verifier, not self-consistency (the NFC defect hid for months because the
  only cross-check was ASCII-only and self-referential);
- the hook's exit codes are Claude Code's PreToolUse interface: 2 blocks, 0 allows,
  and internal errors FAIL OPEN (a broken hook must not brick every tool call).
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

# tests/ sits at the repo root here (it was one level deeper in the tree this
# package was extracted from), so the root is two parents up, not three.
REPO = Path(__file__).resolve().parent.parent


def _mk_repo(tmp_path: Path) -> Path:
    (tmp_path / "decisions.sagrada").write_text(
        "ban lib:boto3\nsatisfies dep:numpy >=2.0\n")
    return tmp_path


@pytest.fixture()
def server(tmp_path, monkeypatch):
    """A fresh server module bound to a temp repo (gate singleton reset)."""
    _mk_repo(tmp_path)
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    from sagrada_mcp import server as S

    S._gate = None          # reset the singleton so the env var is honored
    yield S
    S._gate = None


def test_the_server_exposes_exactly_24_tools(server):
    tools = sorted(t.name for t in asyncio.run(server.mcp.list_tools()))
    assert len(tools) == 24, tools
    for name in ("preflight_action", "list_beliefs", "verify_receipt", "cloak_check_patch", "cloak_compress_handoff", "cloak_audit_lean_drift"):
        assert name in tools


def test_halt_carries_receipt_fix_and_frozen_producer_id(server, tmp_path):
    out = json.loads(server.preflight_action(
        "write_file", {"content": "import boto3\n", "path": "backup.py"}))
    assert out["verdict"] == "HALT" and out["allowed"] is False
    assert out["receipt"]["decision"]["reason_code"] == "BANNED_ENTITY"
    assert out["fix"]["conflicting_belief_id"] == "lib:boto3"
    # The frozen producer contract: rename this and receipt consumers break.
    assert out["receipt"]["operator_version"] == "sagrada-mcp/0.3"


def test_allow_and_halt_both_land_in_the_ledger(server, tmp_path):
    server.preflight_action("write_file", {"content": "import boto3\n", "path": "b.py"})
    server.preflight_action("pip_install", {"package": "numpy", "version": "2.1.0"})
    lines = (tmp_path / ".sagrada" / "receipts.jsonl").read_text().splitlines()
    verdicts = [json.loads(l)["decision"]["verdict"] for l in lines]
    assert verdicts == ["HALT", "ALLOW"], "ALLOW must be recorded too — an audit " \
        "trail that only shows refusals cannot prove what was permitted"


def test_verify_receipt_recomputes_the_verdict(server):
    out = json.loads(server.preflight_action(
        "write_file", {"content": "import boto3\n", "path": "b.py"}))
    v = json.loads(server.verify_receipt(out["receipt"]))
    assert v["ok"] is True
    assert v["recomputed_verdict"] == "HALT"


def test_verify_receipt_states_the_chain_scope(server):
    """Receipt chains are PER-GATE-PROCESS, not per-repo, so one ledger holds several chains and
    sequence numbers repeat across them. That is the scope SCOPE_OF_CERTIFICATION states ("within
    a chain"), but a reader who sees two `sequence_number: 0` lines cannot tell it from tampering
    unless the verifier SAYS so. This pins the saying."""
    out = json.loads(server.preflight_action(
        "write_file", {"content": "import boto3\n", "path": "b.py"}))
    v = json.loads(server.verify_receipt(out["receipt"]))
    scope = v["chain_scope"]
    assert scope["chain_root_hash"] == out["receipt"]["chain"]["chain_root_hash"]
    assert scope["sequence_number"] == out["receipt"]["chain"]["sequence_number"]
    assert "chain_root_hash" in scope["note"] and "repo-wide" in scope["note"], scope["note"]


def test_tampered_receipt_fails_verification(server):
    out = json.loads(server.preflight_action(
        "write_file", {"content": "import boto3\n", "path": "b.py"}))
    rec = out["receipt"]
    rec["decision"]["verdict"] = "ALLOW"          # forge the verdict
    v = json.loads(server.verify_receipt(rec))
    assert v["ok"] is False


def test_receipts_verify_under_the_published_er1_verify(server):
    er1 = pytest.importorskip("er1_verify")
    out = json.loads(server.preflight_action(
        "write_file", {"content": "import boto3\n", "path": "b.py"}))
    res = er1.verify(out["receipt"])
    assert res["ok"], res["errors"]


def test_list_beliefs_reports_what_the_gate_enforces(server):
    out = json.loads(server.list_beliefs())
    entities = {b["entity"] for b in out["beliefs"]}
    assert {"lib:boto3", "dep:numpy"} <= entities


# ── the PreToolUse hook: Claude Code's enforced layer ──

def _run_hook(payload, cwd_env=None):
    # Inherit the real environment: the hand-built one pointed PYTHONPATH at
    # `chain-receipt-core/python`, a path that exists only in the private upstream, and
    # pinned PATH to /usr/bin:/bin. It passed only because the subprocess is launched via
    # an absolute sys.executable and resolves the package from the install — i.e. the env
    # was inert. The vendored chain_receipt_core resolves through sagrada_mcp._vendor.
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    return subprocess.run(
        [sys.executable, "-m", "sagrada_mcp.preflight_hook"],
        input=payload if isinstance(payload, str) else json.dumps(payload),
        capture_output=True, text=True, cwd=str(REPO), env=env)


def test_hook_blocks_with_exit_2_and_a_provable_refusal(tmp_path):
    _mk_repo(tmp_path)
    r = _run_hook({"tool_name": "Write",
                   "tool_input": {"content": "import boto3\n", "path": "b.py"},
                   "cwd": str(tmp_path)})
    assert r.returncode == 2
    assert "BLOCKED" in r.stderr and "receipts.jsonl" in r.stderr
    assert "fix (comply)" in r.stderr and "fix (supersede)" in r.stderr
    assert (tmp_path / ".sagrada" / "receipts.jsonl").exists()


def test_hook_allows_with_exit_0(tmp_path):
    _mk_repo(tmp_path)
    r = _run_hook({"tool_name": "Write",
                   "tool_input": {"content": "print('hi')\n", "path": "x.py"},
                   "cwd": str(tmp_path)})
    assert r.returncode == 0, r.stderr


def test_hook_fails_open_on_garbage_payload():
    r = _run_hook("this is not json")
    assert r.returncode == 0
    assert "allowing" in r.stderr


# ── external-review wave 1: the gate must not stop gating when its log is unwritable ──

def test_halt_survives_an_unwritable_ledger(tmp_path, monkeypatch):
    """Gemini#3 / Fable#F1: `.sagrada` squatted by a regular FILE made mkdir raise, the
    exception propagated out of _handle_preflight, and the hook's fail-open turned a computed
    HALT into an ALLOW. A gate that stops gating when its log is unwritable is not a gate."""
    _mk_repo(tmp_path)
    (tmp_path / ".sagrada").write_text("i am a file, not the ledger directory")
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    from sagrada_mcp import server as S
    S._gate = None
    out = json.loads(S.preflight_action("write_file", {"content": "import boto3\n", "path": "b.py"}))
    assert out["verdict"] == "HALT" and out["allowed"] is False   # verdict stands
    assert "ledger_error" in out                                  # and the failure is surfaced
    S._gate = None


def test_gate_reloads_superseded_rules_within_a_session(tmp_path, monkeypatch):
    """Gemini#7: the long-lived singleton never re-read the config, so `retry after
    superseding` — exactly what suggest_fix tells the agent to do — looped forever."""
    repo = _mk_repo(tmp_path)
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    from sagrada_mcp import server as S
    S._gate = None
    first = json.loads(S.preflight_action("write_file", {"content": "import boto3\n", "path": "b.py"}))
    assert first["verdict"] == "HALT"
    # the agent supersedes the rule by editing the config, as suggest_fix instructs
    (repo / "decisions.sagrada").write_text("satisfies dep:numpy >=2.0\n")   # boto3 ban removed
    second = json.loads(S.preflight_action("write_file", {"content": "import boto3\n", "path": "b.py"}))
    assert second["verdict"] == "ALLOW"                           # was: HALT forever until restart
    S._gate = None


# ── external-review wave 2: an empty gate must announce that it enforces nothing ──

def test_zero_beliefs_surfaces_a_coverage_warning(tmp_path, monkeypatch):
    """Sonnet#4: with no beliefs, every action is ALLOW with a confident signed receipt. An
    operator who forgot decisions.sagrada would read that as 'enforced and clean'. Say it."""
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))     # empty repo, no config
    from sagrada_mcp import server as S
    S._gate = None
    out = json.loads(S.preflight_action("Write", {"content": "import boto3\n", "path": "x.py"}))
    assert out["verdict"] == "ALLOW"
    assert "coverage_warning" in out and "not enforcing" in out["coverage_warning"]
    lb = json.loads(S.list_beliefs())
    # Re-pinned for step 2 (builtins): the count is never zero anymore — the builtin
    # self-protection set is always in force — but the warning must still fire when
    # the REPO contributed nothing, and everything listed must be builtin-authority.
    assert "coverage_warning" in lb
    assert lb["count"] > 0 and all(b["authority"] == "builtin" for b in lb["beliefs"])
    S._gate = None


def test_verify_receipt_pinned_key_rejects_a_foreign_signer(server):
    """verify_receipt without a pin proves internal consistency; with the pinned key it also
    proves authorship. A receipt from a different gate must fail the pin."""
    out = json.loads(server.preflight_action("Write", {"content": "import boto3\n", "path": "b.py"}))
    rec = out["receipt"]
    real_key = rec["signature"]["public_key"]
    assert json.loads(server.verify_receipt(rec))["ok"] is True
    assert json.loads(server.verify_receipt(rec, trusted_key=real_key))["ok"] is True
    foreign = "A" * len(real_key)
    res = json.loads(server.verify_receipt(rec, trusted_key=foreign))
    assert res["ok"] is False


# ── verify_receipt now answers "is this THIS REPO'S operator?", not just "is it self-consistent" ──


def _repo_with_gate(tmp_path, monkeypatch):
    from sagrada_preflight.gate import RepoGate
    (tmp_path / "requirements.txt").write_text("requests==2.0\n")
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    return RepoGate(tmp_path, operator_version="sagrada-mcp/0.3")


def test_verify_receipt_confirms_a_receipt_from_this_repos_operator(tmp_path, monkeypatch):
    import json as _json
    import sagrada_mcp.server as S

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})
    out = _json.loads(S.verify_receipt(r))
    assert out["verdict"] == "VERIFIED"
    assert out["continuity"]["status"] == "in_chain"


def test_verify_receipt_flags_a_receipt_signed_by_a_key_this_repo_never_used(tmp_path, monkeypatch):
    """The gap this closes: a signature check alone says 'signed by the key it names', which a
    forger with a fresh key satisfies trivially. Continuity asks whose key it is."""
    import json as _json
    import sagrada_mcp.server as S
    from sagrada_preflight import receipt as R

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})

    sk, _pub = R.generate_keypair()
    body = {k: v for k, v in r.items() if k != "signature"}
    stranger = R.sign({**body, "signature": None}, sk)

    out = _json.loads(S.verify_receipt(stranger))
    assert out["continuity"]["status"] == "foreign"
    assert out["verdict"] in ("VERIFIED_FOREIGN", "FAILED")


def test_verify_receipt_still_accepts_a_receipt_from_a_RETIRED_key(tmp_path, monkeypatch):
    """Rotation must not orphan history. An old receipt was signed by a key the repo legitimately
    retired under a signed handoff, so it still belongs to this repo's chain."""
    import json as _json
    import sagrada_mcp.server as S
    from sagrada_preflight import operator_key as K

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})
    K.rotate(tmp_path, sequence_number=1)

    out = _json.loads(S.verify_receipt(r))
    assert out["continuity"]["status"] == "in_chain"
    assert "earlier key" in out["continuity"]["detail"]


def test_verify_receipt_reports_a_broken_chain_rather_than_measuring_with_it(tmp_path, monkeypatch):
    """If the repo's own key history does not verify, the ruler is bent — no reading taken with
    it should be reported as a pass."""
    import json as _json
    import sagrada_mcp.server as S
    from sagrada_preflight import operator_key as K

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})
    K.rotate(tmp_path, sequence_number=1)
    _, _, hist = K.key_paths(tmp_path)
    hist.write_text("")                      # erase the handoff that explains the new key

    out = _json.loads(S.verify_receipt(r))
    assert out["verdict"] == "CONTINUITY_BROKEN"


def test_verify_receipt_does_not_claim_a_pass_when_there_is_nothing_to_check_against(tmp_path, monkeypatch):
    """An absent anchor is an absent answer, not a clean bill of health."""
    import json as _json
    import sagrada_mcp.server as S
    from sagrada_preflight import operator_key as K

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})
    _, pub, _ = K.key_paths(tmp_path)
    pub.unlink()

    out = _json.loads(S.verify_receipt(r))
    assert out["continuity"]["status"] == "no_repo_key"


# ── 2026-08-06 publish gate: a degraded scan must not read as a clean pass ────────────────────


def test_unreadable_rules_do_not_produce_a_clean_allow(tmp_path, monkeypatch):
    """`chmod 000 decisions.sagrada` silently disabled enforcement.

    scan_repo swallowed every read error with `except Exception: continue`, so an unreadable
    rules file yielded an empty belief set — and an empty belief set means "no rule forbids
    this". The gate returned a signed ALLOW for a banned package, and the enforcing hook keys on
    `allowed`, so the install ran. "No rules" and "could not read the rules" are opposite
    situations that produced identical output.
    """
    import json as _json
    import sagrada_mcp.server as S

    (tmp_path / "decisions.sagrada").write_text("ban dep:banned_pkg\n")
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    S._gate = None

    assert _json.loads(S.preflight_action("Bash", {"command": "pip install banned_pkg"}))["verdict"] == "HALT"

    (tmp_path / "decisions.sagrada").chmod(0o000)
    try:
        out = _json.loads(S.preflight_action("Bash", {"command": "pip install banned_pkg"}))
        assert out["allowed"] is False, "the hook keys on `allowed`; True here means the install runs"
        assert "gate_degraded" in out
        assert out["gate_degraded"]["unreadable"], "must name the file it could not read"
        # And no receipt at all. Previously the gate minted first and set `allowed = False`
        # beside it, so the ledger recorded a SIGNED ALLOW for an action that was blocked —
        # the attestation contradicted the enforcement. Refusing to mint is the only shape
        # where the two cannot disagree.
        assert out["verdict"] is None and out["receipt_id"] is None
        assert "receipt" not in out
    finally:
        (tmp_path / "decisions.sagrada").chmod(0o644)
        S._gate = None


def test_a_repo_with_no_rules_is_still_usable(tmp_path, monkeypatch):
    """The fix must not turn 'this repo has no rules yet' into a blocked gate — that would make
    the tool unusable on first install, which is worse than the bug."""
    import json as _json
    import sagrada_mcp.server as S

    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    S._gate = None
    out = _json.loads(S.preflight_action("Bash", {"command": "pip install anything"}))
    assert out["allowed"] is True
    assert "gate_degraded" not in out
    assert "coverage_warning" in out, "silence about an unenforced gate is its own problem"
    S._gate = None


def test_an_errored_continuity_check_is_not_reported_as_a_finding(tmp_path, monkeypatch):
    """CONTINUITY_UNCHECKED, not VERIFIED_FOREIGN.

    Falling through to FOREIGN told the reader "a different operator signed this" when the truth
    was "the check did not run" — inventing evidence out of a failure to gather any.
    """
    import json as _json
    import sagrada_mcp.server as S

    g = _repo_with_gate(tmp_path, monkeypatch)
    r = g.check("pip_install", {"package": "requests", "version": "9.9"})

    monkeypatch.setattr(S._operator_key, "read_public",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("disk gone")))
    out = _json.loads(S.verify_receipt(r))
    assert out["continuity"]["status"] == "error"
    assert out["verdict"] == "CONTINUITY_UNCHECKED"
