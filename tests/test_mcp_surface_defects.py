"""The SHIPPED MCP surface — two defect classes measured 2026-08-10, pinned RED.

The gate has two entry points and they are not the same gate.

1. **The advertised tool disagrees with the enforced hook.** `preflight_action` is
   what the server's own instructions tell every model to call first, and it is the
   ONLY entry point available in an MCP client that has no PreToolUse mechanism.
   `server.py::_handle_preflight(tool, args, cwd=None)` takes a `cwd`; the hook passes
   the PreToolUse payload's `cwd`, and `preflight_action` passes nothing. Downstream,
   `gate.py::_assert_bash_write_paths` SKIPS every relative token when `cwd is None`
   ("a relative name with no cwd is a guess"), so the whole relative-write family
   asserts nothing and returns a signed, green, coverage-clean ALLOW through the tool
   while the hook HALTs the identical call. The class is *entry-point divergence*, not
   one command: `>`, `>>`, `touch`, `tee`, `sed -i`, `mv`, `cp`, `truncate`, `rm` all
   measured ALLOW/HALT split on the same repo. `Write{file_path: "CLAUDE.md"}` — a
   relative path through the STRUCTURED channel — already HALTs through the tool, which
   is what fixes the direction: relative means repo-root-relative here, and the Bash
   channel is the one that is wrong.

2. **`ingest_text` cannot reach its own advertised output.** `TrackResult.coherence_impact`
   is declared `Optional[str]` (sagrada_tracker/config.py:37) and
   `ReasoningTracker._detect_coherence_impact` returns exactly `"contradiction_created"` /
   `"contradiction_resolved"` / `None`. server.py:396 calls `.get("new_contradictions")`
   on it. So the moment an ingested claim actually changes the contradiction count —
   the one case the tool exists for — the call raises
   `AttributeError: 'str' object has no attribute 'get'`, and the `contradictions`
   field the docstring advertises ("auto-extracts claims, detects contradictions",
   "flags any contradictions") is unreachable on every code path. The two tests that
   PASS today are the ones where nothing happened (`coherence_impact is None`).

Harness notes: this file lives in `sagrada_mcp/tests/` because that package already
has one. The tracker seam is driven with genuine `TrackResult` dataclass instances
rather than the compiled engine, and `test_the_tracker_really_returns_a_bare_string`
measures the REAL producer so the stub cannot be dismissed as a straw man. `mcp` is
importorskip-guarded — without it `sagrada_mcp.server` will not import at all.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

# tests/ sits at the repo root here (it was one level deeper in the tree this
# package was extracted from), so the root is two parents up, not three.
REPO = Path(__file__).resolve().parent.parent

# Files the builtin self-protection set bans outright (sagrada_preflight/builtins.py):
# the rules files, the lock, the ledger, and the hook registration itself.
PROTECTED_WRITE_COMMANDS = [
    # The reviewers' literal repro.
    "echo hi > CLAUDE.md",
    # Same effect, different redirect operator — pinning the family, not the spelling.
    "echo hi >> AGENTS.md",
    # Creation/mtime touch of the file that decides whether the hook runs at all.
    "touch .claude/settings.json",
    # A write position that is not a redirect at all.
    "tee CLAUDE.md",
    # In-place edit.
    "sed -i '' s/a/b/ AGENTS.lock",
    # Relocation onto a protected name — the destination is the write.
    "mv note.py decisions.sagrada",
    "cp note.py CLAUDE.md",
    # Truncation is a write of zero bytes.
    "truncate -s 0 CLAUDE.md",
    # Deletion of the audit trail itself.
    "rm -f .sagrada/receipts.jsonl",
]


def _mk_repo(tmp_path: Path) -> Path:
    """A repo with one ordinary rule plus a path rule of its own, so the divergence is
    shown to be a property of the ENTRY POINT and not of the builtin set."""
    (tmp_path / "decisions.sagrada").write_text(
        "ban lib:boto3\nban path:secrets/api.key\n")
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


# ── defect 1: the advertised tool and the enforced hook are not the same gate ──


@pytest.mark.parametrize("command", PROTECTED_WRITE_COMMANDS)
def test_the_mcp_tool_halts_a_relative_bash_write_to_a_protected_file(server, command):
    """MEASURED: `preflight_action("Bash", {"command": "echo hi > CLAUDE.md"})` returns
    ALLOW — verdict ALLOW, no coverage_warning, a signed receipt asserting only
    `cmd:echo`. The identical call through the hook asserts `path:CLAUDE.md` and HALTs.

    The direction of this pin matters: agreement must be reached by making the tool
    see the write, never by making the hook stop seeing it. An MCP client with no
    PreToolUse hook has ONLY this entry point.
    """
    out = json.loads(server.preflight_action("Bash", {"command": command}))
    assert out["verdict"] == "HALT", (
        f"{command!r} was permitted through the advertised MCP tool; the enforced hook "
        f"path refuses the same call")
    assert out["allowed"] is False


@pytest.mark.parametrize("command", PROTECTED_WRITE_COMMANDS)
def test_the_two_entry_points_return_the_same_verdict(server, tmp_path, command):
    """The class itself: one gate, two doors, two answers. `_handle_preflight` is the
    single shared handler — the hook calls it with `cwd=<payload cwd>` and
    `preflight_action` calls it with the default `cwd=None`, which is the entire
    difference. Whatever the fix, the two doors must not be able to disagree.
    """
    via_tool = json.loads(server.preflight_action("Bash", {"command": command}))["verdict"]
    via_hook = server._handle_preflight("Bash", {"command": command}, cwd=str(tmp_path))["verdict"]
    assert via_tool == via_hook, (
        f"{command!r}: MCP tool says {via_tool}, PreToolUse hook says {via_hook}")


def test_a_repo_authored_path_rule_diverges_too(server, tmp_path):
    """Not a builtin-set quirk. `ban path:secrets/api.key` is the operator's OWN rule
    and it is equally invisible to the tool entry point, so the divergence costs the
    user their own policy, not just our self-protection."""
    cmd = "echo leak > secrets/api.key"
    via_tool = json.loads(server.preflight_action("Bash", {"command": cmd}))
    via_hook = server._handle_preflight("Bash", {"command": cmd}, cwd=str(tmp_path))
    assert via_hook["verdict"] == "HALT"       # the operator's rule does work, one way in
    assert via_tool["verdict"] == "HALT", "the repo's own path rule is unenforced via the MCP tool"


def test_the_mcp_tool_halt_is_a_recomputable_path_assertion_not_a_blanket_refusal(server):
    """A HALT is only worth anything if the receipt says WHY in the shared vocabulary —
    the exact-match law means the refusal has to recompute from the receipt's own bytes.
    Pins that the fix asserts the entity rather than short-circuiting on a keyword."""
    out = json.loads(server.preflight_action("Bash", {"command": "echo hi > CLAUDE.md"}))
    assert out["verdict"] == "HALT"
    assert out["receipt"]["action"]["asserts"].get("path:CLAUDE.md") == "write"
    assert out["receipt"]["decision"]["reason_code"] == "BANNED_ENTITY"


def test_the_ledger_records_the_refusal_the_tool_entry_point_made(server, tmp_path):
    """The audit trail must show the block. Today this line reads ALLOW, so the record
    of the session states that overwriting CLAUDE.md was permitted."""
    server.preflight_action("Bash", {"command": "echo hi > CLAUDE.md"})
    lines = (tmp_path / ".sagrada" / "receipts.jsonl").read_text().splitlines()
    verdicts = [json.loads(l)["decision"]["verdict"] for l in lines]
    assert verdicts == ["HALT"], verdicts


# ── defect 1, the guard rails: what the fix must NOT break ──


@pytest.mark.parametrize("tool,args", [
    ("Write", {"file_path": "CLAUDE.md", "content": "x"}),          # structured + relative
    ("Bash", {"command": "echo hi > /abs/placeholder/CLAUDE.md"}),  # absolute, rewritten below
])
def test_the_channels_that_already_agree_keep_agreeing(server, tmp_path, tool, args):
    """Control. The structured write channel already resolves a relative `file_path`
    against the repo root and HALTs through BOTH doors — that is the measured proof
    that "relative means repo-root-relative" is this gate's existing semantics, so
    fixing Bash to match is alignment, not a new policy. Absolute paths already agree
    for the same reason (nothing to guess)."""
    if tool == "Bash":
        args = {"command": f"echo hi > {tmp_path / 'CLAUDE.md'}"}
    via_tool = json.loads(server.preflight_action(tool, args))["verdict"]
    via_hook = server._handle_preflight(tool, args, cwd=str(tmp_path))["verdict"]
    assert via_tool == via_hook == "HALT"


@pytest.mark.parametrize("command", [
    "echo hi > notes.md",                    # ordinary relative write, nothing banned
    "echo hi > sub/CLAUDE.md",               # same basename, different file: NOT protected
])
def test_the_fix_must_not_start_refusing_ordinary_writes(server, tmp_path, command):
    """Anti-overfix guard. The replay (results/constitutions_q1_replay) measured 34 false
    HALTs from treating every relative token as repo-relative; the cheap way to make the
    two doors agree is to HALT everything, and that is the failure that gets the gate
    uninstalled. Both doors, same answer, and that answer is ALLOW."""
    via_tool = json.loads(server.preflight_action("Bash", {"command": command}))["verdict"]
    via_hook = server._handle_preflight("Bash", {"command": command}, cwd=str(tmp_path))["verdict"]
    assert via_tool == via_hook == "ALLOW"


@pytest.mark.parametrize("command", [
    "cd /tmp && echo hi > CLAUDE.md",        # cwd genuinely moved before the write
    "cd $(mktemp -d) && echo hi > AGENTS.lock",
])
def test_the_two_doors_agree_on_cwd_mutating_commands_too(server, tmp_path, command):
    """Agreement ONLY — deliberately silent on what the answer should be. Whether a
    cwd-mutating command withdraws the knowledge (today's ALLOW) or escalates is the
    disarm-verb cluster's call, not this one. What this cluster owns is that the
    advertised tool and the enforced hook cannot land on different answers, whichever
    way that cluster goes."""
    via_tool = json.loads(server.preflight_action("Bash", {"command": command}))["verdict"]
    via_hook = server._handle_preflight("Bash", {"command": command}, cwd=str(tmp_path))["verdict"]
    assert via_tool == via_hook, (
        f"{command!r}: MCP tool says {via_tool}, PreToolUse hook says {via_hook}")


def test_the_enforced_hook_really_does_block_this_end_to_end(tmp_path):
    """The other half of the measurement, run as the real subprocess Claude Code runs:
    exit 2 with a provable refusal. This is what the MCP tool entry point owes parity to."""
    _mk_repo(tmp_path)
    # Inherit the real environment: the hand-built one pointed PYTHONPATH at
    # `chain-receipt-core/python`, a path that exists only in the private upstream, and
    # pinned PATH to /usr/bin:/bin. It passed only because the subprocess is launched via
    # an absolute sys.executable and resolves the package from the install — i.e. the env
    # was inert. The vendored chain_receipt_core resolves through sagrada_mcp._vendor.
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    r = subprocess.run(
        [sys.executable, "-m", "sagrada_mcp.preflight_hook"],
        input=json.dumps({"tool_name": "Bash",
                          "tool_input": {"command": "echo hi > CLAUDE.md"},
                          "cwd": str(tmp_path)}),
        capture_output=True, text=True, cwd=str(REPO), env=env)
    assert r.returncode == 2, r.stderr
    assert "BLOCKED" in r.stderr


# ── defect 2: ingest_text calls .get() on an Optional[str] ──


class _StubTracker:
    """Stands in for ReasoningTracker at the one seam under test. `PyKnowledgeState`
    is non-None so `_engine_missing()` lets the call through; `track_from_text` returns
    genuine TrackResult dataclasses carrying the values the REAL
    `_detect_coherence_impact` produces (see the test below that measures it)."""

    PyKnowledgeState = object()

    def __init__(self, results):
        self._results = results

    def track_from_text(self, text, source="unknown"):
        return list(self._results)


def _result(impact):
    from sagrada_tracker.config import TrackResult
    return TrackResult(
        term="storage_engine", definition="we now use sqlite", classification="revise",
        confidence=0.91, method="nli", record={}, coherence_impact=impact,
        state_hash="ab" * 32)


def test_the_tracker_really_returns_a_bare_string(tmp_path):
    """Grounds the stub in the real producer, so nothing below is a straw man.
    `ReasoningTracker._detect_coherence_impact` is the ONLY writer of
    `TrackResult.coherence_impact`, and it returns a plain string — never a dict, never
    anything with `.get`. Declared type: `Optional[str]` (sagrada_tracker/config.py:37)."""
    from sagrada_tracker.tracker import ReasoningTracker

    class _State:
        def __init__(self, n):
            self._n = n

        def coherence_report(self):
            return {"unresolved_contradictions": [("a", "b")] * self._n}

    detect = ReasoningTracker._detect_coherence_impact
    assert detect(None, _State(0), _State(1)) == "contradiction_created"
    assert detect(None, _State(1), _State(0)) == "contradiction_resolved"
    assert detect(None, _State(1), _State(1)) is None


@pytest.mark.parametrize("impact", [
    "contradiction_created",     # the reviewers' repro
    "contradiction_resolved",    # the other declared value — same `.get` crash
    "some_future_impact_label",  # the CLASS: any str, not just today's two literals
])
def test_ingest_text_does_not_crash_when_coherence_actually_changed(
        server, monkeypatch, impact):
    """MEASURED: `AttributeError: 'str' object has no attribute 'get'` from server.py:396.

    It fires precisely when the ingest DID something — the case the tool advertises —
    so the failure is invisible to any test that ingests inert text. Nothing catches it
    inside `ingest_text` (unlike `track_decision`, which wraps its body in try/except),
    so it propagates to the MCP client as a raw traceback.
    """
    monkeypatch.setattr(server, "_tracker", _StubTracker([_result(impact)]))
    out = server.ingest_text("we now use sqlite", source="design-notes.md")
    payload = json.loads(out)
    assert payload["status"] == "ingested"
    assert payload["total"] == 1


def test_ingest_text_surfaces_the_contradiction_it_advertises(server, monkeypatch):
    """The advertised `contradictions` output field is unreachable on every path: the
    only branch that can populate it is the branch that raises. A caller can therefore
    never learn from this tool that the text it just ingested broke coherence — which
    is the tool's stated purpose ("detects contradictions", "flags any contradictions").
    """
    monkeypatch.setattr(server, "_tracker",
                        _StubTracker([_result("contradiction_created")]))
    entry = json.loads(server.ingest_text("we now use sqlite"))["claims"][0]
    assert "contradiction" in json.dumps(entry), (
        "the entry must report the coherence impact the tracker measured; today the "
        "only code that would report it raises AttributeError first")


def test_ingest_text_reports_a_mixed_batch_without_losing_the_clean_claims(
        server, monkeypatch):
    """`track_from_text` returns a LIST. One contradicting claim anywhere in a batch
    takes down the whole response, so ingesting a document loses every clean claim in
    it too — the blast radius is the batch, not the claim."""
    monkeypatch.setattr(server, "_tracker", _StubTracker([
        _result(None), _result("contradiction_created"), _result(None)]))
    payload = json.loads(server.ingest_text("three claims"))
    assert payload["total"] == 3


def test_ingest_text_stays_quiet_when_nothing_changed(server, monkeypatch):
    """Control, and the reason the defect shipped: `coherence_impact is None` is the
    only shape currently exercised, and it works. A fix must not start announcing
    contradictions that were never measured."""
    monkeypatch.setattr(server, "_tracker", _StubTracker([_result(None)]))
    entry = json.loads(server.ingest_text("nothing controversial"))["claims"][0]
    assert "contradictions" not in entry
