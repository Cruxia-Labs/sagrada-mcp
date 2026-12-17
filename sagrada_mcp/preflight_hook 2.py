"""PreToolUse hook for Claude Code — enforced refusal, not advisory.

The MCP server's instructions ask the model to call `preflight_action` before
consequential tool calls; that layer works in every MCP client but depends on
the model complying. This hook is the second, enforced layer for Claude Code:
registered as a PreToolUse hook, it gates the actual tool call in-band. Exit 2
blocks the call and shows the model the signed refusal; exit 0 lets it run.

Register (one line in .claude/settings.json):

    {"hooks": {"PreToolUse": [{"matcher": "*",
        "hooks": [{"type": "command", "command": "sagrada-preflight-hook"}]}]}}

The matcher is `*`, not `Bash|Write|Edit` — a deliberate widening (CONSTITUTIONS.md
§2.3a). The narrow matcher left every OTHER tool ungated: an agent that cannot
`Write` can spawn a subagent that can, `NotebookEdit` and every MCP tool walked
straight through, and nothing watched writes to `.claude/settings.json` — the file
that decides whether this hook runs at all (now a builtin ban). Complete mediation
means every tool call gets a verdict; a tool whose args assert nothing simply gets
a fast ALLOW receipt.

What a PreToolUse hook actually sees — MEASURED 2026-08-10 on Claude Code
2.1.185 (results/q7_hook_visibility/REPORT.md): tool_name, tool_input, cwd,
session_id, tool_use_id, transcript_path on every invocation — and, the result
that matters, **a Task-spawned subagent's own tool calls fire this same hook**
(same session_id, same cwd), so the spawn-a-subagent-that-can-Write escape is
closed by the `*` matcher. The Task tool surfaces as tool_name "Agent" — a
matcher written against "Task" silently misses it. Harness caveats stand: this
is measured Claude Code behavior, not a guarantee; a harness with no PreToolUse
mechanism at all is out of reach and the docs say so.

Every verdict — ALLOW and HALT alike — is appended to .sagrada/receipts.jsonl,
and each receipt verifies offline with `uvx er1-verify`, so the refusal is
provable after the fact, not a vibe in a transcript.

Failure policy: FAIL OPEN. If the hook itself errors (no beliefs scanned, bad
payload, missing dependency), the tool call proceeds and the error goes to
stderr. The gate is opt-in protection for the repo's own rules; a broken hook
must not brick every tool call in the session. The one thing that blocks is a
real HALT verdict.
"""
from __future__ import annotations

import json
import os
import sys


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception as exc:  # noqa: BLE001 — malformed payload: fail open
        print(f"sagrada-preflight-hook: unreadable payload ({exc}); allowing", file=sys.stderr)
        return 0

    tool = payload.get("tool_name") or ""
    args = payload.get("tool_input") or {}
    if not isinstance(args, dict):
        args = {"value": args}

    # The gate scans the repo the session is working in: explicit env wins,
    # then the hook payload's cwd, then our own cwd.
    if not os.environ.get("SAGRADA_PROJECT"):
        cwd = payload.get("cwd")
        if cwd:
            os.environ["SAGRADA_PROJECT"] = str(cwd)

    try:
        # Single source of truth: the same handler, gate singleton, producer id
        # and ledger the MCP server uses.
        from sagrada_mcp.server import _handle_preflight

        # The hook payload's cwd is what makes relative bash write-paths resolvable
        # (gate.py::_assert_bash_write_paths) — without it they are skipped, never guessed.
        out = _handle_preflight(tool, args, cwd=payload.get("cwd"))
    except Exception as exc:  # noqa: BLE001 — gate failure: fail open, loudly
        print(f"sagrada-preflight-hook: gate error ({exc}); allowing", file=sys.stderr)
        return 0

    if out["allowed"]:
        return 0

    fix = out.get("fix") or {}
    msg = [f"BLOCKED by the sagrada preflight gate: {out['summary']}"]
    # A refusal does not always come with a receipt. When the gate declines to MINT — because
    # the receipt it would sign could not be verified — there is no receipt_id and no hash,
    # and indexing them raised a TypeError here, which exited non-zero WITHOUT the exit-2 that
    # blocks: the refusal became a permission on the way out. Block first, cite second.
    if out.get("receipt_id") and out.get("receipt_hash"):
        msg.append(
            f"receipt {out['receipt_id']} ({out['receipt_hash'][:23]}…) appended to "
            ".sagrada/receipts.jsonl — verify offline with `uvx er1-verify`.")
    elif out.get("gate_degraded"):
        msg.append(f"no receipt was produced: {out['gate_degraded'].get('reason')}")
    if fix.get("comply"):
        msg.append(f"fix (comply): {fix['comply']}")
    if fix.get("supersede"):
        msg.append(f"fix (supersede): {fix['supersede']}")
    print("\n".join(msg), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
