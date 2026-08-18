"""AGENTS.lock — step 5 of docs/CONSTITUTIONS.md §8: emit, load, floor, drift.

The three laws this module embodies, each earned earlier in the arc:

1. **The policy is the HEAD blob.** Loading is `git show HEAD:AGENTS.lock`, one
   subprocess; no code path reads the working tree. Editing, chmod-ing, or deleting
   the working-tree lock changes nothing the gate enforces (the agent owns its own
   working tree — Postgres RLS lesson). The one UX cost is stated out loud: when the
   working tree and HEAD disagree, every load records an `uncommitted:` warning.
2. **Prose never changes enforcement; only commits do — and removals don't even
   trust commits.** The policy floor (`.sagrada/policy_floor.json`) records every
   lock rule that has ever been in force. A rule that disappears from the committed
   lock STAYS IN FORCE as a tombstone until a human runs `release` — seccomp's
   no_new_privs, in file form. The floor file is agent-writable and that is
   survivable by construction: the floor only ever ADDS refusals relative to HEAD,
   so deleting it returns the gate to the committed lock — the baseline guarantee —
   never below it.
3. **An unreadable lock fails closed without inventing vocabulary.** The spec draft
   said "HALT with reason_code LOCK_UNREADABLE" — but that is a reason code no
   published verifier accepts, the exact artifact class (MALFORMED_CONSTRAINT) this
   system refuses to produce. Instead an unreadable lock-at-HEAD sets the gate's
   `policy_error`, and `check()` refuses to sign anything (UnverifiableReceipt →
   the server converts to allowed=False). "This repo has no lock" and "this repo's
   lock could not be read" are opposite situations and produce opposite outputs.

Drift is REPORTED on the next receipt, not minted as its own: a drift event is not
an action, and the ledger holds action receipts only. The next check's receipt
carries an additive `policy_drift` block naming the old digest, the new digest, and
the removed rules — signed alongside, ignored by every recompute, present exactly
once per drift.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from . import compiler as CP
from .conflict import RULE_EXCLUDES, TypedBelief

LOCK_NAME = "AGENTS.lock"
FLOOR_NAME = ".sagrada/policy_floor.json"
_HEADER = "# AGENTS.lock v1"


# ── emission (`--write`) ─────────────────────────────────────────────────────────────

def emit_lock(source_name: str, source_text: str) -> str:
    """Compile `source_text` and render the lock file: rules with provenance
    comments, then the `# unenforced` block so the gap is visible in review forever."""
    res = CP.compile_text(source_text)
    digest = hashlib.sha256(source_text.encode()).hexdigest()[:16]
    L = [f"{_HEADER} · compiled from {source_name}@sha256:{digest}",
         "# Do not hand-edit. Regenerate, review the diff, commit.",
         "policy_version 1", ""]
    for r in res.rules:
        L.append(f"# {source_name}:{r.line} — \"{r.source[:120]}\"")
        L.append(f"ban {r.entity}")
    L.append("")
    L.append(f"# unenforced ({len(res.declined)})")
    for d in res.declined:
        L.append(f"# {source_name}:{d.line} {d.reason} — \"{d.source[:110]}\"")
        if d.suggestion:
            L.append(f"#   strict reading: {d.suggestion}")
    L.append("")
    return "\n".join(L)


# ── parsing and loading ──────────────────────────────────────────────────────────────

class LockParseError(ValueError):
    """The lock exists but cannot be trusted — callers MUST fail closed."""


def parse_lock(blob: str) -> List[TypedBelief]:
    """The lock's rule lines → beliefs. Strict: an unrecognized non-comment line is
    a parse ERROR, never a skip — a rule the author believes exists and the parser
    silently dropped is the defect class this whole design exists to kill."""
    if not blob.startswith(_HEADER):
        raise LockParseError("not an AGENTS.lock (missing header)")
    out: List[TypedBelief] = []
    for n, line in enumerate(blob.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("policy_version"):
            if line.split()[-1] != "1":
                raise LockParseError(f"unknown policy_version on line {n}")
            continue
        if line.startswith("ban ") and len(line) > 4:
            entity = line[4:].strip()
            out.append(TypedBelief(f"lock:{entity}", entity, RULE_EXCLUDES, "banned"))
            continue
        raise LockParseError(f"unrecognized lock line {n}: {line[:60]!r}")
    return out


# git's own wordings for "that path/revision is simply not there", measured against the
# installed git (2026-08-10):
#   path absent from the tree   fatal: path 'AGENTS.lock' does not exist in 'HEAD'
#   repo with no commits yet    fatal: invalid object name 'HEAD'.
# Everything else — a corrupt object store, an unreadable .git, a missing git binary, a
# timeout, a refused exec — is a FAILURE TO READ, and law 3 says that is the opposite
# situation from an absence and must produce the opposite output.
_ABSENT_STDERR = (
    "does not exist in",
    "exists on disk, but not in",
    "invalid object name",
    "unknown revision or path",
    "bad revision",
)


def _git_show(repo: Path, ref_path: str) -> Tuple[Optional[bytes], Optional[str]]:
    """(blob, error). Exactly one of the two is ever non-None, except for the genuine
    absence case which is (None, None).

    The old signature returned a bare Optional[bytes], so `git show` failing because the
    path is not at HEAD and `git show` failing because `.git` is unreadable were the same
    value — and `load_lock_at_head` read that value as "this repo has no lock." A repo
    whose committed lock bans `cmd:curl` therefore answered `chmod 000 .git` with a clean
    signed ALLOW for `curl`. Deleting the policy and being unable to read it must not
    look alike; this is the seam where they stopped looking alike.
    """
    # A directory that is not a git repo at all has no lock lane and never did — that is
    # an absence, not a failure, and it must not require spawning git to discover.
    if not (repo / ".git").exists():
        return None, None
    try:
        p = subprocess.run(["git", "-C", str(repo), "show", ref_path],
                           capture_output=True, timeout=10)
    except Exception as exc:  # noqa: BLE001 — every spawn failure is a read failure
        return None, f"git could not be run ({type(exc).__name__}: {exc})"
    if p.returncode == 0:
        return p.stdout, None
    stderr = (p.stderr or b"").decode("utf-8", errors="replace").strip()
    if any(s in stderr for s in _ABSENT_STDERR):
        return None, None
    return None, f"git exited {p.returncode}: {stderr[:200] or 'no stderr'}"


def load_lock_at_head(repo: Path) -> Tuple[List[TypedBelief], dict]:
    """(beliefs, meta) from HEAD's lock. meta records digest, warnings, and errors;
    a lock that exists at HEAD but cannot be parsed puts the error in
    meta['error'] — the caller turns that into a refusal to gate."""
    meta = {"lock_source": None, "lock_digest": None, "warnings": [], "error": None}
    blob, read_error = _git_show(repo, f"HEAD:{LOCK_NAME}")
    if read_error is not None:
        # Unreadable, not absent. The caller turns this into a refusal to gate rather
        # than gating on a policy set it could not assemble (law 3).
        meta["error"] = f"lock at HEAD could not be read: {read_error}"
        return [], meta
    if blob is None:
        # No lock at HEAD. A working-tree-only lock is told about, not enforced.
        if (repo / LOCK_NAME).is_file():
            meta["warnings"].append(
                f"uncommitted: {LOCK_NAME} exists but is not at HEAD — commit to enforce")
        return [], meta
    meta["lock_source"] = f"git:HEAD:{LOCK_NAME}"
    meta["lock_digest"] = "sha256:" + hashlib.sha256(blob).hexdigest()
    try:
        beliefs = parse_lock(blob.decode("utf-8"))
    except (LockParseError, UnicodeDecodeError) as exc:
        meta["error"] = f"lock at HEAD is unreadable: {exc}"
        return [], meta
    try:
        tree = (repo / LOCK_NAME).read_bytes() if (repo / LOCK_NAME).is_file() else None
    except OSError:
        tree = None
    if tree is not None and tree != blob:
        meta["warnings"].append(
            f"uncommitted: {LOCK_NAME} differs from HEAD — commit to enforce the new rules")
    return beliefs, meta


# ── the policy floor ─────────────────────────────────────────────────────────────────

def apply_floor(repo: Path, lock_beliefs: List[TypedBelief], lock_digest: Optional[str]):
    """(beliefs_incl_tombstones, drift_or_None). Monotone by construction: rules are
    added to the floor when first seen and NEVER removed here — removal is
    `release()`, a human command. A rule missing from the current lock but present
    un-released on the floor stays in force as a tombstone, and its disappearance is
    reported as drift exactly once."""
    fp = repo / FLOOR_NAME
    floor = {"rules": {}, "released": [], "last_digest": None}
    try:
        if fp.is_file():
            loaded = json.loads(fp.read_text())
            if isinstance(loaded, dict) and isinstance(loaded.get("rules"), dict):
                floor.update(loaded)
    except (OSError, json.JSONDecodeError):
        pass          # a corrupt floor degrades to the committed lock — never below

    current = {b.belief_id: {"entity": b.entity, "rule": b.rule, "value": b.value}
               for b in lock_beliefs}
    for bid, rec in current.items():
        floor["rules"].setdefault(bid, rec)

    released = set(floor.get("released", []))
    tombstoned = {bid: rec for bid, rec in floor["rules"].items()
                  if bid not in current and bid not in released}
    drift = None
    if tombstoned and floor.get("last_digest") != lock_digest:
        drift = {"old_digest": floor.get("last_digest"), "new_digest": lock_digest,
                 "rules_removed_but_still_in_force": sorted(tombstoned)}
    floor["last_digest"] = lock_digest
    try:
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(json.dumps(floor, indent=1, sort_keys=True))
    except OSError:
        pass          # unwritable floor: this run still enforces; persistence degrades

    out = list(lock_beliefs)
    for bid, rec in sorted(tombstoned.items()):
        out.append(TypedBelief(bid, rec["entity"], rec["rule"], rec["value"]))
    return out, drift


def release(repo: Path, belief_id: str) -> bool:
    """Human-only: clear a tombstone. The agent has no path here — this is a CLI a
    person runs, and the builtin ban on `.sagrada/` keeps tool calls out of the
    floor file itself."""
    fp = Path(repo) / FLOOR_NAME
    if not fp.is_file():
        return False
    floor = json.loads(fp.read_text())
    if belief_id in floor.get("rules", {}):
        floor.setdefault("released", [])
        if belief_id not in floor["released"]:
            floor["released"].append(belief_id)
        fp.write_text(json.dumps(floor, indent=1, sort_keys=True))
        return True
    return False


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    repo = Path(os.environ.get("SAGRADA_PROJECT", "."))
    if argv and argv[0] == "write":
        src = repo / (argv[1] if len(argv) > 1 else "AGENTS.md")
        if not src.is_file():
            print(f"no source file {src}", file=sys.stderr)
            return 2
        (repo / LOCK_NAME).write_text(emit_lock(src.name, src.read_text()))
        print(f"wrote {LOCK_NAME} — review the diff, then commit (nothing is "
              f"enforced until the commit)")
        return 0
    if argv and argv[0] == "release" and len(argv) > 1:
        ok = release(repo, argv[1])
        print("released" if ok else "no such rule on the floor")
        return 0 if ok else 1
    print("usage: python -m sagrada_preflight.lock write [source.md] | release <belief_id>",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
