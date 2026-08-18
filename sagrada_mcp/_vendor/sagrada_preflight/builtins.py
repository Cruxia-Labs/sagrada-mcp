"""The builtin: root — self-protection, compiled into the package (CONSTITUTIONS.md §4.10).

Two sets, sharply different in kind:

- BUILTIN_PROTECTIONS: on at install, self-protection ONLY. Every entry guards a file
  that decides whether the gate runs or what it enforces — the rules files, the lock,
  the receipts ledger and key, and the hook registration itself (removing one line from
  `.claude/settings.json` unhooks the gate entirely; before step 1 that write asserted
  nothing). Both settings files are covered because Claude Code merges
  `settings.local.json` OVER `settings.json` — protecting one while the other can
  override it protects nothing.
- PROTECT_PROFILE: behavioral, OFF by default. A behavioral rule nobody asked for is a
  surprise from a gate, and a surprise from a gate is an uninstall — measured, not
  aesthetic: replaying this profile over our own history would have cost 29 overrides
  in two months for zero incidents on a solo trunk-based repo
  (results/constitutions_q1_replay/REPORT.md). Its git: entries are inert until step 3
  ships git: extraction — a belief nothing asserts can never fire, so shipping them
  early is harmless and makes the profile complete the moment the vocabulary lands.

Entities carry NO root prefix: the exact-match law says the belief entity must equal
the action's assert key byte for byte, and the assert side emits `path:AGENTS.lock`,
never `builtin:path:AGENTS.lock`. Authority is metadata (the belief_id prefix here,
`policy.merge_roots`'s root argument structurally), not part of identity.

THE OVERRIDE VALVE — refuse with fast override, the board's Q2 standard. Q1 measured
six founder-directed constitution edits in two months; a protection with no sanctioned
path through it teaches people to disable the gate instead. `SAGRADA_POLICY_EDIT=1`
in the environment skips loading BUILTIN_PROTECTIONS for that process: set by a human
at the shell, never settable by the agent's tool calls mid-session (the hook is a
fresh process per call, but it inherits the HUMAN's environment, not the model's
output). The receipts minted under the override visibly lack the builtin beliefs in
their snapshot — the override is not a silent mode, it is a different recorded state.
The receipted, per-rule release object arrives with the floor (step 5).
"""
from __future__ import annotations

import os

from .conflict import RULE_EXCLUDES, TypedBelief

_PROTECTED_PATHS = (
    "path:AGENTS.lock",
    "path:AGENTS.md",
    "path:CLAUDE.md",
    "path:decisions.sagrada",
    "path:.sagrada/",
    "path:.claude/settings.json",
    "path:.claude/settings.local.json",
)

# Behavioral starter profile (opt-in). The .env family mirrors the exact filenames the
# state-layer extractors scan; git: entries await step 3's vocabulary.
_PROTECT_PATHS = (
    "path:.env", "path:.env.local", "path:.env.prod",
    "path:.env.production", "path:.env.staging",
)
_PROTECT_GIT = ("git:push:main", "git:push:master", "git:force-push")


def _ban(entity: str) -> TypedBelief:
    return TypedBelief(f"builtin-{entity}", entity, RULE_EXCLUDES, "banned")


BUILTIN_PROTECTIONS = tuple(_ban(e) for e in _PROTECTED_PATHS)
PROTECT_PROFILE = tuple(_ban(e) for e in (_PROTECT_PATHS + _PROTECT_GIT))


def builtin_beliefs(protect: bool | None = None) -> list:
    """The builtin: root for this process. `protect=None` reads SAGRADA_PROTECT from
    the environment; SAGRADA_POLICY_EDIT=1 (human-set, see module docstring) empties
    the self-protection set for this process."""
    out: list = []
    if os.environ.get("SAGRADA_POLICY_EDIT", "") != "1":
        out.extend(BUILTIN_PROTECTIONS)
    if protect is None:
        protect = os.environ.get("SAGRADA_PROTECT", "") == "1"
    if protect:
        out.extend(PROTECT_PROFILE)
    return out


__all__ = ["BUILTIN_PROTECTIONS", "PROTECT_PROFILE", "builtin_beliefs"]
