"""Structured-config extractors — the "Day-Zero ingestors".

Turn the structured config that already exists in a repo into typed beliefs the gate can
halt on. These are DETERMINISTIC (stdlib parsing only — no LLM, no network), so every
belief they emit is ``source_kind="deterministic"`` and therefore halt-eligible. This is
the fence in action: gating runs on the structured signal a repo already carries; prose
extraction (noisy, advisory, amber) is never the wedge.

Entity naming is the contract between a belief and the action that the gate maps a tool
call to (see `gate.action_from_tool_call`):
    env:<KEY>     a config/environment value          (rule: equals)
    dep:<name>    a dependency pin                     (rule: satisfies)
    lib:<name>    a banned library/pattern             (rule: excludes)
    <entity>      anything declared in a decisions file
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List

from .conflict import (
    redact_value,
    MalformedConstraint,
    RULE_EQUALS,
    RULE_EXCLUDES,
    RULE_SATISFIES,
    SOURCE_DETERMINISTIC,
    TypedBelief,
    _constraint_target,
    to_id_safe,
)


def _evaluable_constraint(value: str) -> bool:
    """Can the deterministic grammar evaluate this `satisfies` value? (See conflict.py —
    the predicate is the spec's, strict.) Manifest extractors SKIP inexact specs rather
    than author a pin the predicate cannot enforce: the old coercion authored `>=1.x` as
    (1, 0) and `>=*` as satisfied-by-everything, pins that gated approximately or not at
    all. The decisions-file extractor is stricter still — it REFUSES (see it below)."""
    try:
        _constraint_target(value)
        return True
    except MalformedConstraint:
        return False

_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(==|>=|<=|~=|!=|<|>)?\s*([A-Za-z0-9._*+-]+)?")


def _b(entity: str, rule: str, value: str, value_redacted: bool = False) -> TypedBelief:
    """One extracted belief, with its entity in the spec's identity charset.

    `ban café` in a decisions file, or an accented package name in a manifest, produced a
    belief whose entity is not printable ASCII — and therefore a receipt every published
    verifier refuses outright, whatever the verdict. The entity is percent-encoded here
    (the additive fix CONFORMANCE.md §3 names) rather than dropped, because a rule a human
    wrote must not silently stop being enforced; `gate._entity_key` applies the same encoding
    to the assert side, so the two still meet."""
    entity = to_id_safe(entity)
    return TypedBelief(
        belief_id=entity, entity=entity, rule=rule, value=value,
        source_kind=SOURCE_DETERMINISTIC, value_redacted=value_redacted,
    )


def from_env_text(text: str) -> List[TypedBelief]:
    """`.env` style `KEY=value` → `env:KEY` must-equal beliefs."""
    out: List[TypedBelief] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        val = val.strip().strip('"').strip("'")
        if val:
            # Digest, never the plaintext: this file is where credentials live, and a
            # belief value is signed into every receipt the gate mints. See
            # conflict.SECRET_DIGEST_PREFIX for why this is uniform rather than
            # heuristic. The assert side is digested to match in decision.preflight.
            # digested here so the plaintext never exists as a belief value at all — not
            # in memory, not in `list_beliefs`, not in a receipt. The flag is what marks it
            # as ALREADY redacted; without it the value would be digested a second time
            # downstream while the action side was digested once, and the two would stop
            # meeting (a legitimate deploy started HALTing).
            out.append(_b(f"env:{key}", RULE_EQUALS, redact_value(val), value_redacted=True))
    return out


def from_package_json(text: str) -> List[TypedBelief]:
    """`package.json` dependencies → `dep:<name>` satisfies-pin beliefs."""
    out: List[TypedBelief] = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            # caret/tilde ranges -> treat the floor as a >= constraint. Strip the LEADING
            # operator token, not any char in a set: `str.lstrip("^~>=<= ")` also ate digits
            # like the leading 0 of "0.1.0" and mangled odd specs, because lstrip removes a
            # bag of characters, not a prefix.
            floor = spec
            for op in ("^", "~", ">=", "<=", "==", ">", "<", "="):
                if floor.startswith(op):
                    floor = floor[len(op):].strip()
                    break
            if floor and _evaluable_constraint(">=" + floor):
                out.append(_b(f"dep:{name}", RULE_SATISFIES, ">=" + floor))
    return out


def from_requirements_txt(text: str) -> List[TypedBelief]:
    """`requirements.txt` lines → `dep:<name>` satisfies beliefs."""
    out: List[TypedBelief] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2), m.group(3)
        if not ver:
            continue
        constraint = (op or ">=") + ver
        if _evaluable_constraint(constraint):
            out.append(_b(f"dep:{name}", RULE_SATISFIES, constraint))
    return out


def from_decisions_text(text: str) -> List[TypedBelief]:
    """A simple structured decisions file — explicit conventions not in standard config.

        ban <entity>                 -> excludes(entity, "banned")
        equals <entity> <value>      -> equals
        satisfies <entity> <expr>    -> satisfies
        # comments and blank lines ignored
    """
    out: List[TypedBelief] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        kw = parts[0].lower()
        if kw == "ban" and len(parts) >= 2:
            # The entity is the WHOLE rest of the line: `ban cmd:cargo test` names a
            # two-token command prefix, and the old split silently dropped everything
            # after the first token — a rule the author believes exists and nothing
            # enforces, which is the exact defect class from_decisions_text's
            # satisfies-branch already refuses loudly.
            out.append(_b(line.split(None, 1)[1].strip(), RULE_EXCLUDES, "banned"))
        elif kw == "equals" and len(parts) >= 3:
            # Entity may contain spaces (`equals cmd:cargo test allowed-here`): the
            # VALUE is the last token, the entity is everything between. Same defect
            # class as `ban` had — a spaced entity silently became a different rule.
            toks = line.split()
            out.append(_b(" ".join(toks[1:-1]), RULE_EQUALS, toks[-1]))
        elif kw == "satisfies" and len(parts) >= 3:
            # POLICY is held to a higher bar than state manifests: a human wrote this line
            # to gate something, so a value the predicate cannot evaluate is refused LOUDLY
            # (the raise surfaces as a scan error and the gate degrades until it is fixed),
            # never skipped. A `satisfies dep:x >=abc` that authored nothing would be a rule
            # everyone believes is enforced and nothing enforces.
            try:
                _constraint_target(line.split()[-1])
            except MalformedConstraint as exc:
                raise ValueError(
                    f"unevaluable satisfies constraint {line.split()[-1]!r} on "
                    f"{' '.join(line.split()[1:-1])!r}: {exc}"
                ) from exc
            toks = line.split()
            out.append(_b(" ".join(toks[1:-1]), RULE_SATISFIES, toks[-1]))
    return out


# Filename -> extractor. Globs are checked in scan order; later files win on entity
# collision. Two layers: the STATE layer (manifests/.env — what currently is) is scanned
# first, then the POLICY layer (the decisions file — what the team committed to) LAST, so a
# recorded decision is authoritative and overrides drifted config on conflict. When they
# disagree the repo is already contradictory; `audit.audit_repo` is what surfaces that.
#
# The split is now LOAD-BEARING, not documentation. These two layers have different
# authority because they have different AUTHORS: the policy layer is hand-written by a
# human and covered by a builtin path ban, while the state layer is ordinary project
# config that any agent edits in the course of normal work. Treating them as one tier is
# what let `Write package.json` delete a committed lock rule — the only bypass the code
# review found that needed no shell at all (FINDINGS.md §Layer B). `scan_repo_tiered`
# keeps them apart so `policy.merge_repo_tiers` can rank them; `scan_repo_checked` still
# returns the flat, deduped, order-stable list every other caller expects.
_STATE_EXTRACTORS = [
    (("package.json",), from_package_json),
    (("requirements.txt", "requirements-dev.txt"), from_requirements_txt),
    ((".env", ".env.local", ".env.prod", ".env.production", ".env.staging"), from_env_text),
]
_POLICY_EXTRACTORS = [
    (("decisions.sagrada", ".sagrada/decisions.txt", "DECISIONS.sagrada"), from_decisions_text),
]
_FILE_EXTRACTORS = _STATE_EXTRACTORS + _POLICY_EXTRACTORS


def policy_scan_errors(root: str | Path) -> List[str]:
    """Only the errors from RULES files — `decisions.sagrada` and friends.

    An unreadable MANIFEST and an unreadable RULES FILE are different failures and must not
    be treated alike. An unreadable `requirements.txt` is handled by asserting
    `manifest:unresolved`, which fails closed WITH a receipt naming the gap — strictly better
    than refusing, because it produces evidence. An unreadable rules file has no such
    fallback: the belief set is empty for the wrong reason, and empty means ALLOW-everything,
    so there is nothing to vouch for and the gate must not sign.
    """
    return _scan_group(Path(root), _POLICY_EXTRACTORS)[1]


def scan_repo(root: str | Path) -> List[TypedBelief]:
    """Day-Zero ingest: scan a repo's structured config into a deduped typed-belief list.

    Deterministic and order-stable. On entity collision, the later-scanned file wins (last
    write is current) — matching record-order-authoritative recency.
    """
    return scan_repo_checked(root)[0]


def scan_repo_checked(root: str | Path) -> tuple[List[TypedBelief], List[str]]:
    """`scan_repo`, plus the files that EXISTED and could not be read or parsed.

    The errors are the point. This loop used to `except Exception: continue`, so a rules file
    that was present but unreadable — wrong permissions, a bad mount, invalid UTF-8, a malformed
    line — contributed nothing and said nothing. The belief set came back empty, and an empty
    belief set means "no rule forbids this", so the gate returned a clean signed ALLOW for an
    action its own config bans. `chmod 000 decisions.sagrada` silently disabled enforcement.

    "This repo has no rules" and "this repo's rules could not be read" are opposite situations
    that produced identical output. Callers need to tell them apart, so failures are collected
    and returned rather than swallowed.
    """
    state, policy, errors = scan_repo_tiered(root)
    # Flatten with the historical semantics: one dict, state first, policy last, and the
    # later file wins on entity collision. Expressed through the tiered scan rather than
    # duplicating the loop, so the two can never drift apart.
    by_entity: dict = {}
    for belief in state + policy:
        by_entity.pop(belief.entity, None)
        by_entity[belief.entity] = belief
    return list(by_entity.values()), errors


def _scan_group(root: Path, table, failed: List[str] | None = None
                ) -> tuple[List[TypedBelief], List[str]]:
    by_entity: dict = {}
    errors: List[str] = []
    if failed is None:
        failed = []
    for names, extractor in table:
        for name in names:
            p = root / name
            if p.is_file():
                try:
                    for belief in extractor(p.read_text(encoding="utf-8")):
                        # Re-insert on collision so the winner (last write) also moves to the
                        # end of iteration order — otherwise the value updated but the position
                        # stayed at first-seen, contradicting "later files win".
                        by_entity.pop(belief.entity, None)
                        by_entity[belief.entity] = belief
                except Exception as exc:
                    errors.append(f"{name}: {type(exc).__name__}: {exc}")
                    failed.append(name)
                    continue
    return list(by_entity.values()), errors


def scan_repo_tiered(root: str | Path) -> tuple[List[TypedBelief], List[TypedBelief], List[str]]:
    """(state_beliefs, policy_beliefs, errors) — the same scan, kept in its two tiers.

    The caller needs the split because the tiers differ in who can WRITE them, and that
    is what decides whether a rule may be displaced. See `_STATE_EXTRACTORS` above and
    `policy.merge_repo_tiers` for the ranking this feeds.
    """
    root = Path(root)
    state, state_errors = _scan_group(root, _STATE_EXTRACTORS)
    policy, policy_errors = _scan_group(root, _POLICY_EXTRACTORS)
    return state, policy, state_errors + policy_errors


def state_scan_failures(root: str | Path) -> List[str]:
    """The NAMES of state-tier files that exist and could not be read or parsed.

    Separate from `scan_repo_checked`'s error strings, which carry the exception text and
    are diagnostics. These names are what the gate turns into a `state:unresolved` assert —
    a degraded belief-load must not be byte-indistinguishable from a clean one in the
    ledger. `chmod 000 requirements.txt` used to drop every halt-eligible `dep:` belief and
    mint a CLEAN signed ALLOW with no trace of the gap anywhere in the receipt; the
    documented compensating control (`manifest:unresolved`) fires only for manifest-DRIVEN
    installs, never for the belief-load side."""
    failed: List[str] = []
    _scan_group(Path(root), _STATE_EXTRACTORS, failed)
    return failed


__all__ = [
    "from_env_text", "from_package_json", "from_requirements_txt", "from_decisions_text",
    "scan_repo", "state_scan_failures",
]
