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
    MalformedConstraint,
    RULE_EQUALS,
    RULE_EXCLUDES,
    RULE_SATISFIES,
    SOURCE_DETERMINISTIC,
    TypedBelief,
    _constraint_target,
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


def _b(entity: str, rule: str, value: str) -> TypedBelief:
    return TypedBelief(
        belief_id=entity, entity=entity, rule=rule, value=value,
        source_kind=SOURCE_DETERMINISTIC,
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
            out.append(_b(f"env:{key}", RULE_EQUALS, val))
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
            out.append(_b(parts[1], RULE_EXCLUDES, "banned"))
        elif kw == "equals" and len(parts) >= 3:
            out.append(_b(parts[1], RULE_EQUALS, parts[2]))
        elif kw == "satisfies" and len(parts) >= 3:
            # POLICY is held to a higher bar than state manifests: a human wrote this line
            # to gate something, so a value the predicate cannot evaluate is refused LOUDLY
            # (the raise surfaces as a scan error and the gate degrades until it is fixed),
            # never skipped. A `satisfies dep:x >=abc` that authored nothing would be a rule
            # everyone believes is enforced and nothing enforces.
            try:
                _constraint_target(parts[2])
            except MalformedConstraint as exc:
                raise ValueError(
                    f"unevaluable satisfies constraint {parts[2]!r} on {parts[1]!r}: {exc}"
                ) from exc
            out.append(_b(parts[1], RULE_SATISFIES, parts[2]))
    return out


# Filename -> extractor. Globs are checked in scan order; later files win on entity
# collision. Two layers: the STATE layer (manifests/.env — what currently is) is scanned
# first, then the POLICY layer (the decisions file — what the team committed to) LAST, so a
# recorded decision is authoritative and overrides drifted config on conflict. When they
# disagree the repo is already contradictory; `audit.audit_repo` is what surfaces that.
_FILE_EXTRACTORS = [
    (("package.json",), from_package_json),
    (("requirements.txt", "requirements-dev.txt"), from_requirements_txt),
    ((".env", ".env.local", ".env.prod", ".env.production", ".env.staging"), from_env_text),
    (("decisions.sagrada", ".sagrada/decisions.txt", "DECISIONS.sagrada"), from_decisions_text),
]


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
    root = Path(root)
    by_entity: dict = {}
    errors: List[str] = []
    for names, extractor in _FILE_EXTRACTORS:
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
                    continue
    return list(by_entity.values()), errors


__all__ = [
    "from_env_text", "from_package_json", "from_requirements_txt", "from_decisions_text",
    "scan_repo",
]
