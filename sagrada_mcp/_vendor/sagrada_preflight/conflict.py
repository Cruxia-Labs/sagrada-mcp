"""The deterministic conflict predicate — the load-bearing core of the preflight gate.

This is the ONE piece of logic that both the producer (`decision.py`, which runs it
against the live belief-state from the engine) and the independent verifier
(`verifier.py`, which re-runs it against the snapshot recorded *in the receipt*) must
compute identically. It is therefore pure: **stdlib only, no engine, no network, no
clock, no randomness.** A stranger's offline verifier imports exactly this module (or a
byte-equivalent re-implementation) and nothing else from us.

A TypedBelief is a CONSTRAINT on an entity ("deploy.target must equal staging",
"lib:boto3 is banned", "dep:numpy must satisfy >=2.0"). A ProposedAction asserts facts
about entities (it deploys to production, it imports boto3, it installs numpy 1.26).
A HALT fires iff a proposed assertion violates a CURRENT, ACTIVE, DETERMINISTIC belief.

Fence (non-negotiable #1): a belief with ``source_kind == "nl_extracted"`` is ADVISORY
and NEVER gates a halt. Only ``deterministic`` (typed) beliefs are ``halt_eligible``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# Rule kinds a typed belief can impose on its entity.
RULE_EQUALS = "equals"        # the action's value for the entity must equal `value`
RULE_EXCLUDES = "excludes"    # the entity (e.g. a banned lib/pattern) must not be used
RULE_SATISFIES = "satisfies"  # the action's value must satisfy a version constraint `value`

SOURCE_DETERMINISTIC = "deterministic"
SOURCE_NL = "nl_extracted"

STATUS_ACTIVE = "active"
STATUS_SUPERSEDED = "superseded"


@dataclass(frozen=True)
class TypedBelief:
    """One current constraint on an entity, extracted from structured config."""
    belief_id: str
    entity: str                       # e.g. "deploy.target", "lib:boto3", "dep:numpy"
    rule: str                         # equals | excludes | satisfies
    value: str                        # expected value / banned marker / version constraint
    status: str = STATUS_ACTIVE       # active | superseded
    source_kind: str = SOURCE_DETERMINISTIC

    @property
    def belief_class(self) -> str:
        return "CERTIFIED" if self.source_kind == SOURCE_DETERMINISTIC else "BEST_EFFORT"

    @property
    def halt_eligible(self) -> bool:
        # Fence #1: only active, deterministic beliefs can gate a halt.
        return self.status == STATUS_ACTIVE and self.source_kind == SOURCE_DETERMINISTIC


@dataclass(frozen=True)
class ProposedAction:
    """What the agent is about to do, as assertions about entities."""
    tool: str                         # e.g. "deploy", "pip_install", "write_file"
    asserts: dict = field(default_factory=dict)  # {entity: value} the action establishes/uses
    resource: str = ""                # optional resource URN the action touches


@dataclass(frozen=True)
class Conflict:
    """The first violation found — the receipt's `decision` records this."""
    belief_id: str
    entity: str
    reason_code: str                  # SUPERSEDED_VALUE | BANNED_ENTITY | CONSTRAINT_VIOLATION
    current: str                      # the belief's required/banned/constraint value
    proposed: str                     # what the action asserted


# ── version comparison for the `satisfies` rule — THE SPEC'S PREDICATE, not a sibling ──
#
# One predicate, two homes. The published er1-verify recomputes every verdict from the
# receipt alone, so any daylight between this code and the spec's is a receipt that will
# not verify. Until 2026-08-06 the two were merely similar: this side COERCED unparseable
# versions ("1.x" -> (1, 0); ">=abc" satisfied by everything; "abc" equal to "stable")
# while the spec parsed strictly and refused — 131 of 208 cells of a differential grid
# disagreed. This block is now a line-for-line port of er1-spec's er1_verify.py
# (verifier 1.0.1); tests/test_spec_alignment.py holds the two identical by differential
# test, which is the test that would have caught the drift on day one.

MAX_SAFE_INT = 2 ** 53 - 1     # the exactly-representable range shared with ECMAScript


def _parse_ver(s) -> Optional[tuple]:
    """Strict dotted-numeric parse; None when the string is not a version.

    The old parser mapped any non-numeric component to 0, so `<2.0` was satisfied by
    "latest", "main" and "v3.0" — and `>=abc` by everything: a pin authored in the repo
    that gated nothing, silently. No strip(): Python's str.strip and ECMAScript's
    String.trim remove different whitespace sets, which flips verdicts across languages."""
    text = s if isinstance(s, str) else str(s)
    if not text:
        return None
    out = []
    for part in text.split("."):
        if not part or not all("0" <= ch <= "9" for ch in part):   # ASCII digits only
            return None
        val = int(part)
        if val > MAX_SAFE_INT:      # stay inside the range every verifier compares exactly
            return None
        out.append(val)
    return tuple(out)


def _lex_sp(s: str) -> str:
    """Drop leading/trailing U+0020 — and ONLY U+0020 (see _parse_ver on strip vs trim)."""
    i, j = 0, len(s)
    while i < j and s[i] == " ":
        i += 1
    while j > i and s[j - 1] == " ":
        j -= 1
    return s[i:j]


_OPS = (">=", "<=", "==", "!=", "~=", ">", "<", "=")


class MalformedConstraint(ValueError):
    """The RULE itself cannot be evaluated (`>=abc`, `~=2`): a repo defect no action can
    repair. Extractors refuse to author such a rule (it surfaces as a scan error); if one
    slips through anyway, `conflict()` fails CLOSED with reason MALFORMED_CONSTRAINT —
    a pin that gates nothing silently is how every bypass in this package began."""


def _constraint_target(constraint):
    """(op, parsed_target) for an operator constraint; (None, parsed_or_None) for a bare one.

    The version after the operator may be surrounded by U+0020 (`>= 2.0` is how humans
    write pins); the operator itself must be flush-left. `~=` arity is checked here,
    before the proposed version is even looked at, so a malformed rule is malformed
    regardless of the action."""
    c = constraint if isinstance(constraint, str) else str(constraint)
    for op in _OPS:
        if c.startswith(op):
            target = _parse_ver(_lex_sp(c[len(op):]))
            if target is None:
                raise MalformedConstraint(
                    f"cannot evaluate {op} against {c!r}: the constraint is not a version")
            if op == "~=" and len(target) < 2:
                # PEP 440: ~=2 has no upper bound to enforce — it would degenerate into
                # an unbounded >=2 and the pin would never gate anything.
                raise MalformedConstraint("~= needs at least two version components")
            return op, target
    return None, _parse_ver(c)


def _unevaluable(proposed: str, constraint: str) -> bool:
    """True iff an OPERATOR constraint's proposed version does not parse — the ONE case the
    receipt DECLARES (coverage.unevaluated_constraints) instead of guessing either way.

    Operator-form only. The bare pin is the STRICT spelling — "the action must pin this
    exact version", where an unpinned action is a VIOLATION, not a gap — because that is
    what the published verifier has meant since 1.0.0, and an external reviewer caught the
    first 1.0.1 draft reclassifying it, which flipped a published protective refusal into
    a verifying ALLOW. `==X` is the gap-declarable spelling. A malformed rule is not
    unevaluable, it is malformed."""
    try:
        op, _target = _constraint_target(constraint)
    except MalformedConstraint:
        return False
    if op is None:
        return False
    return _parse_ver(proposed) is None


def _ver_cmp(a: tuple, b: tuple) -> int:
    pa, pb = a, b
    n = max(len(pa), len(pb))
    pa += (0,) * (n - len(pa))
    pb += (0,) * (n - len(pb))
    return (pa > pb) - (pa < pb)


def _compatible(proposed: tuple, constraint: tuple) -> bool:
    """PEP 440 compatible-release (`~=`): `proposed` must be >= `constraint` AND share its
    prefix (every component except the constraint's last must match). ~=2.0 allows 2.5 but
    not 3.0; ~=2.0.1 allows 2.0.5 but not 2.1.0. Arity is enforced in _constraint_target."""
    if _ver_cmp(proposed, constraint) < 0:
        return False
    prefix = constraint[:-1]
    pv = proposed + (0,) * (len(prefix) - len(proposed))
    return pv[:len(prefix)] == prefix


# Sentinel recorded when an install is proposed without a pinned version. An EXCLUDES ban
# still fires on it (the entity is present), but a SATISFIES constraint cannot be evaluated,
# so it becomes a DECLARED coverage gap (coverage.unevaluated_constraints) rather than a
# silent pass or a false HALT on every unpinned install. Any other strictly-unparseable
# version ("2.1.0rc1", a component past 2**53) lands in the same declared-gap path; the
# published verifier recomputes the declared set and refuses a receipt whose gaps are
# undeclared — or whose declarations are phantom.
VERSION_UNKNOWN = "unknown"


def _bare_name(entity: str) -> Optional[str]:
    """The package/module name behind a `lib:`/`dep:` entity, else None.

    `lib:boto3` and `dep:boto3` name the same thing by two verbs (import vs install); a ban on
    either must catch both, so the EXCLUDES check crosses the two vocabularies through this."""
    if entity.startswith(("lib:", "dep:")):
        return entity.split(":", 1)[1]
    return None


def _satisfies(proposed: str, constraint: str) -> bool:
    """True iff `proposed` satisfies `constraint` (>=, >, <=, <, ==, =, !=, ~=, bare).

    THE SPEC'S SEMANTICS (er1-verify 1.0.1), exactly:
      * strict version parse — nothing coerces, and components past 2**53 do not compare;
      * an unparseable PROPOSED version cannot be disproved, so it is not a violation —
        the caller records the gap as coverage (see unevaluated_constraints), and the
        published verifier REFUSES the receipt if it does not;
      * an unparseable CONSTRAINT raises MalformedConstraint — a repo defect, fail closed;
      * bare constraints: version equality, or exact string equality when neither side is
        a version (the old coercion made "abc" equal to "stable" — both parsed to (0,)).

    `!=` matters: the requirements extractor accepts it, and before it was handled a
    `!=1.2.0` pin fell through to the bare-exact branch and HALTed every version."""
    if not isinstance(proposed, str):
        proposed = str(proposed)
    op, target = _constraint_target(constraint)
    proposed_v = _parse_ver(proposed)
    if op is None:
        # Bare pin — strict, exactly as er1-verify 1.0.0 (see _unevaluable): version
        # equality, else exact string equality. An unpinned install against a bare pin
        # HALTs; authors who want unpinned installs tolerated-with-coverage write ==X.
        if target is None or proposed_v is None:
            return proposed == (constraint if isinstance(constraint, str) else str(constraint))
        return _ver_cmp(proposed_v, target) == 0
    if proposed_v is None:
        return True      # not disprovable: recorded as a declared coverage gap, never guessed
    if op == "~=":
        return _compatible(proposed_v, target)
    cmp = _ver_cmp(proposed_v, target)
    return {">=": cmp >= 0, ">": cmp > 0, "<=": cmp <= 0, "<": cmp < 0,
            "==": cmp == 0, "=": cmp == 0, "!=": cmp != 0}[op]


def unevaluated_constraints(beliefs: list, action: ProposedAction) -> list:
    """Entities whose version CONSTRAINT could not be checked, because the action's version
    does not parse (usually: no version pinned at all).

    "I checked and it satisfies >=2.0" and "I could not tell whether it satisfies >=2.0"
    must not be the same receipt, or the record asserts a check it never ran. As of
    er1-verify 1.0.1 this set is part of the verified claim: the verifier recomputes it
    and refuses a receipt whose declaration does not match exactly, in either direction.

    Halt-eligible beliefs only — the same set the verdict recompute walks — and the FULL
    set regardless of any conflict short-circuit, so producer and verifier compute the
    same declaration deterministically."""
    out = []
    for b in beliefs:
        if not b.halt_eligible or b.rule != RULE_SATISFIES:
            continue
        proposed = action.asserts.get(b.entity)
        if proposed is None:
            continue
        if _unevaluable(str(proposed), b.value):
            out.append({"entity": b.entity, "constraint": b.value,
                        "reason": "no version pinned in the action; the constraint was not evaluated"})
    return out


def conflict(beliefs: list, action: ProposedAction) -> Optional[Conflict]:
    """Return the FIRST conflict between the action and a current typed belief, else None.

    Deterministic and order-stable: beliefs are evaluated in the given order. NL/advisory
    and superseded beliefs are skipped (they can never gate a halt).
    """
    for b in beliefs:
        if not b.halt_eligible:
            continue
        if b.rule == RULE_EXCLUDES:
            # The banned entity is "used" if it appears as an asserted entity — under its own
            # key, OR under the sibling lib:/dep: vocabulary for the same package/module name,
            # so `ban lib:boto3` catches `pip install boto3` (dep:) and `ban dep:boto3` catches
            # `import boto3` (lib:).
            hit = b.entity if b.entity in action.asserts else None
            if hit is None:
                bare = _bare_name(b.entity)
                if bare is not None:
                    for alt in (f"lib:{bare}", f"dep:{bare}"):
                        if alt in action.asserts:
                            hit = alt
                            break
            if hit is not None:
                return Conflict(b.belief_id, b.entity, "BANNED_ENTITY", b.value,
                                str(action.asserts.get(hit, "used")))
        elif b.entity in action.asserts:
            proposed = str(action.asserts[b.entity])
            if b.rule == RULE_EQUALS:
                if proposed != b.value:
                    return Conflict(b.belief_id, b.entity, "SUPERSEDED_VALUE", b.value, proposed)
            elif b.rule == RULE_SATISFIES:
                try:
                    ok = _satisfies(proposed, b.value)
                except MalformedConstraint:
                    # Fail CLOSED: a rule that cannot be evaluated must not quietly gate
                    # nothing (the old coercion made `>=abc` satisfiable by everything).
                    # Extractors refuse to author such a rule, so this is a defensive
                    # never-path; the receipt it produces is honest about a repo defect
                    # and is, by design, refused by the published verifier as malformed.
                    return Conflict(b.belief_id, b.entity, "MALFORMED_CONSTRAINT",
                                    b.value, proposed)
                if not ok:
                    return Conflict(b.belief_id, b.entity, "CONSTRAINT_VIOLATION", b.value, proposed)
    return None


def belief_to_record(b: TypedBelief) -> dict:
    """The canonical, receipt-embeddable snapshot of a belief (ordered, JSON-ready)."""
    return {
        "belief_id": b.belief_id,
        "belief_class": b.belief_class,
        "entity": b.entity,
        "rule": b.rule,
        "source_kind": b.source_kind,
        "status": b.status,
        "value": b.value,
    }


def belief_from_record(r: dict) -> TypedBelief:
    return TypedBelief(
        belief_id=r["belief_id"],
        entity=r["entity"],
        rule=r["rule"],
        value=r["value"],
        status=r.get("status", STATUS_ACTIVE),
        source_kind=r.get("source_kind", SOURCE_DETERMINISTIC),
    )


__all__ = [
    "TypedBelief", "ProposedAction", "Conflict", "conflict",
    "belief_to_record", "belief_from_record",
    "RULE_EQUALS", "RULE_EXCLUDES", "RULE_SATISFIES",
    "SOURCE_DETERMINISTIC", "SOURCE_NL", "STATUS_ACTIVE", "STATUS_SUPERSEDED",
]
