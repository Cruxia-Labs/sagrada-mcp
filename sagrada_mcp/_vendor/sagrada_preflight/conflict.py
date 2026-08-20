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

Fence (non-negotiable #2, added 2026-08-09): **the verdict recomputes from the receipt's
own bytes.** ``conflict()`` is the predicate the published verifier runs, character for
character — it looks up entities by EXACT match and nothing else. Anything the gate reasons
from that the verifier cannot see must be MATERIALIZED into the snapshot before the receipt
is signed (see ``expand_sibling_bans``), never smuggled into the predicate. This module
therefore splits in two: the PREDICATE (``conflict``/``unevaluated_constraints``, mirrored
by er1-verify) and the PRODUCER-SIDE preparation (``validate_beliefs``, ``normalize_action``,
``expand_sibling_bans``, ``to_id_safe``), which only ``decision.py`` calls.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field, is_dataclass, replace
from typing import Optional

# Rule kinds a typed belief can impose on its entity.
# ── secret redaction ────────────────────────────────────────────────────────────
# `.env` is a secrets file, and every value read out of one used to be copied verbatim
# into the belief set — which meant it was signed into EVERY receipt (not just receipts
# about that entity), returned to the model in the preflight result, and appended to
# `.sagrada/receipts.jsonl`, the file this product exists to hand to someone else.
#
# So `env:` values are recorded as digests, on BOTH sides, always. The predicate for
# `equals` is exact string equality, so digest-vs-digest matches exactly when
# plaintext-vs-plaintext would have: the verdict is unchanged and an offline verifier
# recomputes it with no new logic — it compares the two strings it was handed, as before.
#
# Uniform, rather than "only values that look secret": a heuristic that decides which
# values are sensitive is a heuristic that is eventually wrong about one, and the cost of
# being wrong is a leaked credential in a signed, shared artifact. The cost of being
# uniform is that a receipt names the variable that mismatched rather than its value.
SECRET_DIGEST_PREFIX = "redacted-sha256:"
REDACTED_ENTITY_PREFIXES = ("env:",)


def _sha256_hex(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def wants_redaction(entity: str) -> bool:
    """Is this entity's VALUE secret-bearing (as opposed to its name)?"""
    return isinstance(entity, str) and entity.startswith(REDACTED_ENTITY_PREFIXES)


def redact_value(value) -> str:
    """`v` -> `redacted-sha256:<hex>`; already-redacted values pass through unchanged.

    NOT idempotent, deliberately. It used to pass through any value already carrying the
    marker, so that an already-digested belief could be re-redacted harmlessly — but the
    action side is ATTACKER-CONTROLLED, and the digest of an allowed value is printed in
    every receipt this product asks you to share. An action could therefore set the
    variable to the literal digest text, skip hashing, and compare equal to the belief:
    a HALT became an ALLOW with a string anyone could read off a published receipt.

    Redacted state is now carried by `TypedBelief.value_redacted` and by hashing each side
    exactly once at a known point, never by inspecting the text."""
    text = "" if value is None else str(value)
    return SECRET_DIGEST_PREFIX + _sha256_hex(text)


def is_redacted(value) -> bool:
    return isinstance(value, str) and value.startswith(SECRET_DIGEST_PREFIX)


# `_cmp_value` USED TO LIVE HERE, and `conflict()` called it on both sides of an `equals`.
# It digested secret-bearing values before comparing and passed an already-digested value
# through unchanged — which meant `conflict()` read plaintext and `redacted-sha256:<H(plaintext)>`
# as EQUAL. Neither published verifier does that: `standalone_verify._conflict` and
# `er1_verify._conflict` compare the two recorded strings raw. So one signed receipt got
# three answers from three implementations of one predicate, in the PERMISSIVE direction —
# `sagrada_mcp.server.verify_receipt` returned VERIFIED on bytes `er1-verify` and
# `er1_verify.mjs` both refuse. The product's entire claim is that a stranger recomputes the
# same verdict offline; the tool a user reaches for first was the one that was wrong.
#
# The predicate is now RAW on both sides, byte for byte, like the two published verifiers.
# Normalization is a PRODUCER-SIDE and CALLER-SIDE job, done at a named point before the
# predicate ever runs (`redact_action_secrets` + `redact_belief_secrets` at mint time,
# `normalize_for_reevaluation` on every path that compares recorded artifacts off the mint
# path), never guessed from the text inside the comparison.


def normalize_for_reevaluation(beliefs, action):
    """Put both sides of an OFF-MINT comparison into one form. Returns (beliefs, action).

    NEVER on the mint path — `decision.preflight` keeps `redact_action_secrets`, which is
    deliberately NOT idempotent because the action it normalizes is a live, attacker-chosen
    tool call. This is the other situation: re-evaluating RECORDED artifacts, where a value
    may already be digested (an old receipt's asserts, a `.env` belief digested at read time
    by `extractors.from_env_text`) or may not (a `decisions.sagrada` rule, a fixture row, a
    caller's probe action). Both spellings arrive on both sides, in every combination:

      revocation sweep   live beliefs (either)   vs  receipt asserts (digested)
      audit trace        decisions rules (plain) vs  `.env` state (digested)
      bisect / migrate   scanned beliefs (either) vs caller's action (plain)

    `_cmp_value` used to absorb all of that INSIDE `conflict()` — which is also what made
    our predicate disagree with `standalone_verify` and `er1-verify` on identical signed
    bytes, in the permissive direction. The predicate is raw now, so the normalization is
    here: explicit, idempotent, at a named seam, and changing no signed verdict."""
    beliefs = redact_belief_secrets(beliefs)
    asserts = getattr(action, "asserts", None)
    if not isinstance(asserts, dict):
        return beliefs, action
    parsed = _version_parsed_entities(beliefs)
    out = dict(asserts)
    for entity, value in list(out.items()):
        if wants_redaction(entity) and entity not in parsed and not is_redacted(value):
            out[entity] = redact_value(value)
    action = replace(action, asserts=out) if is_dataclass(action) else action
    return beliefs, action


def digest_excerpt(text: str) -> str:
    """A short, non-reversible stand-in for caller-supplied text in a receipt field.

    Enough to correlate two identical segments across receipts, and useless for reading
    back what the segment said."""
    return _sha256_hex("" if text is None else str(text))[:16]


def _version_parsed_entities(beliefs):
    """Entities whose value a halt-eligible `satisfies` belief PARSES as a version.

    The single source of the carve-out both redaction sides must apply. It used to exist
    only on the action side, so one `env:` entity could end up with a DIGESTED belief and a
    PLAINTEXT assert in the same signed receipt — the asymmetry that made `_cmp_value`'s
    text-sniffing look necessary and that let a receipt be minted into the divergent state
    in the first place."""
    return {b.entity for b in beliefs
            if getattr(b, "halt_eligible", True) and getattr(b, "rule", None) == RULE_SATISFIES}


def redact_belief_secrets(beliefs):
    """Digest the VALUES of secret-bearing beliefs, whatever built them.

    `excludes` beliefs are left alone: their value is not a compared value (the rule is
    "this entity must not appear at all"), and blanking it would change what the receipt
    records without protecting anything the action side has not already digested.

    The `satisfies` carve-out is applied HERE TOO, on the same entity set
    `redact_action_secrets` uses. Only one side had it before: `redact_action_secrets` skips
    an entity a halt-eligible `satisfies` belief reads (digesting it turns a version
    constraint into an unparseable comparison), while this function digested every `equals`
    belief unconditionally. One entity carrying both rules therefore reached `conflict()`
    with a digested belief and a plaintext assert — a mismatch the predicate then had to
    hide, in the permissive direction, to keep legitimate deploys working.

    Idempotent, on the BELIEF side only. A belief read back out of a receipt
    (`belief_from_record`) carries no `value_redacted` flag, so the flag alone cannot stop a
    second digesting — and the re-evaluation callers hand exactly such beliefs to this
    function. Recognizing the marker in the text is the thing `redact_value` refuses to do
    on the ACTION side, because that side is attacker-controlled and a value presenting the
    marker could skip hashing and match a digest anyone can read off a published receipt.
    A belief value is not that: it is repo-authored policy or an already-signed snapshot,
    and an author who can write the digest can write the plaintext it stands for.
    """
    parsed = _version_parsed_entities(beliefs)
    out = []
    for b in beliefs:
        value = getattr(b, "value", None)
        if (wants_redaction(getattr(b, "entity", "")) and b.rule == RULE_EQUALS
                and getattr(b, "entity", "") not in parsed
                and value is not None and not getattr(b, "value_redacted", False)
                and not is_redacted(value)):
            b = replace(b, value=redact_value(value), value_redacted=True)
        out.append(b)
    return out


def assert_redaction_symmetry(beliefs, action) -> None:
    """Refuse to mint when one entity would carry a digested belief and a plaintext assert.

    The carve-out above closes the case where the belief is digested by THIS pass. It cannot
    close the case where the belief arrived already digested — `extractors.from_env_text`
    digests `.env` values at read time and marks them `value_redacted`, so an `env:` entity
    that also carries a halt-eligible `satisfies` belief still ends up digest-vs-plaintext.

    With a raw predicate that is a HALT, not an ALLOW, so it fails safe — but it is a HALT
    no author can act on, and the receipt would record a comparison between two things that
    are not the same kind of value. Refuse to mint instead, the same contract an unreadable
    rules file gets: no receipt, and the caller is told which entity is contradictory."""
    asserts = getattr(action, "asserts", None)
    if not isinstance(asserts, dict):
        return
    for b in beliefs:
        entity = getattr(b, "entity", "")
        if not (wants_redaction(entity) and getattr(b, "rule", None) == RULE_EQUALS):
            continue
        if not getattr(b, "halt_eligible", True) or entity not in asserts:
            continue
        if is_redacted(getattr(b, "value", "")) != is_redacted(str(asserts[entity])):
            raise UnverifiableReceipt(
                f"entity {entity!r} carries both an 'equals' rule and a version rule, so its "
                f"belief and its assertion are recorded in different forms (one digested, one "
                f"plaintext) and no verifier can compare them; the gate will not sign that — "
                f"drop one of the two rules on this entity")


def _copy_action(action):
    """Shallow copy with a fresh asserts dict — redaction must not mutate the caller's."""
    asserts = getattr(action, "asserts", None)
    if not isinstance(asserts, dict):
        return action
    return replace(action, asserts=dict(asserts)) if is_dataclass(action) else action


# How much container-looking `resource` text is worth handing to `json.loads` at all. A resource
# is a path, a URL or a URN — a few hundred bytes in practice. This bound exists so a caller
# cannot make the gate do unbounded parsing work on the hot path; anything larger is refused
# without being parsed, which is the same answer a parsed object would have produced anyway.
_MAX_RESOURCE_JSON_PROBE = 8192

_URL_USERINFO_RE = re.compile(r"(?P<scheme>[a-zA-Z][\w+.-]*://)(?P<user>[^/@\s:]+)(:(?P<pw>[^/@\s]*))?@")
_URL_PATH_RE = re.compile(r"(?P<origin>[a-zA-Z][\w+.-]*://[^/\s?#]+)/(?P<path>[^\s?#]+)")
_QUERY_PAIR_RE = re.compile(r"(?P<lead>[?&#][A-Za-z_][\w.-]*=)(?P<val>[^&#\s]*)")


def redact_resource(resource):
    """Digest the credential-bearing parts of a caller-supplied resource string.

    The resource is free text the caller hands us (`deploy://<target>`, a URL, a path) and
    it was copied verbatim into every receipt and into the action binding. A URL carries
    credentials in two structural places — `scheme://user:password@host` userinfo, and
    query values — so a deploy target of
    `https://user:sk-live-…@prod.example.com` put a live credential in a signed artifact,
    routing around every other redaction here.

    Structural, not name-based: userinfo and query VALUES are digested wherever they
    appear, rather than guessing which parameter names look sensitive. The host, path and
    parameter NAMES survive, so a receipt still says which target was deployed to."""
    if not isinstance(resource, str) or not resource:
        return resource
    def _user(m):
        pw = m.group("pw")
        user = m.group("user")
        if pw is None:
            return f"{m.group('scheme')}{redact_value(user)}@"
        return f"{m.group('scheme')}{user}:{redact_value(pw)}@"
    out = _URL_USERINFO_RE.sub(_user, resource)
    out = _QUERY_PAIR_RE.sub(lambda m: f"{m.group('lead')}{redact_value(m.group('val'))}", out)
    # And the PATH. Webhook and signed-URL tokens live in path segments
    # (`/services/T00/B01/<token>`), where no name marks them as secret — query-value and
    # userinfo redaction walked straight past them. Scheme and host survive, so a receipt
    # still says which service was targeted; everything after the host is a digest.
    out = _URL_PATH_RE.sub(
        lambda m: f"{m.group('origin')}/{redact_value(m.group('path'))}", out)
    return redact_entity_assignments(f"cmd:{out}")[4:] if "=" in out else out


def redact_action_secrets(action, beliefs=()):
    """Digest the asserted values of secret-bearing entities.

    Applies to every secret-bearing entity, not only those a belief happens to mention: an
    `excludes` conflict records the proposed value too, so an entity with no matching
    belief can still put a credential in a signed decision block.

    EXCEPT where digesting would destroy the predicate. Digest-vs-digest decides an
    `equals` exactly as plaintext-vs-plaintext would, and `excludes` tests presence and
    never reads the value — but `satisfies` PARSES its value as a version. Digesting that
    turned every `satisfies env:X` rule into an unparseable comparison, and a
    CONSTRAINT_VIOLATION HALT became a silent ALLOW: enforcement quietly switched off on
    exactly the rules a repo writes to pin a version.

    So an entity is redacted only when no halt-eligible `satisfies` belief reads its value.
    A version constraint is a poor place to keep a credential; a rule that stops firing is
    a worse outcome than a version string in a receipt."""
    asserts = getattr(action, "asserts", None)
    if not isinstance(asserts, dict):
        return action
    parsed = _version_parsed_entities(beliefs)
    for entity in list(asserts):
        if wants_redaction(entity) and entity not in parsed:
            asserts[entity] = redact_value(asserts[entity])
    resource = getattr(action, "resource", None)
    if isinstance(resource, str) and resource:
        safe = redact_resource(resource)
        if safe != resource:
            action = replace(action, resource=safe) if is_dataclass(action) else action
    return action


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
    # Set by whoever digested this value, and never inferred from the value's text. See
    # redact_value: trusting a `redacted-sha256:` PREFIX meant an action could present the
    # marker itself and be waved through un-hashed. Not serialized into the receipt.
    value_redacted: bool = False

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
        # LENGTH BEFORE int(). CPython refuses to convert a decimal string longer than
        # `sys.int_info.str_digits_check_threshold` (4300) and raises ValueError doing it — and
        # that ValueError escaped `conflict()`, propagated out of the gate, and reached the
        # PreToolUse hook's blanket fail-open, so a `satisfies` rule could be bypassed by an
        # absurdly long version string. The MAX_SAFE_INT guard below could never fire because
        # the conversion raised first. Anything past 16 digits already exceeds MAX_SAFE_INT, so
        # rejecting on length is the same answer arrived at without the conversion.
        if len(part) > 17:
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
    not 3.0; ~=2.0.1 allows 2.0.5 but not 2.1.0. Arity is enforced in _constraint_target —
    and again HERE, exactly as all three published verifiers do it. Duplicated on purpose:
    er1_verify.py's copy carries the note "defense-in-depth, not dead code to delete", and
    this side had deleted it, so a one-component constraint returned True (fail OPEN) here
    and raised (fail CLOSED) there. Unreachable today; the worst possible direction if the
    guard in _constraint_target is ever reordered or loosened."""
    if len(constraint) < 2:
        raise MalformedConstraint("~= needs at least two version components")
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
        # `in`, not `.get(...) is None`: the two disagree when the asserted value IS null,
        # and the verifier uses `in`. That made the entity present for the verdict
        # (conflict() below tests `in`) and absent for the declaration — an undeclared gap
        # on an ALLOW, which er1-verify refuses. Same class as the dict.get/?? default bug
        # the spec's design-rule table already names.
        if b.entity not in action.asserts:
            continue
        proposed = action.asserts[b.entity]
        if _unevaluable(str(proposed), b.value):
            out.append({"entity": b.entity, "constraint": b.value,
                        "reason": "no version pinned in the action; the constraint was not evaluated"})
    return out


def conflict(beliefs: list, action: ProposedAction) -> Optional[Conflict]:
    """Return the FIRST conflict between the action and a current typed belief, else None.

    Deterministic and order-stable: beliefs are evaluated in the given order. NL/advisory
    and superseded beliefs are skipped (they can never gate a halt).

    LOOKUP IS EXACT MATCH — `b.entity in action.asserts`, byte for byte, the sentence
    CONFORMANCE.md §4 states and all three published verifiers implement. Until 2026-08-09
    the `excludes` branch also crossed the `lib:`/`dep:` sibling vocabularies here, so
    `ban lib:boto3` fired on an action that asserted only `dep:boto3`. The fact that
    produced the HALT — that the two names denote one package — existed ONLY in this
    function, so it was not in the receipt, and every published verifier recomputed ALLOW
    against the gate's signed HALT. The capability is not gone: it moved UPSTREAM into
    `expand_sibling_bans`, which materializes the sibling ban as a real belief in the
    snapshot BEFORE signing, where exact match finds it and the verifier sees the reason.

    Assumes `validate_beliefs`/`normalize_action` have already run on the producing side
    (the same contract er1_verify's `_conflict` states about `validate_receipt`): every
    belief here carries known enum values and every asserted value is a string. Raises
    MalformedConstraint if a `satisfies` RULE cannot be evaluated — the caller must refuse
    to mint rather than sign a verdict no verifier can confirm (see decision.py).

    Secret-bearing values are NOT digested here. This function compares the two strings the
    receipt records, raw, exactly as `standalone_verify._conflict` and `er1_verify._conflict`
    do — because "a stranger recomputes the same verdict offline" is the product, and a
    predicate that normalizes what the published verifiers do not is not the same predicate.
    Digesting happens at named seams OUTSIDE the predicate: `redact_action_secrets` and
    `redact_belief_secrets` on the producing side (decision.preflight, before the snapshot),
    and `normalize_for_reevaluation` on every path that compares a LIVE belief against the
    asserts recorded in an old receipt — the revocation sweep, the audit trace, bisect,
    swarm, the leaderboard. Those paths must call it; the predicate will not guess for them.
    """
    for b in beliefs:
        if not b.halt_eligible:
            continue
        if b.rule == RULE_EXCLUDES:
            if b.entity in action.asserts:
                return Conflict(b.belief_id, b.entity, "BANNED_ENTITY", b.value,
                                str(action.asserts[b.entity]))
        elif b.entity in action.asserts:
            proposed = str(action.asserts[b.entity])
            if b.rule == RULE_EQUALS:
                # RAW, byte for byte — the two strings the receipt records, exactly as
                # `standalone_verify._conflict` and `er1_verify._conflict` compare them.
                # This branch used to digest both sides through `_cmp_value`, which passed an
                # already-digested value through unchanged and so read plaintext and
                # `redacted-sha256:<H(plaintext)>` as EQUAL. Three implementations of one
                # predicate then returned different verdicts on identical signed bytes, and
                # the one that was wrong was the one a user reaches for first. Redaction is
                # applied BEFORE this point, at named producer- and caller-side seams
                # (`redact_action_secrets` / `redact_belief_secrets` / `normalize_for_reevaluation`),
                # never inferred from the text inside the comparison.
                if proposed != b.value:
                    return Conflict(b.belief_id, b.entity, "SUPERSEDED_VALUE", b.value, proposed)
            elif b.rule == RULE_SATISFIES:
                # MalformedConstraint PROPAGATES. It used to be caught here and turned into
                # a HALT carrying reason_code "MALFORMED_CONSTRAINT" — a code that appears in
                # no verifier and in no enum: er1.schema.json restricts decision.reason_code
                # to {BANNED_ENTITY, SUPERSEDED_VALUE, CONSTRAINT_VIOLATION, COHERENT, null}.
                # The gate was signing a refusal every published verifier calls malformed,
                # which is the exact artifact this product exists to make impossible. Failing
                # closed is still failing closed: no receipt, no ALLOW, and the caller is told
                # the repo's rule is broken.
                if not _satisfies(proposed, b.value):
                    return Conflict(b.belief_id, b.entity, "CONSTRAINT_VIOLATION", b.value, proposed)
    return None


def conflicts_after(beliefs: list, action, first: "Conflict") -> list:
    """Every conflict BEYOND the first, for the receipt's additive `also_conflicting`.

    The verdict and the named `conflicting_belief_id` come from `conflict()` alone and
    are untouched by this function — the recompute in every published verifier stops at
    the first conflict, so anything here is signed-but-additive context, never part of
    the claim. Two consequences the asymmetry buys, both deliberate:

    - `MalformedConstraint` is CAUGHT here and truncates the list, where `conflict()`
      lets it propagate into refuse-to-mint. A malformed rule positioned after the
      first conflict is unreachable in every published recompute (they stop where the
      producer stopped), so refusing to mint over it would refuse receipts the
      verifiers verify fine — over-refusal with no conformance payoff. The primary
      path keeps the strict contract; the additive path degrades to a shorter list.
    - The key is emitted only when this list is non-empty (see decision.py), so every
      single-conflict receipt — the overwhelming case, and every golden vector — is
      byte-identical to the pre-`also_conflicting` gate."""
    seen_first = False
    out = []
    for b in beliefs:
        if not b.halt_eligible:
            continue
        try:
            if b.rule == RULE_EXCLUDES:
                if b.entity in action.asserts:
                    c = Conflict(b.belief_id, b.entity, "BANNED_ENTITY", b.value,
                                 str(action.asserts[b.entity]))
                else:
                    continue
            elif b.entity in action.asserts:
                proposed = str(action.asserts[b.entity])
                if b.rule == RULE_EQUALS:
                    if proposed == b.value:
                        continue
                    c = Conflict(b.belief_id, b.entity, "SUPERSEDED_VALUE", b.value, proposed)
                elif b.rule == RULE_SATISFIES:
                    if _satisfies(proposed, b.value):
                        continue
                    c = Conflict(b.belief_id, b.entity, "CONSTRAINT_VIOLATION", b.value, proposed)
                else:
                    continue
            else:
                continue
        except MalformedConstraint:
            break
        if not seen_first and c.belief_id == first.belief_id and c.entity == first.entity:
            seen_first = True
            continue
        out.append(c)
    return out


# ─────────────────────────── producer-side preparation ───────────────────────────
#
# Everything below runs ONLY on the producing side, before the receipt is signed. None of
# it is part of the predicate the verifier re-runs, and none of it may ever be needed to
# reproduce a verdict — its entire job is to make sure that by the time `conflict()` runs,
# the receipt about to be signed already contains every fact the verdict depends on.

# The identity charset the spec fixes (CONFORMANCE.md §3): printable ASCII, U+0020–U+007E.
# Inside it, NFC is the identity function in every Unicode version, `strip` and `trim`
# agree, and comparison is byte equality — so two implementations cannot disagree about
# WHICH constraint an action touches.
_ID_MIN, _ID_MAX = 0x20, 0x7E


class UnverifiableReceipt(ValueError):
    """The producer refuses to mint: the receipt it would sign could not be verified.

    A signed artifact that our own published verifier rejects does not read as a bug, it
    reads as a forged refusal — so the gate must fail by REFUSING TO PRODUCE, not by
    producing something unverifiable. Refusing is still failing closed: no receipt means no
    ALLOW, and the caller is told exactly which input it cannot represent."""


def is_id_safe(s: str) -> bool:
    """True iff `s` may be used as an identity field (entity, belief_id, assert key)."""
    return isinstance(s, str) and all(_ID_MIN <= ord(ch) <= _ID_MAX for ch in s)


# `.+$`, not `[^\s]+`: shlex has already isolated the assignment into ONE token, so a
# quoted secret keeps its spaces (`API_TOKEN='x sk-live-…'`). Stopping at the first space
# digested `x` and left the rest of the credential in the entity name.
_ASSIGN_IN_ENTITY_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)=(.+)$")


def redact_entity_assignments(entity: str) -> str:
    """`cmd:export API_TOKEN=hunter2` -> `cmd:export API_TOKEN=redacted-sha256:…`

    The command scanner records the wrapped command as part of the entity NAME, so a
    credential passed inline (`export TOKEN=… && ./deploy.sh`, `FOO=… cmd`) landed in a
    signed receipt through the entity rather than through any value — which the value-side
    redaction could not see. Scoped to `cmd:` entities and to tokens that look like an
    environment assignment, so package specifiers like `dep:pkg==1.0` are untouched.

    Applied inside `to_id_safe`, which both the belief side and the assert side already
    call, so a rule written about a command still matches the action that runs it."""
    if not entity.startswith("cmd:") or "=" not in entity:
        return entity
    return _ASSIGN_IN_ENTITY_RE.sub(lambda m: f"{m.group(1)}={redact_value(m.group(2))}", entity)


def to_id_safe(s: str) -> str:
    """Percent-encode an identifier into the spec's ASCII identity charset (and redact any
    inline environment assignment the name carries — see `redact_entity_assignments`).

    CONFORMANCE.md §3 states the cost of the ASCII rule and names the fix: "the additive fix
    is percent-encoding non-ASCII identifiers at the producer". This is that, and it is the
    producer's side of the same principle as `expand_sibling_bans` — a name we cannot write
    into a receipt is a rule we cannot enforce, so we make it writable rather than dropping
    it. Ordinary source produced unwritable names by the most boring routes available:
    `import café` (gate.py's `\\w` is Unicode in Python 3), `import "日本語"`, `export FOÉ=1`,
    and a hand-typed `ban café` — each minted a signed receipt all three published verifiers
    refuse outright.

    IDEMPOTENT, and that is a deliberate choice over injectivity. The same package name
    reaches an assert key by two routes — scanned from source, and read back out of a belief
    entity an extractor already encoded (see gate._manifest_packages) — so an encoder that
    escaped `%` unconditionally would turn `dep:caf%C3%A9` into `dep:caf%25C3%25A9` on the
    second pass and the ban would stop matching its own package. A string already inside the
    identity charset is therefore returned untouched. The cost: a name containing a literal
    `%` cannot be distinguished from an encoding of a non-ASCII name. That collision needs a
    package or environment variable literally named `caf%C3%A9`, which no ecosystem permits
    (PEP 508 names are `[A-Za-z0-9._-]`, npm names are URL-safe without `%`, and shell
    identifiers are `[A-Za-z_]\\w*`) — whereas the double-encoding bug fires on the first
    accented dependency in a requirements.txt.
    """
    s = redact_entity_assignments(s)
    if is_id_safe(s):
        return s
    out = []
    for ch in s:
        if _ID_MIN <= ord(ch) <= _ID_MAX:
            out.append(ch)
        else:
            out.extend(f"%{byte:02X}" for byte in ch.encode("utf-8"))
    return "".join(out)


def validate_beliefs(beliefs: list) -> None:
    """Refuse a belief set that would sign into a receipt no verifier will read.

    Mirrors er1_verify.validate_receipt's rules for the `beliefs` array, applied at the
    PRODUCER. Two of these were fail-OPEN here and fail-CLOSED there, which is the worst
    possible direction: `conflict()` silently skips a belief whose `status` is "ACTIVE" or
    whose `rule` is "satisfiez" (neither matches a constant), so an unrecognized enum
    DISARMED the gate and produced a confident signed ALLOW — while every published verifier
    refuses the same receipt as malformed. CONFORMANCE.md §3 names this exact case."""
    for i, b in enumerate(beliefs):
        where = f"beliefs[{i}]"
        for fld in ("belief_id", "entity", "rule", "value", "status", "source_kind"):
            if not isinstance(getattr(b, fld), str):
                raise UnverifiableReceipt(f"{where}.{fld} must be a string")
        for fld in ("belief_id", "entity"):
            if not is_id_safe(getattr(b, fld)):
                raise UnverifiableReceipt(
                    f"{where}.{fld} {getattr(b, fld)!r} must be printable ASCII "
                    f"(it names a constraint)")
        if b.status not in (STATUS_ACTIVE, STATUS_SUPERSEDED):
            raise UnverifiableReceipt(f"{where}.status {b.status!r} is not a known status")
        if b.source_kind not in (SOURCE_DETERMINISTIC, SOURCE_NL):
            raise UnverifiableReceipt(
                f"{where}.source_kind {b.source_kind!r} is not a known source_kind")
        if b.rule not in (RULE_EQUALS, RULE_EXCLUDES, RULE_SATISFIES):
            raise UnverifiableReceipt(f"{where}.rule {b.rule!r} is not a known rule")


def normalize_action(action: ProposedAction) -> ProposedAction:
    """The action as it will appear in the receipt — assert values coerced to strings once.

    er1.schema.json types `action.asserts` as string→string and both published verifiers
    refuse anything else outright. The predicate used to call `str()` on whatever it found,
    which meant a non-string value never reached the receipt in the form it was compared in
    — and worse, `str(True)` is "True" in Python while `String(true)` is "true" in
    ECMAScript, so the Python and the Node verifier would compare DIFFERENT proposed values
    against the same signed constraint. Coercing exactly once, here, and recording the
    result is what removes the cross-language split: by the time anything is signed the
    value IS a string, and every verifier's own coercion is a no-op on it.

    Keys cannot be coerced — an identifier's bytes are its identity — so a key that is not
    id-safe is a refusal.
    """
    out = {}
    for k, v in action.asserts.items():
        if not isinstance(k, str):
            raise UnverifiableReceipt(f"action.asserts key {k!r} is not a string")
        if not is_id_safe(k):
            raise UnverifiableReceipt(
                f"action.asserts key {k!r} must be printable ASCII (it names a constraint)")
        out[k] = v if isinstance(v, str) else str(v)

    # er1.schema.json types `action.resource` as a string, and both published verifiers read
    # it as one. A caller that hands a dict/list/bytes resource used to slip past BOTH guards
    # here — `redact_resource` early-returns on a non-str (so a credential in a dict value was
    # never digested) and nothing coerced it, so the structured value was stringified only
    # deep in canonicalization, where a secret rode into the signed receipt and a `bytes`
    # crashed the mint instead of refusing it cleanly. `str()` here is not a fix: `str({...})`
    # is a Python-specific rendering that redaction's URL grammar does not recognise and no
    # other language reproduces. The schema says string, so a non-string resource is malformed
    # input and is REFUSED at mint — the same controlled refusal this function already gives a
    # non-ASCII key, and the same "do not sign what no verifier expects" rule as the gate.
    resource = action.resource
    if resource is None:
        resource = ""
    elif not isinstance(resource, str):
        raise UnverifiableReceipt(
            f"action.resource must be a string (er1.schema.json), got {type(resource).__name__}; "
            "a structured resource cannot be redacted or canonicalized identically across "
            "verifiers, so it is refused rather than signed")
    else:
        # A resource that is a stringified STRUCTURE — `'{"url": "https://u:SECRET@h"}'`,
        # `'["...", "..."]'` — passes the is-a-string check but is not a path or a URL, and
        # `redact_resource`'s structural grammar (userinfo / query / assignment) walks straight
        # past a credential buried in a JSON value. It is the same object a dict/list resource
        # is, only pre-serialized by the caller, so it gets the same controlled refusal rather
        # than a silent leak. Deliberately narrow: only a value that parses as a JSON OBJECT or
        # ARRAY is refused. A bare path, a URL, an opaque URN, or any scalar string
        # (`"deploy://prod"`, `/etc/hosts`, `"9.9"`) is NOT valid JSON-container syntax and is
        # untouched — resources ARE paths and URLs, and redaction's guarantees are defined for
        # exactly those shapes. Guessing which SCALAR strings hide a secret is the heuristic the
        # design rejects; refusing a structure masquerading as a string is not a guess.
        # `str.strip()` removes whitespace but NOT a byte-order mark or the other invisible
        # format characters, so `﻿{"url": "https://u:SECRET@h"}` kept a `﻿` first
        # character, failed the `{`/`[` test, and carried the secret into the signed receipt —
        # the refusal defeated by one invisible byte. Strip the Cf (format) category too, and
        # test the container prefix on what is left.
        # The CATEGORY, not a hand-picked list. The first version stripped six specific
        # characters; Unicode has dozens of Cf (format) code points and any unlisted one —
        # U+2060 word-joiner's neighbours, the bidi controls, U+180E — would hide a container
        # behind an invisible byte exactly as the BOM did. Enumerating them was the bug; asking
        # `unicodedata` for the category is the fix. Zs (space separators) go too, because
        # `str.strip()` misses several of those as well.
        s = "".join(resource).strip()
        while s and unicodedata.category(s[0]) in ("Cf", "Zs", "Zl", "Zp"):
            s = s[1:]
        if s[:1] in ("{", "["):
            # BOUNDED, and every parser failure is a REFUSAL. `json.loads` on caller-controlled
            # text is not free: a deeply nested array (`[[[[…]]]]`) raises RecursionError, which
            # is NOT a ValueError — it escaped this function, propagated out of the gate, and
            # landed in the PreToolUse hook's fail-open handler, so a crafted resource turned
            # "the gate could not decide" into "the action proceeds". A gate must never be made
            # to fail open by its input. The length cap keeps the parse cheap; RecursionError and
            # MemoryError join ValueError as refusals, because a resource this code cannot read
            # is exactly a resource it must not sign.
            if len(s) > _MAX_RESOURCE_JSON_PROBE:
                raise UnverifiableReceipt(
                    f"action.resource looks like structured JSON and exceeds "
                    f"{_MAX_RESOURCE_JSON_PROBE} bytes; it is refused rather than parsed")
            try:
                parsed = json.loads(s)
            except (ValueError, TypeError):
                parsed = None
            except (RecursionError, MemoryError) as exc:
                raise UnverifiableReceipt(
                    "action.resource could not be parsed as JSON without exhausting the parser "
                    f"({type(exc).__name__}); a resource this gate cannot read is refused rather "
                    "than signed — and must never propagate into a caller's fail-open path"
                ) from None
            if isinstance(parsed, (dict, list)):
                raise UnverifiableReceipt(
                    "action.resource is a JSON object/array serialized as a string; a structured "
                    "resource is refused (whether passed as a structure or stringified) because "
                    "its values cannot be redacted or canonicalized identically across verifiers")
    return ProposedAction(tool=action.tool, asserts=out, resource=resource)


def sibling_entities(entity: str) -> list:
    """The other spellings of the same package/module: `lib:X` <-> `dep:X`, else []."""
    if entity.startswith(("lib:", "dep:")):
        bare = entity.split(":", 1)[1]
        return [alt for alt in (f"lib:{bare}", f"dep:{bare}") if alt != entity]
    return []


def expand_sibling_bans(beliefs: list) -> list:
    """Materialize the lib:/dep: sibling ban as a REAL belief, before the snapshot is taken.

    `lib:boto3` and `dep:boto3` name one package by two verbs (import vs install), and a ban
    on either has always been meant to catch both. That reasoning used to live inside
    `conflict()` as a cross-map lookup — which made it invisible to anyone holding only the
    receipt, so the gate's signed HALT recomputed as ALLOW under every published verifier.
    THE INVARIANT: the gate may inspect more than a verifier can (it sees the repo), but
    anything it REASONED FROM must be in the receipt. So the reasoning is done here, once,
    against the belief set alone, and its result is an ordinary belief in `beliefs[]` — same
    shape, same schema, carried in `pre_state_root`, and found by the same exact-match
    lookup the verifier runs. Nothing about `excludes` changes in the published spec.

    Only ACTIVE DETERMINISTIC `excludes` beliefs expand, and they expand only into other
    `excludes` beliefs. Deliberately narrow: completing the ACTION's asserts instead (writing
    `dep:X` whenever `lib:X` is asserted) would have been the smaller diff, but it leaks the
    sibling name into the `equals` and `satisfies` rules too — an `import boto3` would then
    be measured against a version pin on `dep:boto3` it says nothing about, and a bare pin
    (`satisfies dep:boto3 2.0`) would HALT on every import. Expanding the POLICY touches
    presence only, which is all `excludes` ever tested.

    A derived belief never shadows an authored one: if the sibling entity already carries a
    belief, the authored belief stands and nothing is added. Order places each derived belief
    directly after its source, so the authored belief still wins the first-conflict race when
    an action asserts both spellings — the belief_id in the receipt does not move. Idempotent,
    so it is safe to apply at scan time and again at mint time.
    """
    known = {b.entity for b in beliefs}
    out = []
    for b in beliefs:
        out.append(b)
        if not b.halt_eligible or b.rule != RULE_EXCLUDES:
            continue
        for alt in sibling_entities(b.entity):
            if alt in known:
                continue
            known.add(alt)
            out.append(TypedBelief(
                belief_id=f"{b.belief_id}@{alt}",
                entity=alt,
                rule=RULE_EXCLUDES,
                # Free text, and the only thing a reader of the receipt has to go on: say
                # where the ban came from, so the HALT explains itself without our source.
                value=f"{b.value} (same package as {b.entity}, banned by {b.belief_id})",
                status=b.status,
                source_kind=b.source_kind,
            ))
    return out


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
    """Read a belief back OUT of a receipt — the verifier's direction.

    No implicit defaults. `r.get("status", "active")` and JavaScript's `?? "active"`
    disagree on an explicit null, so one verifier read a constraint as active and the other
    refused the receipt; er1_verify requires both fields present and explicit and this side
    silently supplied them, which meant our own verifier printed VERIFIED on a receipt the
    published one calls malformed. The field must be there, and it must be a value we know.
    """
    for fld in ("belief_id", "entity", "rule", "value", "status", "source_kind"):
        if not isinstance(r.get(fld), str):
            raise UnverifiableReceipt(f"belief.{fld} must be a present string")
    b = TypedBelief(
        belief_id=r["belief_id"], entity=r["entity"], rule=r["rule"], value=r["value"],
        status=r["status"], source_kind=r["source_kind"],
    )
    validate_beliefs([b])
    return b


# Families whose uncertainty is made FATAL by a materialized guard when the family has
# rules. `path` is deliberately absent in v1: replay over real history showed relative
# writes inside cd/mktemp sandboxes are routine, so a path guard would refuse hundreds
# of benign fixture writes (results/constitutions_q1_replay/REPORT.md) — and with the
# builtin path bans always on, EVERY repo would pay that. cmd:/git: rules exist only
# where a human wrote one (or opted into --protect), which is exactly "the family has
# a ban in force" as §4.5 meant it.
# announcement family -> the rule families whose presence makes that uncertainty fatal.
#
# `cmd`/`git` guard themselves: a repo with `cmd:` rules is the repo that loses when a
# command's head is unknowable. `manifest` is the one that differs, and it is the one
# that was missing entirely — an install reading an unresolvable manifest threatens the
# `dep:`/`lib:` rules, because those are the families a manifest install resolves INTO.
# Nobody writes a `manifest:` rule, so a guard keyed on its own family would have stayed
# inert forever. That inertness is why three separate comments in this codebase cited
# `manifest:unresolved` as the precedent for "a belief-blind announcement made fatal by a
# guard" while no such guard existed: the precedent was decoration.
UNRESOLVED_GUARDS = {
    "cmd": ("cmd",),
    "git": ("git",),
    "manifest": ("dep", "lib"),
}
# `state` is NOT in that table, and the reason is worth writing down: every entry above is
# keyed on the family HAVING RULES, and a degraded state-tier load is exactly the situation
# where the rules are the thing that went missing. `chmod 000 requirements.txt` drops every
# `dep:` belief that file carried, so a guard conditioned on `dep:` rules existing would be
# materialized in precisely the repos that no longer look like they have any. `RepoGate._load`
# therefore appends the `state:unresolved` guard belief directly, on the fact that the load
# was degraded — and because it lands in the snapshot before signing, the HALT still
# recomputes from the receipt's own bytes by ordinary exact match.
UNRESOLVED_GUARD_FAMILIES = tuple(UNRESOLVED_GUARDS)


def expand_unresolved_guards(beliefs: list) -> list:
    """Materialize `ban <family>:unresolved` for each guarded family that has rules.

    Same invariant as `expand_sibling_bans`, third application: anything the gate
    reasons from must be in the receipt. The ASSERTER is belief-blind — it announces
    `cmd:unresolved` whenever a command's head hides behind `sh -c`/`eval`/`$VAR`,
    on every repo, always (an announcement no rule matches is inert, exactly like
    `manifest:unresolved` today). What makes uncertainty FATAL is this guard belief,
    added only when the family actually has a rule to protect — so the HALT recomputes
    from the receipt's own bytes by ordinary exact match, and a repo with no `cmd:`
    rules is untouched. An authored belief on the guard entity is never shadowed.
    Idempotent; guards append at the end in family order, so no authored belief's
    position (and no `conflicting_belief_id`) moves."""
    known = {b.entity for b in beliefs}
    out = list(beliefs)
    for family, guarded in UNRESOLVED_GUARDS.items():
        guard_entity = f"{family}:unresolved"
        if guard_entity in known:
            continue
        prefixes = tuple(g + ":" for g in guarded)
        if any(b.halt_eligible and b.entity.startswith(prefixes) for b in beliefs):
            named = "/".join(f"{g}:" for g in guarded)
            out.append(TypedBelief(
                belief_id=f"guard-{guard_entity}",
                entity=guard_entity,
                rule=RULE_EXCLUDES,
                value=f"this repo has {named} rules, so an action whose {family} "
                      f"cannot be determined fails closed rather than walking through",
            ))
            known.add(guard_entity)
    return out


__all__ = [
    "TypedBelief", "ProposedAction", "Conflict", "conflict",
    "belief_to_record", "belief_from_record",
    "MalformedConstraint", "UnverifiableReceipt",
    "validate_beliefs", "normalize_action", "expand_sibling_bans",
    "expand_unresolved_guards", "UNRESOLVED_GUARD_FAMILIES",
    "is_id_safe", "to_id_safe", "sibling_entities",
    "RULE_EQUALS", "RULE_EXCLUDES", "RULE_SATISFIES",
    "SECRET_DIGEST_PREFIX", "wants_redaction", "redact_value", "is_redacted",
    "redact_action_secrets", "redact_belief_secrets", "redact_entity_assignments",
    "normalize_for_reevaluation", "assert_redaction_symmetry",
    "digest_excerpt", "redact_resource",
    "SOURCE_DETERMINISTIC", "SOURCE_NL", "STATUS_ACTIVE", "STATUS_SUPERSEDED",
]
