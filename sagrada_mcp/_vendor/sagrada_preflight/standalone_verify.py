#!/usr/bin/env python3
"""Standalone offline verifier for Sagrada action receipts — ONE self-contained file.

Drop this on any machine that never touched the Sagrada codebase. It has NO sagrada and
NO chain_receipt imports — only the Python stdlib plus `cryptography` (for Ed25519). It
recomputes the verdict from the receipt's own recorded snapshot, checks the signature, the
action binding, and the state-root, and prints VERIFIED or FAILED. Tamper a single byte
and it fails.

    $ pip install cryptography
    $ python standalone_verify.py receipt.json

This file vendors the canonical-JSON serializer and the conflict predicate verbatim from
the open spec, so it is byte-identical to the producer. (A test cross-checks it against the
in-repo verifier to guard against drift; the future Rust→WASM verifier mirrors this file.)

What it certifies: the verdict correctly follows from the recorded, signed pre-state — NOT
the empirical truth of the beliefs ("garbage in, certified garbage out"). receipt_id /
created_at are signed metadata, excluded from the verdict recomputation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import sys
from typing import Any, Optional

# ── vendored canonical JSON (RFC 8785–compatible; mirrors chain_receipt_core/canonical.py) ──

def _utf16_key(s: str):
    out = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            out.append(cp)
        else:
            cp -= 0x10000
            out.append(0xD800 + (cp >> 10))
            out.append(0xDC00 + (cp & 0x3FF))
    return tuple(out)


def _escape(s: str) -> str:
    # NO normalization. The producer's canonical form (CANON_VERSION 2) serializes strings
    # VERBATIM — v1's trim+NFC bound the hash to the running process's Unicode tables and
    # was removed for exactly that reason. This verifier kept normalizing, so for any
    # receipt containing non-NFC text it canonicalized different bytes than the producer
    # signed: a legitimate receipt FAILS here, and two strings differing only by
    # normalization hash alike, which makes that class of tampering invisible.
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif cp < 0x7F:
            out.append(ch)
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            v = cp - 0x10000
            out.append(f"\\u{0xD800 + (v >> 10):04x}\\u{0xDC00 + (v & 0x3FF):04x}")
    out.append('"')
    return "".join(out)


_MAX_SAFE_INT = 2 ** 53 - 1


def _number(n) -> str:
    # Integers only, aligned to the PUBLISHED er1_verify._number and to the producer's
    # chain_receipt_core canonicaliser. This copy used to emit non-integer floats via a
    # repr-to-ECMAScript normaliser — the same buggy one the producer carried — so it
    # AGREED with the producer and DISAGREED with the frozen spec verifier on `1e20`,
    # `1e16`, `1.5e300`: a second verifier that ratifies bytes the real spec rejects is
    # worse than no second verifier. A number that is not an exactly-representable integer
    # is refused, so this verifier recomputes the same verdict er1_verify does on every
    # receipt the producer can now mint.
    if isinstance(n, bool):
        return "true" if n else "false"
    if isinstance(n, int):
        if abs(n) > _MAX_SAFE_INT:
            raise ValueError("integer outside the exactly-representable range")
        return str(n)
    if isinstance(n, float):
        if n.is_integer() and abs(n) <= _MAX_SAFE_INT:
            return str(int(n))
        raise ValueError("non-integral number is not canonicalizable (integers only)")
    raise TypeError(f"cannot canonicalize number of type {type(n)}")


def _canon(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return _number(v)
    if isinstance(v, str):
        return _escape(v)
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=_utf16_key)
        return "{" + ",".join(_escape(k) + ":" + _canon(v[k]) for k in keys) + "}"
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_canon(x) for x in v) + "]"
    raise TypeError(f"cannot canonicalize {type(v)}")


def canonical_json(v: Any) -> bytes:
    return _canon(v).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ── vendored conflict predicate — the spec's (er1-verify 1.0.1), mirrors conflict.py ──
#
# This copy had DRIFTED: it still coerced unparseable versions to (0,) after the producer
# and the published verifier moved to the strict parse, so it refused the producer's own
# honest unpinned-install receipts. Its cross-check test stayed green because the golden
# vectors only exercised clean pinned versions — a green suite is not evidence a guard
# guards. It is now the same predicate as conflict.py and er1-spec, held there by
# tests/test_spec_alignment.py.

MAX_SAFE_INT = 2 ** 53 - 1


def _parse_ver(s):
    """Strict dotted-numeric parse; None when the string is not a version. No strip()."""
    text = s if isinstance(s, str) else str(s)
    if not text:
        return None
    out = []
    for part in text.split("."):
        if not part or not all("0" <= ch <= "9" for ch in part):
            return None
        val = int(part)
        if val > MAX_SAFE_INT:
            return None
        out.append(val)
    return tuple(out)


def _lex_sp(s):
    i, j = 0, len(s)
    while i < j and s[i] == " ":
        i += 1
    while j > i and s[j - 1] == " ":
        j -= 1
    return s[i:j]


_OPS = (">=", "<=", "==", "!=", "~=", ">", "<", "=")


class _MalformedRule(ValueError):
    """The rule itself cannot be evaluated — the receipt is unverifiable, fail closed."""


def _constraint_target(constraint):
    c = constraint if isinstance(constraint, str) else str(constraint)
    for op in _OPS:
        if c.startswith(op):
            target = _parse_ver(_lex_sp(c[len(op):]))
            if target is None:
                raise _MalformedRule(
                    f"cannot evaluate {op} against {c!r}: the constraint is not a version")
            if op == "~=" and len(target) < 2:
                raise _MalformedRule("~= needs at least two version components")
            return op, target
    return None, _parse_ver(c)


def _unevaluable(proposed, constraint):
    # OPERATOR-FORM ONLY: the bare pin is the strict must-pin spelling, never a declarable
    # gap (see conflict.py / er1-spec for the full note and the reviewer counterexample).
    try:
        op, _target = _constraint_target(constraint)
    except _MalformedRule:
        return False
    if op is None:
        return False
    return _parse_ver(proposed) is None


def _ver_cmp(a, b):
    pa, pb = a, b
    n = max(len(pa), len(pb))
    pa += (0,) * (n - len(pa))
    pb += (0,) * (n - len(pb))
    return (pa > pb) - (pa < pb)


def _compatible(proposed, constraint):
    if _ver_cmp(proposed, constraint) < 0:
        return False
    prefix = constraint[:-1]
    pv = proposed + (0,) * (len(prefix) - len(proposed))
    return pv[:len(prefix)] == prefix


def _satisfies(proposed, constraint):
    op, target = _constraint_target(constraint)
    proposed_v = _parse_ver(proposed)
    if op is None:
        # Bare pin — strict, exactly as er1-verify 1.0.0: version equality, else exact
        # string equality. An unpinned action VIOLATES a bare pin; it is not a gap.
        if target is None or proposed_v is None:
            return str(proposed) == (constraint if isinstance(constraint, str) else str(constraint))
        return _ver_cmp(proposed_v, target) == 0
    if proposed_v is None:
        return True     # declared-unevaluable; _check_unevaluated enforces the declaration
    if op == "~=":
        return _compatible(proposed_v, target)
    cmp = _ver_cmp(proposed_v, target)
    return {">=": cmp >= 0, ">": cmp > 0, "<=": cmp <= 0, "<": cmp < 0,
            "==": cmp == 0, "=": cmp == 0, "!=": cmp != 0}[op]


def _recompute_unevaluated(beliefs, asserts):
    out = set()
    for b in beliefs:
        if b.get("status", "active") != "active" or b.get("source_kind") != "deterministic":
            continue
        if b.get("rule") == "satisfies" and b.get("entity") in asserts:
            if _unevaluable(str(asserts[b["entity"]]), b["value"]):
                out.add((b["entity"], b["value"]))
    return out


def _check_unevaluated(beliefs, asserts, coverage, recomputed_verdict):
    """coverage.unevaluated_constraints must recompute (er1-verify 1.0.1 semantics): an
    undeclared gap is refused on ALLOW only (on HALT nothing can be laundered through a
    refusal, and 1.0.0 verified HALT receipts with trailing undeclared gaps); a phantom
    declaration is refused under both verdicts. Returns (recomputed_set, error_or_None)."""
    recomputed = _recompute_unevaluated(beliefs, asserts)
    declared = set()
    if isinstance(coverage, dict):
        for entry in coverage.get("unevaluated_constraints") or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("entity"), str) \
                    or not isinstance(entry.get("constraint"), str):
                return recomputed, "coverage.unevaluated_constraints entry is malformed"
            declared.add((entry["entity"], entry["constraint"]))
    if recomputed_verdict == "ALLOW":
        undeclared = sorted(recomputed - declared)
        if undeclared:
            ent, val = undeclared[0]
            return recomputed, (f"constraint {val!r} on {ent!r} is not evaluable and the receipt "
                                f"does not declare it in coverage.unevaluated_constraints")
    phantom = sorted(declared - recomputed)
    if phantom:
        ent, val = phantom[0]
        return recomputed, (f"coverage.unevaluated_constraints declares {val!r} on {ent!r} "
                            f"but recomputation finds no such gap")
    return recomputed, None


_STATUSES = {"active", "superseded"}
_SOURCE_KINDS = {"deterministic", "nl_extracted"}
_BELIEF_CLASSES = {"CERTIFIED", "BEST_EFFORT"}
# The binding, not two independent enums: a belief's class is a FUNCTION of where it came
# from (SCOPE_OF_CERTIFICATION.md states the pair as definitional). Mirrors er1_verify.py —
# a mapping rather than two `if`s so a new source_kind without a decided class is a KeyError,
# never a silently unchecked combination.
_BELIEF_CLASS_OF_SOURCE = {"deterministic": "CERTIFIED", "nl_extracted": "BEST_EFFORT"}


def _q(v):
    """JSON rendering of a value inside an error message — the strings below are the SPEC's
    strings (er1_verify.py emits them byte-identically) and must not drift per-language."""
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _check_belief_labels(beliefs):
    """The spec's per-belief label checks, mirrored: status and source_kind must be known,
    and belief_class must MATCH source_kind. Until 2026-08-09 this file skipped these and
    accepted {source_kind: nl_extracted, belief_class: CERTIFIED} — a prose-extracted belief
    wearing the word CERTIFIED — while all three er1-spec homes refused it: two conformant
    verifiers disagreeing on the same signed bytes. Returns the first error, or None."""
    for i, b in enumerate(beliefs):
        if not isinstance(b, dict):
            return f"beliefs[{i}] is not an object"
        status = b.get("status")
        if not (isinstance(status, str) and status in _STATUSES):
            return f"beliefs[{i}].status {_q(status)} is not a known status"
        source_kind = b.get("source_kind")
        if not (isinstance(source_kind, str) and source_kind in _SOURCE_KINDS):
            return f"beliefs[{i}].source_kind {_q(source_kind)} is not a known source_kind"
        belief_class = b.get("belief_class")
        if not (isinstance(belief_class, str) and belief_class in _BELIEF_CLASSES):
            return f"beliefs[{i}].belief_class {_q(belief_class)} is not a known belief_class"
        if _BELIEF_CLASS_OF_SOURCE[source_kind] != belief_class:
            return (f"beliefs[{i}].belief_class {_q(belief_class)} contradicts source_kind "
                    f"{_q(source_kind)} — {_q(source_kind)} beliefs are "
                    f"{_BELIEF_CLASS_OF_SOURCE[source_kind]}")
    return None


def _conflict(beliefs, asserts):
    """Return (belief_id, reason_code) of the first conflict, or None."""
    for b in beliefs:
        if b.get("status", "active") != "active" or b.get("source_kind") != "deterministic":
            continue
        ent, rule, val = b["entity"], b["rule"], b["value"]
        if rule == "excludes":
            if ent in asserts:
                return b["belief_id"], "BANNED_ENTITY"
        elif ent in asserts:
            proposed = str(asserts[ent])
            if rule == "equals" and proposed != val:
                return b["belief_id"], "SUPERSEDED_VALUE"
            if rule == "satisfies" and not _satisfies(proposed, val):
                return b["belief_id"], "CONSTRAINT_VIOLATION"
    return None


# ── verification ──

def _body(receipt: dict) -> dict:
    b = dict(receipt)
    b["signature"] = None
    return b


def receipt_hash(receipt: dict) -> str:
    return _sha256_hex(canonical_json(_body(receipt)))


def verify_signature(receipt: dict) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    sb = receipt.get("signature")
    if not sb or sb.get("algorithm") != "ed25519":
        return False

    def _d(s, length):
        """Canonical unpadded base64url of an exact length, or ValueError.

        Mirrors receipt._b64url_decode_exact. Without it this verifier accepted padded and
        standard-alphabet spellings of the same signature, so receipt TEXT could be
        rewritten while verification still passed — the guarantee is that a single changed
        byte fails, and three spellings verifying identically is not that."""
        if not isinstance(s, str):
            raise ValueError("expected a base64url string")
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        if len(raw) != length:
            raise ValueError(f"expected {length} bytes, got {len(raw)}")
        if base64.urlsafe_b64encode(raw).decode().rstrip("=") != s:
            raise ValueError("non-canonical base64url encoding")
        return raw

    try:
        digest = hashlib.sha256(canonical_json(_body(receipt))).digest()
        Ed25519PublicKey.from_public_bytes(_d(sb["public_key"], 32)).verify(
            _d(sb["signature"], 64), digest)
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


def verify(receipt: dict) -> dict:
    """VERIFIED or FAILED — never a traceback.

    This file's own docstring advertises "drop this on any machine that never touched the
    Sagrada codebase", and `verifier.py` states the rule outright at its `_check` helper: a
    verifier that runs on receipts strangers produce must turn EVERY adversarial input into
    a FAILED verdict. Only `_MalformedRule` was caught here, so 4 of 10 hostile probes
    crashed instead — a JSON array where an object was expected, `action` as a string,
    `decision` as null (all `AttributeError` on `receipt.get`), and a belief value of
    `Infinity`, which `json.loads` accepts from a file by default and `canonical_json`
    refuses (`ValueError: non-finite number`). The exit code was still 1, so a CI wrapper
    failed closed — but a human reading a traceback cannot tell "the receipt is bad" from
    "my machine is bad", and that distinction is the entire reason this file exists.

    er1-verify returns a `malformed receipt: …` line on the same inputs; so does
    `verifier.py`. This now does too, in the same shape."""
    try:
        return _verify(receipt)
    except Exception as exc:            # noqa: BLE001 — failure to compute IS a failure
        # Deliberately last, not instead of the explicit shape checks below: a specific
        # error message is more use to whoever holds the receipt. This is the floor under
        # them, for the input nobody thought of.
        return {"ok": False, "recomputed_verdict": None, "checks": {},
                "errors": [f"malformed receipt: could not verify "
                           f"({type(exc).__name__}: {exc})"]}


def _shape_error(receipt) -> Optional[str]:
    """The structural preconditions this verifier indexes into, checked before it does.

    Mirrors what `er1_verify.validate_receipt` checks before `_conflict` runs. Without it
    `_conflict` did `b["entity"], b["rule"], b["value"]` by direct index and `asserts[ent]`
    by direct subscript, so a belief missing a field or an `action.asserts` that is an array
    reached the predicate and raised out of the function."""
    if not isinstance(receipt, dict):
        return "receipt is not a JSON object"
    action = receipt.get("action")
    if not isinstance(action, dict):
        return "action must be an object"
    if not isinstance(action.get("asserts", {}), dict):
        return "action.asserts must be an object"
    for key, value in (action.get("asserts") or {}).items():
        if not isinstance(key, str):
            return "action.asserts keys must be strings"
        if isinstance(value, float) and value != value or value in (float("inf"), float("-inf")):
            return "action.asserts values must be finite"
    if not isinstance(receipt.get("decision", {}), dict):
        return "decision must be an object"
    beliefs = receipt.get("beliefs", [])
    if not isinstance(beliefs, list):
        return "beliefs must be an array"
    for i, b in enumerate(beliefs):
        if not isinstance(b, dict):
            return f"beliefs[{i}] must be an object"
        for fld in ("belief_id", "entity", "rule", "value"):
            v = b.get(fld)
            if not isinstance(v, str):
                return f"beliefs[{i}].{fld} must be a string, got {type(v).__name__}"
    return None


def _verify(receipt: dict) -> dict:
    errs = []
    checks = {}

    shape_err = _shape_error(receipt)
    if shape_err is not None:
        return {"ok": False, "recomputed_verdict": None, "checks": {},
                "errors": [f"malformed receipt: {shape_err}"]}

    checks["signature"] = verify_signature(receipt)
    if not checks["signature"]:
        errs.append("signature: invalid or missing")

    action = receipt.get("action", {})
    expect = _sha256_hex(canonical_json(
        {"tool": action.get("tool", ""), "asserts": action.get("asserts", {}),
         "resource": action.get("resource", "")}))
    checks["binding"] = receipt.get("action_binding", {}).get("args_hash") == expect
    if not checks["binding"]:
        errs.append("action_binding: args_hash mismatch")

    beliefs = receipt.get("beliefs", [])
    checks["state_root"] = receipt.get("pre_state_root") == _sha256_hex(canonical_json(beliefs))
    if not checks["state_root"]:
        errs.append("pre_state_root mismatch")

    label_err = _check_belief_labels(beliefs)
    if label_err is not None:
        errs.append(f"malformed receipt: {label_err}")
        return {"ok": False, "recomputed_verdict": None, "checks": checks, "errors": errs}

    try:
        c = _conflict(beliefs, action.get("asserts", {}))
    except _MalformedRule as exc:
        errs.append(f"malformed receipt: {exc}")
        return {"ok": False, "recomputed_verdict": None, "checks": checks, "errors": errs}
    recomputed = "HALT" if c is not None else "ALLOW"

    # After the verdict recomputes (the undeclared-gap rule needs it) — er1-verify 1.0.1
    # semantics, mirrored here.
    unevaluated, cov_err = _check_unevaluated(beliefs, action.get("asserts", {}),
                                              receipt.get("coverage"), recomputed)
    if cov_err is not None:
        errs.append(f"malformed receipt: {cov_err}")
        return {"ok": False, "recomputed_verdict": None, "checks": checks, "errors": errs}
    recorded = receipt.get("decision", {})
    checks["verdict"] = recomputed == recorded.get("verdict")
    if not checks["verdict"]:
        errs.append(f"verdict: recomputed {recomputed} vs recorded {recorded.get('verdict')!r}")
    if c is not None and recorded.get("conflicting_belief_id") != c[0]:
        errs.append("verdict: conflicting_belief_id mismatch")

    out = {"ok": not errs, "recomputed_verdict": recomputed, "checks": checks, "errors": errs}
    if unevaluated:
        # A verdict with a declared gap must not read identically to one without.
        out["unevaluated_constraints"] = [
            {"entity": e, "constraint": v} for e, v in sorted(unevaluated)]
    return out


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python standalone_verify.py <receipt.json> [...]", file=sys.stderr)
        return 2
    all_ok = True
    for path in argv:
        receipt = json.load(open(path, encoding="utf-8"))
        res = verify(receipt)
        d = receipt.get("decision", {})
        status = "VERIFIED ✓" if res["ok"] else "FAILED ✗"
        print(f"{status}  {path}  verdict={d.get('verdict')} "
              f"(recomputed {res['recomputed_verdict']})  hash={receipt_hash(receipt)[:18]}…")
        for e in res["errors"]:
            print(f"    ! {e}")
        all_ok = all_ok and res["ok"]
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
