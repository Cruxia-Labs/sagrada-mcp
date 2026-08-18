"""The independent offline verifier for action receipts.

A stranger runs this on a receipt **with no network and no engine** and gets back the same
verdict the producer recorded — or a mismatch if a single byte was tampered. It depends
only on the open-format library (`conflict`, `receipt`) + stdlib + `cryptography`; it never
imports the Sagrada engine. (The fully third-party verifier — a tiny Rust→WASM crate — is
Phase 0 of the build; this is the Python reference verifier.)

What it certifies (the scope of the claim — see the Scope-of-Certification doc):
  1. SIGNATURE — the canonical body is Ed25519-signed (tamper-evident; any byte → mismatch).
  2. BINDING — the receipt is bound to the exact action (`args_hash`).
  3. STATE-ROOT — the recorded `pre_state_root` matches the recorded belief snapshot.
  4. VERDICT — re-running the deterministic conflict predicate over the recorded beliefs +
     action reproduces the recorded ALLOW/HALT decision (and the same conflicting belief).
  5. CHAIN — (optional) the receipt links the prior receipt (hash, root, sequence, emitter).

It does NOT certify the empirical truth of the beliefs ("garbage in, certified garbage
out") — only that the verdict correctly follows from the recorded, signed pre-state.
`receipt_id` / `created_at` are signed metadata, excluded from the verdict recomputation.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import List, Optional

from . import conflict as C
from . import receipt as R
from . import standalone_verify as SV


@dataclass
class VerifyResult:
    ok: bool
    recomputed_verdict: Optional[str] = None
    errors: List[str] = field(default_factory=list)
    checks: dict = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.ok


def verify(receipt: dict, *, prev_receipt: Optional[dict] = None,
           trusted_key: Optional[str] = None) -> VerifyResult:
    """Verify a receipt. Scope of the claim:

    Without `trusted_key`, this proves INTERNAL CONSISTENCY and TAMPER-EVIDENCE — the receipt
    is signed by the key it names and every recorded field recomputes — but NOT authenticity:
    an adversary can mint a fresh keypair and sign a forged ALLOW, and it verifies, because
    nothing here says the key belongs to a trusted operator. To prove a receipt came from a
    specific gate, pass `trusted_key` (the b64url public key you pinned out of band); the
    receipt's signing key must then equal it, or verification fails. This mirrors er1-verify's
    `--pubkey`. (A persistent per-repo operator key that makes pinning practical is a pending
    design decision; until then, authenticity is opt-in via a key the caller supplies.)
    """
    errs: List[str] = []
    checks: dict = {}

    # A verifier that runs on receipts strangers produce must turn EVERY adversarial input
    # into a FAILED verdict, never a traceback: a non-finite number or a non-string object
    # key reaches canonical_json in steps 1-3, and an unguarded raise there is a crash, not a
    # verdict. Each externally-fed check is wrapped: a thrown exception becomes check=False
    # plus a "could not verify" error; a clean False becomes the check's own mismatch message.
    # (Same class as the ER1 verifier's "crashes become FAILED".)
    def _check(name: str, fn, mismatch_msg: str) -> None:
        try:
            ok = bool(fn())
        except Exception as e:  # noqa: BLE001 — failure to compute IS a verification failure
            checks[name] = False
            errs.append(f"{name}: could not verify ({type(e).__name__}: {e})")
            return
        checks[name] = ok
        if not ok:
            errs.append(mismatch_msg)

    if not isinstance(receipt, dict):
        return VerifyResult(ok=False, errors=["receipt: not a JSON object"], checks={})

    # 0. schema
    if receipt.get("schema_version") != R.SCHEMA_VERSION:
        errs.append(f"schema_version: unknown ({receipt.get('schema_version')!r})")

    # 1. signature (tamper-evident: any byte change to the canonical body fails here)
    _check("signature", lambda: R.verify_signature(receipt), "signature: invalid or missing")

    # 1b. authenticity (opt-in): the signing key must be the one the caller pinned. Without this
    # the signature only proves the receipt is self-consistent under WHATEVER key it carries —
    # a forged ALLOW signed by a fresh key passes step 1. This is the check that turns
    # "internally consistent" into "came from the operator I trust".
    if trusted_key is not None:
        signer = (receipt.get("signature") or {}).get("public_key")
        checks["trusted_key"] = (signer == trusted_key)
        if not checks["trusted_key"]:
            errs.append(f"trusted_key: signed by {signer!r}, not the pinned key")

    # 2. action binding
    action = receipt.get("action") or {}
    _check("binding",
           lambda: (receipt.get("action_binding") or {}).get("args_hash")
           == R.args_hash(action.get("tool", ""), action.get("asserts", {}), action.get("resource", "")),
           "action_binding: args_hash does not match the recorded action")

    # 3. state-root over the recorded belief snapshot
    belief_records = receipt.get("beliefs") or []
    _check("state_root",
           lambda: receipt.get("pre_state_root") == R.state_root(belief_records),
           "pre_state_root: does not match the recorded belief snapshot")

    # 4. VERDICT recomputation (the heart of "recompute the same verdict offline")
    recomputed_verdict = None
    try:
        beliefs = [C.belief_from_record(r) for r in belief_records]
        act = C.ProposedAction(
            tool=action.get("tool", ""),
            asserts=action.get("asserts", {}),
            resource=action.get("resource", ""),
        )
        recomputed = C.conflict(beliefs, act)
        recomputed_verdict = "HALT" if recomputed is not None else "ALLOW"
        recorded = receipt.get("decision", {})
        checks["verdict"] = (recomputed_verdict == recorded.get("verdict"))
        if not checks["verdict"]:
            errs.append(
                f"verdict: recomputed {recomputed_verdict} but receipt records "
                f"{recorded.get('verdict')!r}"
            )
        if recomputed is not None and recorded.get("conflicting_belief_id") != recomputed.belief_id:
            errs.append("verdict: conflicting_belief_id does not match the recomputed conflict")

        # 4b. THE DECLARATION RULE (er1-verify 1.0.1 semantics). This verifier checked the
        # verdict and stopped, while SCOPE_OF_CERTIFICATION and the published verifier both
        # say a declared coverage gap is recomputed and enforced — so `verify_receipt`, the
        # tool a user reaches for first, reported a clean pass on a receipt the published
        # verifier would refuse. "Checked and passed" and "could not check" rendered
        # identically, in the verifier whose job is to tell them apart.
        #
        # Delegated to standalone_verify rather than reimplemented: a second copy of this
        # predicate is how the producer and the spec drifted into disagreeing on 131 of 208
        # cells once already. One implementation, called from both.
        checks["coverage"] = True
        _, cov_err = SV._check_unevaluated(
            belief_records, action.get("asserts", {}) or {},
            receipt.get("coverage"), recomputed_verdict)
        if cov_err:
            checks["coverage"] = False
            errs.append(f"coverage: {cov_err}")
        # post_state_root consistency: ALLOW leaves the state at pre_state_root; HALT applies
        # nothing, so it carries no post-state. A drift here means the producer disagrees with
        # itself about what the action did.
        post = receipt.get("post_state_root")
        if recomputed_verdict == "ALLOW":
            checks["post_state_root"] = (post == receipt.get("pre_state_root"))
            if not checks["post_state_root"]:
                errs.append("post_state_root: must equal pre_state_root on ALLOW")
        else:
            checks["post_state_root"] = (post is None)
            if not checks["post_state_root"]:
                errs.append("post_state_root: must be null on HALT")
    except Exception as e:  # malformed snapshot
        checks["verdict"] = False
        errs.append(f"verdict: could not recompute ({type(e).__name__}: {e})")

    # 5. chain (optional)
    if prev_receipt is not None:
        ch, pch = receipt.get("chain", {}), prev_receipt.get("chain", {})
        if ch.get("prev_receipt_hash") != R.receipt_hash(prev_receipt):
            errs.append("chain: prev_receipt_hash does not match hash(prev_receipt)")
        if ch.get("chain_root_hash") != pch.get("chain_root_hash"):
            errs.append("chain: chain_root_hash diverges from prev_receipt")
        if ch.get("sequence_number") != pch.get("sequence_number", -1) + 1:
            errs.append("chain: sequence_number not strictly incremented")
        if (receipt.get("signature") or {}).get("public_key") != (prev_receipt.get("signature") or {}).get("public_key"):
            errs.append("chain: emitter public_key changed across the chain")
        checks["chain"] = not any(e.startswith("chain:") for e in errs)

    return VerifyResult(ok=not errs, recomputed_verdict=recomputed_verdict, errors=errs, checks=checks)


def _fmt(receipt: dict, res: VerifyResult) -> str:
    d = receipt.get("decision", {})
    lines = [
        "VERIFIED ✓" if res.ok else "FAILED ✗",
        f"  schema       : {receipt.get('schema_version')}",
        f"  receipt_id   : {receipt.get('receipt_id')}",
        f"  verdict      : {d.get('verdict')}  (recomputed: {res.recomputed_verdict})",
    ]
    if d.get("verdict") == "HALT":
        lines.append(f"  reason       : {d.get('reason_code')}  {d.get('entity')}: "
                     f"current={d.get('current')!r} proposed={d.get('proposed')!r}")
    lines += [
        f"  signature    : {'OK' if res.checks.get('signature') else 'INVALID'}",
        f"  binding      : {'OK' if res.checks.get('binding') else 'MISMATCH'}",
        f"  state_root   : {'OK' if res.checks.get('state_root') else 'MISMATCH'}",
        f"  verdict_match: {'OK' if res.checks.get('verdict') else 'MISMATCH'}",
        f"  receipt_hash : {R.receipt_hash(receipt)}",
    ]
    for e in res.errors:
        lines.append(f"  ! {e}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python -m sagrada_preflight.verifier <receipt.json>", file=sys.stderr)
        return 2
    with open(argv[0], "r", encoding="utf-8") as f:
        receipt = json.load(f)
    res = verify(receipt)
    print(_fmt(receipt, res))
    return 0 if res.ok else 1


__all__ = ["verify", "VerifyResult", "main"]

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
