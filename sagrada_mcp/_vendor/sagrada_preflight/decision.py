"""The preflight decision engine — the operator-side "verb" of the tool-boundary gate.

Given the current typed belief-state + a proposed action, decide ALLOW or HALT, and emit
a signed, chained action receipt. The HALT verdict is a deterministic function of the
beliefs + action (the `conflict` predicate); the receipt records the exact pre-state
snapshot + the raw action so an independent verifier can recompute the verdict offline.

This module produces the receipt; it never executes the action. (The agent observes; the
operator disposes.) The MCP gate (Phase 3) wraps a real tool call around `preflight()`.
"""
from __future__ import annotations

import os
import threading
from typing import Optional

from . import conflict as C
from . import operator_key as K
from . import receipt as R


class PreflightGate:
    """Stateful per-session gate: holds the signing key and threads the receipt chain."""

    def __init__(self, private_key=None, *, seed: bytes = b"",
                 operator_version: str = R.OPERATOR_VERSION, key_tier: str = "ephemeral"):
        if private_key is None:
            private_key, _pub = R.generate_keypair()
        self._sk = private_key
        self.key_tier = key_tier
        self.operator_version = operator_version
        self._chain_root = R.chain_root_from_seed(seed)
        self._prev_hash = self._chain_root          # genesis: prev == root
        self._sequence = 0
        # Serializes the read-head → build → sign → advance transaction below. Without it, two
        # concurrent preflight() calls on one gate (FastMCP dispatches tool calls on a thread
        # pool, and Ed25519 signing releases the GIL mid-transaction) read the SAME _prev_hash
        # and _sequence, then both advance — minting two receipts that claim the same
        # predecessor and sequence number: a fork of a chain whose whole purpose is to be
        # unforkable. Reproduced under load in lab/floor_probes/probe_6_chain_fork.py (100
        # receipts collapsed onto 52 sequence numbers). RLock, not Lock: `preflight` is
        # self-contained today but re-entrancy here is free insurance against a future caller
        # that signs within the lock. This closes the IN-PROCESS fork; cross-process chain
        # continuity (each process today starts a fresh chain from genesis) is a separate,
        # unresolved design question — see docs/ops and the receipt-chain persistence note.
        self._chain_lock = threading.RLock()

    @classmethod
    def for_repo(cls, repo_root, *, seed: bytes = b"",
                 operator_version: str = R.OPERATOR_VERSION) -> "PreflightGate":
        """A gate signing with THIS REPO'S persistent operator key (`key_tier: "repo"`).

        The default constructor mints a keypair per process, which makes every receipt say
        "signed by key X" for an X that existed for one run — a signature nobody can pin, and
        therefore a hook chain that proves tamper-evidence and nothing about who produced it.
        This binds the run to a key that lives in the user's repo instead, so a reader can check
        that one operator wrote the whole record.

        The key is created on first use and gitignored in the same breath: a private key that
        reaches a commit has stopped being private, and the moment to prevent that is before it
        exists, not in a docs note nobody reads.

        THE KEY-EXPOSURE STAMP. `ensure_gitignored` returns whether the private key is actually
        safe (git confirms it ignored and NOT already tracked), and this used to DISCARD that
        answer — so a repo whose private key was already committed to history kept signing
        `key_tier: "repo"` receipts as though one trusted operator stood behind them, when in
        fact anyone with read access to the history could sign identical ones. Flagged Critical
        in three review rounds.

        The fix is NOT to refuse to sign. A receipt proves two separable things — WHAT the gate
        decided (the verdict, which every published verifier recomputes from the receipt's own
        bytes, exposed key or not) and WHO decided it (authorship, which a leaked key destroys).
        Refusing to sign would throw away the still-valid verdict to punish a compromised
        authorship claim — the same mistake `manifest:unresolved` was fixed NOT to make: evidence
        beats refusal. So the gate signs, and stamps the loss of authorship onto the receipt's
        face: `key_tier` becomes `repo-exposed` instead of `repo`. `key_tier` is an OPEN string
        in er1.schema.json (declared with `examples`, not `enum`), so a stranger's verifier and
        the frozen er1-verify both carry the new value through unchanged and check the signature
        and verdict exactly as before — the receipt still verifies, it just no longer CLAIMS a
        clean operator. A reader (or `verify_receipt`'s continuity check) sees `repo-exposed` and
        knows to demand rotation before trusting authorship. The remedy is out of band — rotate
        the key, purge it from history, re-pin — and the stamp is what makes the need visible
        instead of silent.
        """
        # A DISTINCT CHAIN ROOT PER RUN, when the caller did not pin one.
        #
        # `chain_root_from_seed(b"")` is a constant, so every gate everywhere started the same
        # chain root — and receipt chains are per-gate-process by ruling, so one
        # `.sagrada/receipts.jsonl` interleaves several chains that were all labelled
        # IDENTICALLY. The `chain_scope` disclosure added alongside that ruling tells a reader to
        # "group by chain_root_hash" to separate them; with a constant root that instruction
        # separates nothing, and two processes' sequence-0 receipts are indistinguishable from a
        # fork of one chain. The disclosure was true about the design and false about the data.
        # A per-run root is what makes it true: chains that are genuinely separate now SAY they
        # are separate, in a signed field, and the grouping instruction works.
        #
        # Only when `seed` is empty. Every deterministic caller pins its own seed
        # (`seed=b"migrate-before"`, `b"payments-lite@7c2f1a3"`, crux's `CHAIN_SEED`, the golden
        # vectors) and must keep producing byte-identical output — pinning a seed is exactly how
        # a caller says "this run is meant to be reproducible", and that stays honoured.
        if not seed:
            seed = os.urandom(32)
        sk, _pub, created = K.load_or_create(repo_root)
        safety = K.ensure_gitignored(repo_root)
        # The exposure signal is `tracked OR in_history`, NOT the broader `safe`.
        # `ensure_gitignored` reports `safe=False` for several unrelated reasons — chiefly "not
        # a git work tree" (`ignored is None`), where there is no version control for the key to
        # have leaked INTO, so the key is not exposed at all; keying the stamp on `safe`
        # mislabelled every non-git working directory as compromised. The two real exposures
        # are: `tracked` — the key is in the current index; and `in_history` — it was committed
        # and later removed from the index but is still a reachable blob in the pack, which
        # `tracked` alone misses (the `git add` then `git rm --cached` path a round-5 reviewer
        # flagged). Either means the private key is readable by anyone who clones, gitignore is
        # powerless over it, and authorship can no longer be trusted — so either downgrades the
        # tier. (A key that is merely committable-but-not-yet-committed is a risk, not a
        # realized exposure, and firing on it would also catch the no-git case.)
        exposed = isinstance(safety, dict) and (
            safety.get("tracked") is True or safety.get("in_history") is True)
        tier = "repo-exposed" if exposed else "repo"
        gate = cls(sk, seed=seed, operator_version=operator_version, key_tier=tier)
        gate.key_created = created
        gate.repo_root = repo_root
        gate.key_safety = safety
        return gate

    @property
    def chain_root(self) -> str:
        return self._chain_root

    @property
    def sequence(self) -> int:
        return self._sequence

    def preflight(self, beliefs: list, action: C.ProposedAction,
                  extra_top_level: Optional[dict] = None) -> dict:
        """Run the gate on a proposed action. Returns a signed action receipt.

        THE ORDER HERE IS THE WHOLE CONTRACT. Everything the verdict will depend on is
        materialized FIRST — the action's values coerced to the strings that will be signed,
        the sibling-vocabulary bans expanded into real beliefs — and only then is the
        snapshot taken and the predicate run. That is what makes the receipt self-contained:
        `conflict()` sees exactly the bytes `beliefs[]` and `action.asserts` will carry, so
        er1-verify's exact-match recompute cannot reach a different verdict.

        Raises `C.UnverifiableReceipt` rather than signing something no verifier can confirm
        (a malformed rule, an unrecognized enum, a non-ASCII identifier). Callers must treat
        that as a refusal — see `sagrada_mcp.server._handle_preflight`, which converts it to
        `allowed: False`; letting it propagate would hit the hook's fail-open and turn a
        broken rule into a permission.
        """
        action = C.normalize_action(action)
        # Secret redaction, BEFORE the snapshot and before conflict() — the same reason
        # everything else here is materialized first. The action's asserts for
        # secret-bearing entities become digests, exactly as their beliefs already are
        # (extractors.from_env_text), so `equals` compares digest to digest and the
        # verdict is identical to what the plaintexts would have produced. Doing this
        # after the snapshot would sign the plaintext; doing it after conflict() would
        # leave the raw value in decision.current / decision.proposed.
        action = C.redact_action_secrets(action, beliefs)
        # ...and the belief side, for EVERY belief, not just the ones extractors built from
        # `.env`. A rule a human wrote in the policy file (`equals env:DEPLOY_TARGET staging`)
        # is signed into receipts exactly like an extracted one, and if only one side were
        # digested the two would stop meeting and a legitimate deploy would HALT. Uniform on
        # both sides is the only arrangement where the verdict is provably unchanged.
        beliefs = C.redact_belief_secrets(beliefs)
        # Both sides are now in one form per entity, or the gate refuses. The two redaction
        # passes share a `satisfies` carve-out, but a belief that arrived ALREADY digested
        # (extractors.from_env_text digests `.env` at read time) can still meet a plaintext
        # assert when the same entity also carries a version rule. `conflict()` compares raw,
        # so that would sign a receipt whose two recorded strings are not the same KIND of
        # value — a HALT nobody can act on. Refuse to mint instead.
        C.assert_redaction_symmetry(beliefs, action)
        beliefs = C.expand_sibling_bans(beliefs)
        beliefs = C.expand_unresolved_guards(beliefs)
        C.validate_beliefs(beliefs)

        belief_records = [C.belief_to_record(b) for b in beliefs]
        pre_root = R.state_root(belief_records)

        try:
            c = C.conflict(beliefs, action)
        except C.MalformedConstraint as exc:
            raise C.UnverifiableReceipt(
                f"a repo rule cannot be evaluated ({exc}); the gate will not sign a verdict "
                f"the published verifier calls malformed — fix the rule") from exc
        if c is not None:
            decision = {
                "verdict": "HALT",
                "reason_code": c.reason_code,
                "conflicting_belief_id": c.belief_id,
                "entity": c.entity,
                "current": c.current,
                "proposed": c.proposed,
            }
            # Additive, and ABSENT unless non-empty: single-conflict receipts (and every
            # golden vector) stay byte-identical. Verifiers ignore unknown decision keys
            # (er1.schema.json `additionalProperties: true`) and their recompute stops at
            # the first conflict, so this is signed context, never part of the claim.
            extras = C.conflicts_after(beliefs, action, c)
            if extras:
                decision["also_conflicting"] = [x.belief_id for x in extras]
            post_root = None                         # HALT: no state transition
        else:
            decision = {
                "verdict": "ALLOW",
                "reason_code": "COHERENT",
                "conflicting_belief_id": None,
                "entity": None,
                "current": None,
                "proposed": None,
            }
            post_root = pre_root                      # checkpoint, not a mutation

        # THE CHAIN TRANSACTION — read head, mint against it, advance — under one lock so
        # concurrent callers cannot read the same _prev_hash/_sequence and fork the chain.
        # unevaluated_constraints() is computed OUTSIDE the lock (it depends only on the
        # inputs, not on chain state) to keep the held section to the read-mint-advance span.
        unevaluated = C.unevaluated_constraints(beliefs, action)
        with self._chain_lock:
            unsigned = R.build_receipt(
                decision=decision,
                beliefs=belief_records,
                action={"tool": action.tool, "asserts": dict(action.asserts), "resource": action.resource},
                pre_state_root=pre_root,
                post_state_root=post_root,
                prev_receipt_hash=self._prev_hash,
                chain_root_hash=self._chain_root,
                sequence_number=self._sequence,
                operator_version=self.operator_version,
                key_tier=self.key_tier,
                unevaluated=unevaluated,
            )
            if extra_top_level:
                # Additive top-level fields (the lock's `policy` block, one-shot
                # `policy_drift`): signed alongside, ignored by every recompute
                # (er1.schema.json additionalProperties: true), and present ONLY when a
                # lock is in force — no-lock receipts stay byte-identical.
                for k, v in extra_top_level.items():
                    unsigned.setdefault(k, v)
            signed = R.sign(unsigned, self._sk)

            # advance the chain
            self._prev_hash = R.receipt_hash(signed)
            self._sequence += 1
            return signed

    @staticmethod
    def is_halt(receipt: dict) -> bool:
        return receipt.get("decision", {}).get("verdict") == "HALT"


def halt_summary(receipt: dict) -> Optional[str]:
    """One-glance human line for the IDE modal, on HALT (content stays local)."""
    d = receipt.get("decision", {})
    if d.get("verdict") != "HALT":
        return None
    return (
        f"HALT [{d.get('reason_code')}]: action sets {d.get('entity')}={d.get('proposed')!r} "
        f"but current belief requires {d.get('current')!r} "
        f"(receipt {receipt.get('receipt_id','')[:8]}, {R.receipt_hash(receipt)[:14]}…)"
    )


__all__ = ["PreflightGate", "halt_summary"]
