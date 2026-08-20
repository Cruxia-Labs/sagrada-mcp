"""The receipt chain does not fork under concurrent minting.

`PreflightGate.preflight` reads `_prev_hash`/`_sequence`, mints against them, then advances.
FastMCP dispatches tool calls on a thread pool and Ed25519 signing releases the GIL, so two
concurrent calls on one gate could read the SAME head and both advance — minting two receipts
that claim the same predecessor and sequence number, a fork of a chain whose whole purpose is
to be unforkable. The transaction is now under `self._chain_lock`.

Reproduced (pre-fix) with an aggressive switch interval: 100 receipts collapsed onto 52
sequence numbers, one number claimed 20 times. This test locks that behavior shut.
"""
import sys
import threading

import pytest

from sagrada_preflight.decision import PreflightGate
from sagrada_preflight.conflict import ProposedAction


def _mint_many_concurrently(gate, n_threads=24, per_thread=5):
    seen, lock, barrier = [], threading.Lock(), threading.Barrier(n_threads)
    errors = []

    def hammer(i):
        try:
            barrier.wait()
            for j in range(per_thread):
                r = gate.preflight([], ProposedAction(tool="Write", resource=f"f{i}-{j}.txt", asserts={}))
                with lock:
                    seen.append((r["chain"]["sequence_number"], r["chain"]["prev_receipt_hash"]))
        except Exception as exc:                       # pragma: no cover - surfaced by assert
            with lock:
                errors.append(exc)

    ts = [threading.Thread(target=hammer, args=(i,)) for i in range(n_threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return seen, errors


def test_concurrent_minting_never_forks_the_chain():
    """Under maximum thread contention, every minted receipt has a UNIQUE sequence number
    and a UNIQUE predecessor hash — the definition of an unforked chain."""
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)                        # force the race window open
    try:
        gate = PreflightGate(None)                     # ephemeral key, in-memory chain
        seen, errors = _mint_many_concurrently(gate)
    finally:
        sys.setswitchinterval(old)

    assert not errors, f"minting raised under concurrency: {errors[:3]}"
    seqs = [s for s, _ in seen]
    prevs = [p for _, p in seen]
    assert len(set(seqs)) == len(seqs), (
        f"forked: {len(seqs)} receipts share only {len(set(seqs))} sequence numbers")
    assert len(set(prevs)) == len(prevs), (
        f"forked: {len(seqs)} receipts share only {len(set(prevs))} predecessor hashes")
    # and the sequence is exactly 0..N-1 with no gaps or repeats
    assert sorted(seqs) == list(range(len(seqs)))


def test_sequential_minting_is_a_clean_increment():
    """The lock must not change single-threaded semantics: 0, 1, 2, … as before."""
    gate = PreflightGate(None)
    seqs = [gate.preflight([], ProposedAction(tool="Write", resource=f"f{i}.txt", asserts={}))
            ["chain"]["sequence_number"] for i in range(10)]
    assert seqs == list(range(10))
