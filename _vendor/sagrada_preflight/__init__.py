"""sagrada_preflight — the tool-boundary preflight gate.

Given the current typed belief-state + a proposed agent action, decide ALLOW or HALT in
~1ms and emit a signed, chained, offline-verifiable action receipt. A stranger can
recompute the verdict from the receipt with no engine and no network.

The load-bearing core is the deterministic `conflict` predicate (`conflict.py`), run
identically by the producer (`decision.PreflightGate`) and the independent verifier
(`verifier.verify`). Fences: HALT only on typed/deterministic beliefs (NL is advisory);
verification is a pure offline function; "deterministic" is scoped to the verdict +
chain-hash. Receipt format reuses `chain_receipt_core`'s canonical JSON + Ed25519.
"""
# NOTE: do not re-export the bare `conflict` function here — it would shadow the
# `sagrada_preflight.conflict` submodule (callers use `conflict.conflict(...)`).
from .conflict import (
    Conflict,
    ProposedAction,
    TypedBelief,
)
from .decision import PreflightGate, halt_summary
from .receipt import (
    SCHEMA_VERSION,
    generate_keypair,
    receipt_hash,
    verify_signature,
)
from .verifier import VerifyResult, verify

__all__ = [
    "TypedBelief", "ProposedAction", "Conflict",
    "PreflightGate", "halt_summary",
    "verify", "VerifyResult",
    "generate_keypair", "receipt_hash", "verify_signature", "SCHEMA_VERSION",
]
