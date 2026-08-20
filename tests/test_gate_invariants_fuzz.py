"""The gate's invariants, asserted as PROPERTIES rather than examples.

Seven review rounds found seven parser bypasses — roughly one per round, each by hand, each
fixed by hand. That cadence is sampling, not convergence: it says the next round finds the
next one. This suite is the ratchet. It runs the seed corpus (every shape a round actually
found) plus randomised exploration, and asserts four invariants:

  INV-1  no gate entry point raises anything but `UnverifiableReceipt` — an escaping
         exception reaches the PreToolUse hook's FAIL-OPEN path, so a crafted input becomes
         a permitted action. Highest severity here: a coverage gap under-reports, an escape
         UNGATES.
  INV-2  an input carrying a command word is never reported as nothing (D27's coverage law).
  INV-3  no assert VALUE echoes raw caller bytes (they are signed, returned to the model,
         and appended to the ledger).
  INV-4  producer and bundled verifiers canonicalize identically, or all refuse.

The harness lives at `lab/floor_probes/fuzz_gate_invariants.py` and takes a count; this
wrapper runs a small deterministic slice so it is cheap on every commit. Run the big sweep
by hand before a release:

    PYTHONPATH=. python3 lab/floor_probes/fuzz_gate_invariants.py 50000

Verified to FAIL when a known defect is reintroduced (the round-6 `RecursionError` escape),
which is the only evidence that a passing fuzz means anything.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

# Engine tree keeps it in lab/floor_probes/; the published package vendors it beside the
# tests, so a stranger who clones the public repo can run the same ratchet we do.
_CANDIDATES = (
    Path(__file__).resolve().parents[2] / "lab" / "floor_probes" / "fuzz_gate_invariants.py",
    Path(__file__).resolve().parent / "_fuzz_gate_invariants.py",
)
_HARNESS = next((p for p in _CANDIDATES if p.exists()), _CANDIDATES[0])


def _load():
    if not _HARNESS.exists():                     # public repo ships the tests, not lab/
        pytest.skip("fuzz harness not present in this tree")
    spec = importlib.util.spec_from_file_location("_fuzz_gate_invariants", _HARNESS)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_gate_invariants_hold_on_the_seed_corpus_and_a_random_slice():
    """Seed corpus + 2,000 random shell strings. Any violation prints the exact input."""
    fuzz = _load()
    assert fuzz.run(2000, seed=1) == 0


def test_producer_and_verifiers_agree_on_random_documents():
    """INV-4 alone, at a wider sample: the `_cmp_value` failure mode must not return."""
    fuzz = _load()
    assert fuzz.differential(2000, seed=7) == 0


@pytest.mark.parametrize("seed", [2, 3, 5])
def test_invariants_hold_under_other_seeds(seed):
    """Different random streams — a property that holds only under seed 1 is a coincidence."""
    fuzz = _load()
    assert fuzz.run(800, seed=seed) == 0
