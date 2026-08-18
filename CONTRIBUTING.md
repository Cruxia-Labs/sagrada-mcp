# Contributing

Thanks for looking at the mount — the piece that puts a gate in front of an agent's tool calls.

## What is most useful

- **Report a HALT that should have been an ALLOW, or the reverse.** Recognition is a finite
  vocabulary (see the README's note on it). A tool call whose form the gate does not recognise is
  not mapped, and an unmapped action is ALLOWed. Real examples of forms we miss are the most
  valuable thing you can send: paste the tool call and the belief you expected it to hit.
- **Break a receipt.** Every gate verdict emits an ER1 receipt that should recompute offline with
  `uvx er1-verify` and fail on a single flipped byte. If you find a receipt that verifies when it
  should not, that is a security report — see below.
- **Write an independent verifier.** ER1 is an open format, and it earns the word *standard* only
  when a party other than us recomputes the same verdicts. A verifier in another language that
  reproduces the golden vectors byte-for-byte is the highest-value contribution to this whole
  stack.

## About `sagrada_mcp/_vendor/`

Those files are copies of packages that are not yet published, maintained in a private upstream
repo. **Please do not send patches that edit them in place** — a patched copy silently forks from
its source and the next re-vendor overwrites your fix. Open an issue describing the change
instead, and we will make it upstream and re-vendor. `sagrada_mcp/_vendor/README.md` documents
each copy's provenance and the plan for deleting the directory once its contents ship as real
packages.

## Running the tests

```bash
pip install -e ".[dev]"
pytest -q
```

The suite runs against whichever copy of the internal packages the server actually imported — the
real one in a checkout that has it, the vendored one otherwise. `tests/conftest.py` does that
binding and prints which it chose in the pytest header; `tests/test_vendor_binding.py` fails if
the suite and the server ever end up holding different copies.

## Security

If you find a way to make the gate ALLOW something it should HALT, or to make a tampered receipt
verify, please report it privately first: mars@cruxia.ai.

## Principles we hold

- **Coherence, not correctness.** A receipt proves a check was performed and what it concluded. It
  does not vouch for the beliefs it checked against.
- **Checked and could-not-check must never render identically.** A gap in coverage is declared in
  the receipt and recomputed by the verifier.
- **Deterministic gates only.** The refusal path does not depend on a model, a network call, or
  the compiled engine.
