# AGENTS.md

Conventions for working in **sagrada-mcp** — for the AI agents (and humans) who develop it.
This file is itself a structured rule set, so our own published linter scans it on every push:
we run the determinism we sell. See [`.github/workflows/dogfood.yml`](.github/workflows/dogfood.yml).

## Rules

- runtime: Python 3.10+
- dependencies: `mcp>=1.0.0,<2.0.0`, `sagrada-engine`, `cryptography` — the upper bound on `mcp` is load-bearing, not caution
- vendoring: `sagrada_mcp/_vendor/` holds copies of not-yet-published packages; the server imports the real package first and falls back to the copy
- vendor-edits: never patch a vendored file in place — change it upstream and re-vendor, or the copy silently forks
- testing: the suite runs against whichever copy the server bound, never a different one (`tests/conftest.py`)
- determinism: the preflight gate is deterministic and engine-free — refusal never depends on the compiled wheel
- receipts: every gate verdict emits an ER1 receipt that recomputes offline with `uvx er1-verify`
- scope: coherence, not correctness — a receipt certifies that a verdict follows from the recorded inputs, never that an input is true
- recognition: the gate maps actions by a finite vocabulary; an unrecognised action is not mapped, and an unmapped action is ALLOWed
- format-naming: ER1 is an "open format", not a "standard" — that word is earned only when a second party recomputes the vectors
- attribution: commits are authored as Mars Ausili <mars@cruxia.ai>
- licensing: code is Apache-2.0

## What the linter anchors on

- `key: value` — a structured rule (like every line above)
- `- term — definition` — a bullet with an em-dash
- A **bold label** at the start of a line

Free prose with no structured shape is never guessed at — that is the deterministic floor, by design.
