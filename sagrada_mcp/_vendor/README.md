# _vendor — vendored dependencies

`sagrada-mcp` must install into a clean venv with `pip install sagrada-mcp`
and zero sibling-checkout requirements. Its two dependencies are not yet on
PyPI, so the exact modules the server needs are vendored here. The server
**always tries the real packages first** and only falls back to these copies:

```python
try:
    from sagrada_tracker.tracker import ReasoningTracker   # real package wins
except ImportError:
    from sagrada_mcp._vendor.sagrada_tracker.tracker import ReasoningTracker
```

A repo checkout (or a future `pip install sagrada-tracker`) therefore behaves
exactly as before; this directory is dead code in that case.

## Where these come from

The sources below live in a private repository, so you cannot clone them and
diff for yourself. What you *can* check is that these copies behave: they are
covered by this repo's test suite, which runs against exactly the copy the
server imports (see `tests/conftest.py`). We would rather say that plainly
than imply a provenance you have no way to verify.

## Contents and sources

| Vendored file | Source (path in the private upstream repo) | Changes vs source |
|---|---|---|
| `sagrada_tracker/*.py` | `sagrada_tracker/*.py` | intra-package imports rewritten to relative (`from sagrada_tracker.X` → `from .X`); nothing else |
| `sagrada_tracker/persistence/*.py` | `sagrada_tracker/persistence/*.py` | same relative-import rewrite |
| `ask_grammar.py` | `scripts/ert/ask_grammar.py` | `from scripts.ert import crux` → `from . import crux`; raw-corpus-dir path raises a helpful `AskError` when the distill kit is absent |
| `crux.py` | `scripts/ert/crux.py` | verbatim |
| `sagrada_preflight/{conflict,extractors,decision,receipt,verifier,gate}.py` + `spec/golden_vectors.json` | `sagrada_preflight/` | intra-package imports → relative; `receipt.py`'s `chain_receipt_core` import → real-first with vendored fallback. Regenerate with `python sagrada_mcp/_vendor/revendor_preflight.py` |
| `chain_receipt_core/canonical.py` | `chain-receipt-core/python/chain_receipt_core/canonical.py` | verbatim (the post-NFC-removal canon — see the 2026-08-05 correction in its docstring); minimal `__init__.py` exporting `canonical_json` only |

Deliberately **not** vendored:

- **`sagrada` (PyKnowledgeState)** — the compiled Rust engine (PyO3). It cannot
  be vendored as Python source. Without it the 12 tracker tools return a clear
  JSON error naming the missing piece; they never traceback. The vendored
  tracker imports it lazily and works fully once the engine is installed.
- **`sagrada_classify`** — the ML battery (torch/transformers). Imported
  lazily; without it classification falls back to the engine's deterministic
  Jaccard floor.
- **`scripts/ert/distill.py` and the rest of the distill kit** — only needed
  to *build* `.crux` artifacts or fold raw corpus dirs. The vendored reader
  covers the entire `.crux` read path (all 4 crux tools) with stdlib only.
  The witness/grading helpers inside `ask_grammar.py` keep their lazy
  repo-only imports; the MCP tools never call them.

## Swap-for-real-dependency plan (post-flip)

When `sagrada-tracker` is published to PyPI:

1. Uncomment `"sagrada-tracker>=..."` in `pyproject.toml` `[project.dependencies]`.
2. Delete `_vendor/sagrada_tracker/` (the try/real-first import already prefers
   the installed package; no server code change needed).
3. When the crux read path ships in a published package, do the same for
   `_vendor/ask_grammar.py` + `_vendor/crux.py` and update `_ask_grammar()` in
   `server.py` to import from that package.
4. Remove the corresponding rows from the table above; delete this directory
   entirely once it is empty.

Keep vendored copies byte-faithful to their sources apart from the noted
import rewrites — re-copy from the source paths above rather than patching
here.
