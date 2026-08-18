#!/usr/bin/env python3
"""Re-vendor the preflight gate closure into sagrada_mcp/_vendor.

Same doctrine as the sagrada_tracker vendoring (see README.md): the server
always imports the REAL packages first and falls back to these copies, so a
repo checkout or a published install behaves identically and this directory is
dead code there. Run from the cruxia-engine repo root after any change to
sagrada_preflight/{conflict,extractors,decision,receipt,verifier,gate}.py,
sagrada_preflight/spec/golden_vectors.json, or
chain-receipt-core/python/chain_receipt_core/canonical.py:

    python sagrada_mcp/_vendor/revendor_preflight.py

Rewrites applied (nothing else):
  - intra-package imports -> relative (from sagrada_preflight.X -> from .X)
  - receipt.py's cross-package chain_receipt_core import -> real-first with a
    vendored fallback, mirroring the server's own import doctrine
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
VENDOR = Path(__file__).resolve().parent

# operator_key added 2026-08-06: gate.py now signs with the repo's persistent key, so omitting it
# here would vendor a gate.py whose import fails the moment the real package is absent — which is
# the only situation this directory exists for.
PREFLIGHT_MODULES = ["__init__", "conflict", "extractors", "decision",
                     "receipt", "verifier", "gate", "operator_key"]

CRC_IMPORT = "from chain_receipt_core.canonical import canonical_json"
CRC_SHIM = (
    "try:  # real package wins; vendored copy keeps a clean venv working\n"
    "    from chain_receipt_core.canonical import canonical_json\n"
    "except ImportError:\n"
    "    from sagrada_mcp._vendor.chain_receipt_core.canonical import canonical_json"
)


def rewrite(src: str) -> str:
    src = src.replace(CRC_IMPORT, CRC_SHIM)
    # Leading whitespace is captured, not assumed absent: an import inside a function or method
    # body is indented, and an anchored `^from` silently leaves it rewriting nothing — producing a
    # vendored module that imports the REAL package it was vendored to replace. That failure only
    # shows up in the one environment this directory serves (no real package installed), so it
    # would not surface in any test run from this repo.
    src = re.sub(r"^(\s*)from sagrada_preflight\.([A-Za-z_]+) import",
                 r"\1from .\2 import", src, flags=re.M)
    src = re.sub(r"^(\s*)from sagrada_preflight import",
                 r"\1from . import", src, flags=re.M)
    return src


def main() -> None:
    dst = VENDOR / "sagrada_preflight"
    shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir()
    for mod in PREFLIGHT_MODULES:
        text = (ROOT / "sagrada_preflight" / f"{mod}.py").read_text()
        (dst / f"{mod}.py").write_text(rewrite(text))
    (dst / "spec").mkdir()
    (dst / "spec" / "__init__.py").write_text("")
    shutil.copy2(ROOT / "sagrada_preflight" / "spec" / "golden_vectors.json",
                 dst / "spec" / "golden_vectors.json")

    crc = VENDOR / "chain_receipt_core"
    shutil.rmtree(crc, ignore_errors=True)
    crc.mkdir()
    (crc / "__init__.py").write_text(
        '"""Vendored subset: canonical_json only (see revendor_preflight.py)."""\n'
        "from .canonical import canonical_json\n\n"
        '__all__ = ["canonical_json"]\n')
    shutil.copy2(ROOT / "chain-receipt-core" / "python" / "chain_receipt_core"
                 / "canonical.py", crc / "canonical.py")
    print("vendored: sagrada_preflight closure + chain_receipt_core.canonical")


if __name__ == "__main__":
    main()
