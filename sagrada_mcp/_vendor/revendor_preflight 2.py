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
#
# policy/builtins/lock added 2026-08-10, and the way they were MISSING is the reason
# `_assert_closure` below exists. The comment above called this failure exactly, and it
# then happened three more times: steps 0, 2 and 5 each added a module that gate.py
# imports and nobody added it here. The result was a vendored package that raised
# ImportError on `from . import builtins` — invisible from this repo, because here the
# real package always wins the try/except, and fatal in the only environment the vendor
# exists to serve. The byte-equality fence in test_gate_verifier_conformance could not
# see it either: that test iterates THIS LIST, so a module never added to it is outside
# what the fence can check. A hand-maintained list guarding against forgetting to
# hand-maintain a list is not a fence. The closure is now asserted from the vendored
# bytes themselves.
PREFLIGHT_MODULES = ["__init__", "conflict", "extractors", "decision",
                     "receipt", "verifier", "gate", "operator_key",
                     "policy", "builtins", "lock", "compiler",
                     # verifier.py delegates the coverage declaration rule to
                     # standalone_verify rather than keeping a second copy of that
                     # predicate — one implementation is why the producer and the spec
                     # can't drift apart again. That makes it part of the closure.
                     "standalone_verify"]

CRC_IMPORT = "from chain_receipt_core.canonical import canonical_json"
# Vendored, with no fallback to the bare name. `canonical_json` decides which bytes get
# signed, so a substituted implementation could make two different documents produce one
# signature — and `chain_receipt_core` is not a name we hold on PyPI. See the doctrine
# note at the top of sagrada_mcp/server.py.
CRC_SHIM = "from sagrada_mcp._vendor.chain_receipt_core.canonical import canonical_json"


TRACKER_MODULES = ["__init__", "config", "project", "battery", "decision_extractor",
                   "state_summarizer", "tracker"]
TRACKER_SUBPACKAGES = ["persistence"]


def rewrite(src: str, pkg: str = "sagrada_preflight", sub: str | None = None) -> str:
    """Rewrite intra-package imports to relative form.

    `sub` names the SUBPACKAGE the file lives in, and it is load-bearing: a file inside
    `persistence/` importing `sagrada_tracker.persistence.base` must become `.base`, not
    `.persistence.base`. Getting that wrong produced
    `ModuleNotFoundError: ...persistence.persistence`, which — like every other defect in
    this directory — is invisible from the repo, because here the real package wins.
    """
    src = src.replace(CRC_IMPORT, CRC_SHIM)
    if sub:
        src = re.sub(rf"^(\s*)from {pkg}\.{sub}\.([A-Za-z_][\w.]*) import",
                     r"\1from .\2 import", src, flags=re.M)
        src = re.sub(rf"^(\s*)from {pkg}\.{sub} import",
                     r"\1from . import", src, flags=re.M)
        # anything else in the parent package is one level up
        src = re.sub(rf"^(\s*)from {pkg}\.([A-Za-z_][\w.]*) import",
                     r"\1from ..\2 import", src, flags=re.M)
        src = re.sub(rf"^(\s*)from {pkg} import",
                     r"\1from .. import", src, flags=re.M)
        return src
    # Leading whitespace is captured, not assumed absent: an import inside a function or method
    # body is indented, and an anchored `^from` silently leaves it rewriting nothing — producing a
    # vendored module that imports the REAL package it was vendored to replace. That failure only
    # shows up in the one environment this directory serves (no real package installed), so it
    # would not surface in any test run from this repo.
    src = re.sub(rf"^(\s*)from {pkg}\.([A-Za-z_][\w.]*) import",
                 r"\1from .\2 import", src, flags=re.M)
    src = re.sub(rf"^(\s*)from {pkg} import",
                 r"\1from . import", src, flags=re.M)
    return src


_INTRA_IMPORT_RE = re.compile(
    r"^\s*from \.([A-Za-z_]\w*) import|^\s*from \. import ([A-Za-z_\w, ]+)", re.M)


def _assert_closure(dst: Path) -> None:
    """Every intra-package import in the vendored bytes must resolve to a vendored file.

    Read out of the OUTPUT rather than the source list, so it cannot be satisfied by the
    same list it is meant to check. This is the assertion that would have caught
    policy/builtins/lock on the day each went missing, without anyone remembering
    anything.
    """
    have = {p.stem for p in dst.glob("*.py")} | {p.name for p in dst.iterdir() if p.is_dir()}
    missing = {}
    for path in sorted(dst.glob("*.py")):
        for m in _INTRA_IMPORT_RE.finditer(path.read_text()):
            names = [m.group(1)] if m.group(1) else [
                n.strip().split(" as ")[0].strip() for n in (m.group(2) or "").split(",")]
            for name in filter(None, names):
                # `from . import X` also legitimately names a symbol re-exported by
                # __init__; only flag it when no such symbol exists either.
                if name not in have and name not in _INIT_SYMBOLS(dst):
                    missing.setdefault(name, set()).add(path.name)
    if missing:
        raise SystemExit(
            "REFUSING to vendor a broken closure — these modules are imported by the "
            "vendored package and were not vendored:\n" + "\n".join(
                f"  {name}  (imported by {', '.join(sorted(src))})"
                for name, src in sorted(missing.items()))
            + "\nAdd them to PREFLIGHT_MODULES and re-run.")


def _INIT_SYMBOLS(dst: Path) -> set:
    try:
        return set(re.findall(r"^\s*(?:from \S+ import|import)\s+([A-Za-z_]\w*)",
                              (dst / "__init__.py").read_text(), re.M))
    except OSError:
        return set()


def main() -> None:
    dst = VENDOR / "sagrada_preflight"
    shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir()
    for mod in PREFLIGHT_MODULES:
        text = (ROOT / "sagrada_preflight" / f"{mod}.py").read_text()
        (dst / f"{mod}.py").write_text(rewrite(text))
    _assert_closure(dst)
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
    # sagrada_tracker — same transform, same closure assertion. Subpackages are copied
    # whole and rewritten in place; `persistence` is the only one today.
    tdst = VENDOR / "sagrada_tracker"
    shutil.rmtree(tdst, ignore_errors=True)
    tdst.mkdir()
    for mod in TRACKER_MODULES:
        text = (ROOT / "sagrada_tracker" / f"{mod}.py").read_text()
        (tdst / f"{mod}.py").write_text(rewrite(text, "sagrada_tracker"))
    for sub in TRACKER_SUBPACKAGES:
        (tdst / sub).mkdir()
        for f in sorted((ROOT / "sagrada_tracker" / sub).glob("*.py")):
            (tdst / sub / f.name).write_text(
                rewrite(f.read_text(), "sagrada_tracker", sub=sub))
        _assert_closure(tdst / sub)
    _assert_closure(tdst)

    print("vendored: sagrada_preflight closure + sagrada_tracker closure "
          "+ chain_receipt_core.canonical")


if __name__ == "__main__":
    main()
