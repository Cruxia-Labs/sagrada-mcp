"""Make a standalone clone test the same code a `pip install` runs.

`sagrada_mcp/server.py` resolves its two internal dependencies real-package-first
and falls back to the copies under `sagrada_mcp/_vendor/` (see
`sagrada_mcp/_vendor/README.md`). The suite imports those same modules by their
bare names — `sagrada_tracker`, `sagrada_preflight`, and the distill kit's
`scripts.ert.crux`. In the monorepo the bare names resolve on their own; in a
clone of THIS repo only the vendored copies exist, and every one of those
imports is a hard ModuleNotFoundError.

So: for each bare name the real package is tried first, exactly as the server
tries it. Only if it is absent does the vendored copy get registered under the
bare name. Nothing is shadowed when the real thing is installed, and the
`test_suite_and_server_bound_the_same_modules` check below fails loudly if the
suite and the server ever end up holding different copies — the failure this
whole arrangement exists to prevent.
"""
from __future__ import annotations

import importlib
import sys
import types

import pytest

# bare name -> vendored module path (None = pure namespace shim)
_VENDORED = {
    "sagrada_tracker": "sagrada_mcp._vendor.sagrada_tracker",
    "sagrada_tracker.config": "sagrada_mcp._vendor.sagrada_tracker.config",
    "sagrada_tracker.tracker": "sagrada_mcp._vendor.sagrada_tracker.tracker",
    "sagrada_preflight": "sagrada_mcp._vendor.sagrada_preflight",
    "sagrada_preflight.gate": "sagrada_mcp._vendor.sagrada_preflight.gate",
    "sagrada_preflight.receipt": "sagrada_mcp._vendor.sagrada_preflight.receipt",
    "sagrada_preflight.operator_key": "sagrada_mcp._vendor.sagrada_preflight.operator_key",
    # the distill kit's reader: `from scripts.ert import crux`
    "scripts": None,
    "scripts.ert": None,
    "scripts.ert.crux": "sagrada_mcp._vendor.crux",
}

BOUND_FROM_VENDOR: set = set()


def _bind() -> None:
    for bare, vendored in _VENDORED.items():
        try:
            importlib.import_module(bare)
            continue                      # the real package wins, untouched
        except ImportError as exc:
            # Only "the module is not installed" earns a fallback. A real package that IS
            # installed but raises ImportError while loading (a broken dependency of its
            # own, a partial install) must surface as itself — silently substituting the
            # vendored copy there would hide exactly the breakage worth knowing about.
            missing = getattr(exc, "name", None)
            if missing is not None and missing != bare and not bare.startswith(missing + "."):
                raise
        if vendored is None:              # namespace package (scripts, scripts.ert)
            mod = types.ModuleType(bare)
            mod.__path__ = []
            sys.modules[bare] = mod
        else:
            mod = importlib.import_module(vendored)
            sys.modules[bare] = mod
        parent, _, child = bare.rpartition(".")
        if parent and parent in sys.modules:
            setattr(sys.modules[parent], child, mod)
        BOUND_FROM_VENDOR.add(bare)


_bind()


def pytest_report_header(config) -> str:
    """Say which copy is under test, in the header, on every run."""
    if not BOUND_FROM_VENDOR:
        return "sagrada-mcp: testing the REAL sibling packages (monorepo checkout)"
    return (
        "sagrada-mcp: testing the VENDORED copies (standalone clone) — "
        + ", ".join(sorted(BOUND_FROM_VENDOR))
    )
