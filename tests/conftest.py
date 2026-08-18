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
    # Top-level names only. A dotted entry here would be probed with
    # importlib.import_module("pkg.child") AFTER the parent was aliased — which succeeds
    # through the aliased parent's __path__ and loads a SECOND copy of the child, the exact
    # duplication this file exists to prevent. Children are registered from the vendored
    # package object instead, by _bind_submodules.
    "sagrada_tracker": "sagrada_mcp._vendor.sagrada_tracker",
    "sagrada_preflight": "sagrada_mcp._vendor.sagrada_preflight",
    # the distill kit's reader: `from scripts.ert import crux`
    "scripts": None,
    "scripts.ert": None,
    "scripts.ert.crux": "sagrada_mcp._vendor.crux",
}

BOUND_FROM_VENDOR: set = set()


def _bind_submodules(bare: str, vendored: str) -> None:
    """Register EVERY submodule of a vendored package under its bare name.

    Binding only the parent and a hand-listed few is not enough: an unlisted submodule
    still imports — through the parent's __path__ — as a SECOND, distinct module object.
    Two module objects mean two copies of every class in them, so `except Foo` and
    `pytest.raises(Foo)` silently stop matching the Foo the code actually raised. That is
    the same "suite and server hold different copies" failure this file exists to prevent,
    reached by a route the hand-written list did not cover.
    """
    import pkgutil
    pkg = sys.modules.get(bare)
    if pkg is None or not hasattr(pkg, "__path__"):
        return
    for info in pkgutil.iter_modules(pkg.__path__):
        child_bare = f"{bare}.{info.name}"
        if child_bare in sys.modules:
            continue
        try:
            child = importlib.import_module(f"{vendored}.{info.name}")
        except ImportError:
            continue
        sys.modules[child_bare] = child
        setattr(pkg, info.name, child)
        BOUND_FROM_VENDOR.add(child_bare)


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

    # and every remaining submodule of each vendored package, so no unlisted one can
    # load a second time under a different name
    for bare, vendored in _VENDORED.items():
        if vendored is not None and "." not in bare:
            _bind_submodules(bare, vendored)


_bind()


def pytest_report_header(config) -> str:
    """Say which copy is under test, in the header, on every run."""
    if not BOUND_FROM_VENDOR:
        return "sagrada-mcp: testing the REAL sibling packages (monorepo checkout)"
    return (
        "sagrada-mcp: testing the VENDORED copies (standalone clone) — "
        + ", ".join(sorted(BOUND_FROM_VENDOR))
    )
