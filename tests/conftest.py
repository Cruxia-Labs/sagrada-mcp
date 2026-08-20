"""Make the suite test exactly the code a `pip install` runs.

`sagrada_mcp/server.py` imports its two internal dependencies from
`sagrada_mcp/_vendor/` with NO fallback to the bare names `sagrada_preflight` and
`sagrada_tracker` — neither name is claimed on PyPI, so an installed package
answering to one would be a silent substitution of the gate. The reasoning is in the
doctrine note at the top of `server.py`.

The suite imports those modules by their bare names, so this file binds each bare
name to the vendored copy **unconditionally**. It used to try the real package first
and fall back; under vendored-first imports that would be actively harmful — in a
monorepo checkout the suite would bind the live sources while the server bound the
vendored copies, so the tests would pass against code that does not ship. Binding
unconditionally is what keeps "the tests cover the shipped bytes" true.

`test_suite_and_server_bound_the_same_modules` in `test_vendor_binding.py` asserts
that correspondence directly, on module identity. An earlier version of this
docstring promised that check without it existing anywhere; it exists now.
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
        # No "try the real package first" probe. The server does not do it, so doing it
        # here would test a copy the server never loads. Whatever is installed under
        # these names is deliberately ignored — that is the point of the doctrine.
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
    return (
        "sagrada-mcp: testing the VENDORED copies (the shipped bytes) — "
        + ", ".join(sorted(BOUND_FROM_VENDOR))
    )
