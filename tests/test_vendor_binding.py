"""The suite must exercise the copy the server actually imported.

A vendored fallback that silently diverges from what `server.py` bound would
make every other test in this repo a test of the wrong code. This is the one
check that fails when that happens.
"""
from __future__ import annotations

import importlib

import pytest

pytest.importorskip("mcp.server.fastmcp")


def test_suite_and_server_bound_the_same_tracker() -> None:
    import sagrada_mcp.server as S

    assert S.ReasoningTracker is importlib.import_module("sagrada_tracker.tracker").ReasoningTracker


def test_suite_and_server_bound_the_same_gate() -> None:
    import sagrada_mcp.server as S

    assert S.RepoGate is importlib.import_module("sagrada_preflight.gate").RepoGate


def test_every_bound_submodule_is_the_one_the_package_holds() -> None:
    """No bare name may resolve to a different object than its vendored original.

    The hand-listed alias map missed `sagrada_preflight.conflict`, so it imported a second
    time as a distinct module — and the exception classes in the two copies were different
    objects, which made `except`/`pytest.raises` quietly stop matching.
    """
    import sys

    for bare, mod in list(sys.modules.items()):
        if not bare.startswith(("sagrada_preflight", "sagrada_tracker")) or mod is None:
            continue
        vendored = sys.modules.get(f"sagrada_mcp._vendor.{bare}")
        if vendored is not None:
            assert mod is vendored, f"{bare} is a second copy of the vendored module"
