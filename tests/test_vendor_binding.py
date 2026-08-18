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
