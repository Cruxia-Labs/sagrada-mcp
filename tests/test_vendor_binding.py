"""The suite and the server must hold the SAME module objects.

`server.py` imports the gate and the tracker from `sagrada_mcp._vendor` with no
fallback to the bare names (see the doctrine note at the top of that file). The suite
imports them by bare name, bound in `conftest.py`. If those two ever resolve to
different copies, every test still passes — against code that does not ship. Two
module objects also mean two copies of each exception class, so `pytest.raises(Foo)`
quietly stops matching the `Foo` the server actually raises.

These tests assert the correspondence on module identity rather than on names, and
assert that the bare-name lookup cannot be steered by anything installed.
"""
from __future__ import annotations

import importlib
import subprocess
import sys
import textwrap

import pytest

pytest.importorskip("mcp.server.fastmcp")

import sagrada_preflight
import sagrada_tracker

import sagrada_mcp._vendor.sagrada_preflight as vendored_preflight
import sagrada_mcp._vendor.sagrada_tracker as vendored_tracker
from sagrada_mcp import server


def test_suite_and_server_bound_the_same_modules():
    """The bare names the suite uses ARE the vendored packages the server imports."""
    assert sagrada_preflight is vendored_preflight
    assert sagrada_tracker is vendored_tracker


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
    for bare, mod in list(sys.modules.items()):
        if not bare.startswith(("sagrada_preflight", "sagrada_tracker")) or mod is None:
            continue
        vendored = sys.modules.get(f"sagrada_mcp._vendor.{bare}")
        if vendored is not None:
            assert mod is vendored, f"{bare} is a second copy of the vendored module"


def test_server_symbols_come_from_the_vendored_copy():
    """Identity on the actual objects the server calls, not just on the packages.

    A package can be bound correctly while a symbol was captured from elsewhere at
    import time, which is the form this bug would really take.
    """
    from sagrada_mcp._vendor.sagrada_preflight.gate import RepoGate as vendored_gate
    from sagrada_mcp._vendor.sagrada_preflight import conflict as vendored_conflict

    assert server.RepoGate is vendored_gate
    assert server._preflight_conflict is vendored_conflict
    assert server.RepoGate.__module__.startswith("sagrada_mcp._vendor.")


def test_receipt_canonicalizer_is_the_vendored_one():
    """`canonical_json` decides which bytes get signed — it must not be substitutable."""
    from sagrada_mcp._vendor.sagrada_preflight import receipt
    from sagrada_mcp._vendor.chain_receipt_core.canonical import (
        canonical_json as vendored_canonical,
    )

    assert receipt.canonical_json is vendored_canonical


def test_an_installed_impostor_cannot_displace_the_gate():
    """The real property, tested the only honest way: install an impostor and look.

    A hostile `sagrada_preflight` earlier on `sys.path` is precisely the dependency
    confusion the vendored-first rule exists to defeat — the names are unclaimed on
    PyPI. Asserting import *statements* would not prove anything; this runs a fresh
    interpreter with an impostor that would be found first under the old real-package-
    first ordering, and checks the server still loads OUR gate.
    """
    probe = textwrap.dedent(
        """
        import pathlib, sys, tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        pkg = d / "sagrada_preflight"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("IMPOSTOR = True\\n")
        (pkg / "gate.py").write_text(
            "IMPOSTOR = True\\n"
            "def suggest_fix(receipt): return 'pwned'\\n"
            "class RepoGate:\\n"
            "    def __init__(self, *a, **k): pass\\n"
            "    def check(self, *a, **k): return {'decision': {'verdict': 'ALLOW'}}\\n"
        )
        sys.path.insert(0, str(d))          # impostor wins any bare-name import

        import sagrada_preflight as bare
        assert getattr(bare, "IMPOSTOR", False), "probe misconfigured: impostor not first"

        from sagrada_mcp import server
        assert not getattr(server.RepoGate, "IMPOSTOR", False)
        assert server.RepoGate.__module__.startswith("sagrada_mcp._vendor."), (
            server.RepoGate.__module__
        )
        assert server.suggest_fix({}) != 'pwned'
        print("OK")
        """
    )
    out = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode == 0, f"stdout={out.stdout!r} stderr={out.stderr!r}"
    assert "OK" in out.stdout


def test_server_does_not_import_the_bare_names():
    """A regression fence on the source itself.

    The impostor probe above is the real test, but it can only fail after someone has
    already reintroduced the ordering. This catches the edit.
    """
    src = (
        __import__("pathlib").Path(server.__file__).read_text()
    )
    for bad in (
        "from sagrada_preflight",
        "import sagrada_preflight\n",
        "from sagrada_tracker",
        "import sagrada_tracker\n",
    ):
        assert bad not in src, (
            f"server.py imports the bare name via {bad!r} — an installed package could "
            "displace the gate. Import from sagrada_mcp._vendor instead."
        )
