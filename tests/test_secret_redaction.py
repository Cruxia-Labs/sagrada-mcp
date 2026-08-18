"""`.env` values must never reach a receipt — the repro, preserved.

Found by a cross-vendor review board on 2026-08-18 and reproduced end to end: a value in
`.env` became a belief value in plaintext, and a belief value is signed into EVERY receipt
the gate mints — not only receipts about that entity. It was therefore returned to the model
in the preflight result, written into `.sagrada/receipts.jsonl`, and signed. The ledger is
the artifact this product exists to hand to someone else.

The fix digests secret-bearing values on both sides (conflict.SECRET_DIGEST_PREFIX). These
tests state the property, not the spelling: no plaintext anywhere in the artifact, and the
verdict identical to what the plaintexts produced.
"""
from __future__ import annotations

import json

from sagrada_preflight import conflict as C
from sagrada_preflight.gate import RepoGate

SECRET = "wJalrXUtnFEMI-not-a-real-key-9f3a"


def _repo(tmp_path, decisions="ban lib:boto3\n", env=f"AWS_SECRET_ACCESS_KEY={SECRET}\n"):
    (tmp_path / ".env").write_text(env)
    (tmp_path / "decisions.sagrada").write_text(decisions)
    return RepoGate(tmp_path, operator_version="test/0.0")


def test_env_secret_is_absent_from_a_receipt_about_something_else(tmp_path):
    """The sharpest form: the HALT is about boto3 and has nothing to do with the key."""
    rec = _repo(tmp_path).check("write_file", {"content": "import boto3\n", "path": "b.py"})
    assert rec["decision"]["verdict"] == "HALT"
    assert SECRET not in json.dumps(rec)


def test_env_secret_is_absent_from_an_allow_receipt(tmp_path):
    rec = _repo(tmp_path).check("write_file", {"content": "import json\n", "path": "b.py"})
    assert rec["decision"]["verdict"] == "ALLOW"
    assert SECRET not in json.dumps(rec)


def test_the_secret_never_reaches_the_ledger_on_disk(tmp_path, monkeypatch):
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    monkeypatch.setenv("SAGRADA_NO_ML", "true")
    _repo(tmp_path)
    import sagrada_mcp.server as S
    S._gate = None
    out = json.loads(S.preflight_action("write_file", {"content": "import boto3\n", "path": "b.py"}))
    assert SECRET not in json.dumps(out), "the secret went back to the model"
    ledger = (tmp_path / ".sagrada" / "receipts.jsonl")
    assert ledger.exists() and SECRET not in ledger.read_text()


def test_a_secret_typed_into_the_action_is_redacted_too(tmp_path):
    """The other direction: the value came off the command line, not out of `.env`."""
    rec = _repo(tmp_path, decisions="equals env:API_TOKEN expected\n", env="OTHER=1\n").check(
        "Bash", {"command": f"export API_TOKEN={SECRET} && ./deploy.sh"})
    assert SECRET not in json.dumps(rec)
    # and it still gates: the asserted token is not the expected one
    assert rec["decision"]["verdict"] == "HALT"


def test_redaction_does_not_change_the_verdict(tmp_path):
    """Digesting both sides preserves equality, so the gate decides what it always did."""
    gate = _repo(tmp_path, decisions="equals env:DEPLOY_TARGET staging\n", env="OTHER=1\n")
    allow = gate.check("Bash", {"command": "export DEPLOY_TARGET=staging && ./deploy.sh"})
    halt = gate.check("Bash", {"command": "export DEPLOY_TARGET=production && ./deploy.sh"})
    assert allow["decision"]["verdict"] == "ALLOW"
    assert halt["decision"]["verdict"] == "HALT"
    assert halt["decision"]["entity"] == "env:DEPLOY_TARGET"


def test_the_decision_block_agrees_with_the_recorded_values(tmp_path):
    """decision.current/proposed must be the bytes beliefs[]/asserts carry.

    A verifier recomputes from the recorded values; if the decision block reported a
    different form than the receipt records, that recompute would disagree with the
    receipt's own claim. This caught a real bug during the fix."""
    gate = _repo(tmp_path, decisions="equals env:DEPLOY_TARGET staging\n", env="OTHER=1\n")
    rec = gate.check("Bash", {"command": "export DEPLOY_TARGET=production && ./deploy.sh"})
    d = rec["decision"]
    assert d["proposed"] == rec["action"]["asserts"]["env:DEPLOY_TARGET"]
    recorded = {b["entity"]: b for b in rec["beliefs"]}
    assert d["current"] == recorded[d["entity"]]["value"]


def test_non_secret_entities_keep_their_values_readable(tmp_path):
    """Redaction is scoped: a banned library still names itself in the receipt."""
    rec = _repo(tmp_path).check("write_file", {"content": "import boto3\n", "path": "b.py"})
    assert rec["decision"]["entity"] == "lib:boto3"
    assert not str(rec["decision"]["proposed"]).startswith(C.SECRET_DIGEST_PREFIX)


# ── the degraded gate must not sign an ALLOW it is blocking ────────────────────────

def test_an_unreadable_rules_file_mints_no_receipt_at_all(tmp_path):
    """Found by the same board: enforcement said blocked, the signed receipt said ALLOW.

    The gate set `allowed = False` on the result but had already minted — and appended —
    a receipt whose verdict was ALLOW, because an unreadable rules file leaves the belief
    set empty and an empty belief set permits everything. A signed statement that the
    action was permitted, produced at the moment the gate knew least."""
    import pytest
    from sagrada_preflight import conflict as C

    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    assert gate.check("write_file", {"content": "import boto3\n", "path": "b.py"})

    (tmp_path / "decisions.sagrada").chmod(0o000)
    try:
        gate.reload()
        with pytest.raises(C.UnverifiableReceipt) as exc:
            gate.check("write_file", {"content": "import json\n", "path": "b.py"})
        assert "decisions.sagrada" in str(exc.value), "must name the file it could not read"
    finally:
        (tmp_path / "decisions.sagrada").chmod(0o644)


def test_an_unreadable_MANIFEST_still_mints_a_receipt(tmp_path):
    """The other half — these two failures must not be conflated.

    An unreadable manifest has a fail-closed path that produces EVIDENCE
    (`manifest:unresolved` in a signed receipt), which is strictly better than refusing.
    Only a rules file, which has no such fallback, refuses to mint."""
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    (tmp_path / "requirements.txt").write_text("requests==2.0\n")
    (tmp_path / "requirements.txt").chmod(0o000)
    try:
        gate = RepoGate(tmp_path, operator_version="test/0.0")
        rec = gate.check("write_file", {"content": "import json\n", "path": "b.py"})
        assert rec["decision"]["verdict"] in ("ALLOW", "HALT")
        assert rec["receipt_id"], "an unreadable manifest must still produce a receipt"
    finally:
        (tmp_path / "requirements.txt").chmod(0o644)


# ── regressions introduced BY the first redaction fix, found by review round 2 ─────

def test_a_replayed_digest_cannot_impersonate_the_plaintext(tmp_path):
    """The sharpest one: redaction must not become an authentication bypass.

    `redact_value` used to pass through any value already carrying the marker, so it could
    be handed the marker instead of a secret and would skip hashing. The digest of an
    allowed value is printed in every receipt this product asks you to SHARE — so anyone
    holding a receipt could set the variable to that digest text and turn a HALT into an
    ALLOW. Hashing is unconditional at ingress now."""
    (tmp_path / "decisions.sagrada").write_text("equals env:DEPLOY_TARGET staging\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    forged = C.redact_value("staging")          # readable off any published receipt
    rec = gate.check("Bash", {"command": f"export DEPLOY_TARGET={forged} && ./deploy.sh"})
    assert rec["decision"]["verdict"] == "HALT", "a replayed digest was accepted as the value"
    assert gate.check("Bash", {"command": "export DEPLOY_TARGET=staging && ./deploy.sh"}
                      )["decision"]["verdict"] == "ALLOW"


def test_satisfies_rules_on_env_entities_still_enforce(tmp_path):
    """Digesting is order-preserving for `equals`; it DESTROYS `satisfies`.

    A digested version string does not parse, so every `satisfies env:X` rule silently
    stopped firing — a CONSTRAINT_VIOLATION HALT became an ALLOW. Verdict preservation was
    only ever proven for equality; the carve-out is what makes the claim true."""
    (tmp_path / "decisions.sagrada").write_text("satisfies env:TOOL_VERSION >=2.0\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    assert gate.check("Bash", {"command": "export TOOL_VERSION=1.0 && ./run.sh"}
                      )["decision"]["verdict"] == "HALT"
    assert gate.check("Bash", {"command": "export TOOL_VERSION=2.5 && ./run.sh"}
                      )["decision"]["verdict"] == "ALLOW"


def test_an_unparseable_segment_does_not_quote_the_secret_back(tmp_path):
    """The bypass fix announced unparseable segments — by quoting 60 raw bytes of them
    into an assert VALUE, which is signed, returned to the model, and appended to the
    ledger. A digest correlates repeats without disclosing anything."""
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("Bash", {"command": "echo 'sk-live-" + SECRET + ""})
    assert SECRET not in json.dumps(rec)


def test_a_quoted_assignment_with_spaces_is_redacted_whole(tmp_path):
    """The entity-name redaction stopped at the first space, so a quoted credential left
    its tail in the receipt."""
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("Bash", {"command": f"export API_TOKEN='x {SECRET}' && ./deploy.sh"})
    assert SECRET not in json.dumps(rec)
