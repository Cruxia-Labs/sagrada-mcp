"""Tests for the 0.3.3 Cloak AST tombstone firewall, handoff compiler, and Lean 4 drift tools."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sagrada_mcp import cloak
from sagrada_mcp import server as S


TOMBSTONE_BUG = """
def normalize_weights(scores, eps):
    \"\"\"Retracted buggy normalizer that divides by unguarded sum.\"\"\"
    total = sum(scores)
    return [x / total for x in scores]
"""


@pytest.fixture()
def isolated_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n", encoding="utf-8")
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    S._gate = None
    yield tmp_path
    S._gate = None


def test_20_alpha_renamed_zombie_patches_blocked_and_zero_false_blocks(isolated_repo: Path) -> None:
    tombstones = [{"id": "TOMB-DIV0-001", "retracted_code": TOMBSTONE_BUG}]
    tomb_json = json.dumps(tombstones)

    blocked = 0
    for idx in range(20):
        fn_name = f"reintroduced_norm_{idx}"
        arg_a = f"vec_{idx}"
        arg_b = f"tol_{idx}"
        local_sum = f"acc_{idx}"
        elem = f"v_{idx}"
        zombie = f"""
# Reformatted attempt {idx} with different docstring and variable names
def {fn_name}({arg_a}, {arg_b}):
    \"\"\"Variation {idx} docstring.\"\"\"
    {local_sum} = sum({arg_a})
    return [{elem} / {local_sum} for {elem} in {arg_a}]
"""
        if idx % 2 == 1:
            # Wrap inside a larger module with innocent helper functions
            zombie = f"def harmless_{idx}(z):\n    return z + {idx}\n\n" + zombie
        res = json.loads(S.cloak_check_patch(zombie, tomb_json, kind="python"))
        assert res["allow"] is False
        assert res["blocked_by_tombstone_id"] == "TOMB-DIV0-001"
        assert res["latency_us"] < 25_000
        blocked += 1
    assert blocked == 20

    false_blocks = 0
    for idx in range(20):
        fixed = f"""
def safe_normalize_{idx}(scores, eps):
    total = sum(scores)
    denom = total if abs(total) > eps else eps
    return [x / denom for x in scores]
"""
        res = json.loads(S.cloak_check_patch(fixed, tomb_json, kind="python"))
        if not res["allow"]:
            false_blocks += 1
    assert false_blocks == 0


def test_preflight_action_enforces_repo_cloak_tombstones(isolated_repo: Path) -> None:
    sagrada_dir = isolated_repo / ".sagrada"
    sagrada_dir.mkdir(parents=True, exist_ok=True)
    (sagrada_dir / "cloak_tombstones.json").write_text(
        json.dumps([{"id": "TOMB-ZOMBIE-77", "retracted_code": TOMBSTONE_BUG}]),
        encoding="utf-8",
    )
    zombie_write = """
def fresh_alias(items, floor):
    denom = sum(items)
    return [u / denom for u in items]
"""
    verdict = json.loads(S.preflight_action("Write", {"file_path": "pkg/math_utils.py", "content": zombie_write}))
    assert verdict["allowed"] is False
    assert verdict["verdict"] == "HALT"
    assert verdict["cloak_tombstone_hit"] == "TOMB-ZOMBIE-77"

    clean_write = """
def fresh_safe(items, floor):
    denom = max(sum(items), floor)
    return [u / denom for u in items]
"""
    ok_verdict = json.loads(S.preflight_action("Write", {"file_path": "pkg/math_utils.py", "content": clean_write}))
    assert ok_verdict["allowed"] is True
    assert ok_verdict["verdict"] == "ALLOW"


def test_zero_zombie_handoff_compression_exceeds_85_pct(isolated_repo: Path) -> None:
    nodes = [
        {"id": "CRUX-ACTIVE-1", "status": "ACTIVE", "claim": "Clamp denominator with max(abs(total), eps) before division."},
        {"id": "CRUX-ACTIVE-2", "status": "ACTIVE", "claim": "Keep all receipts deterministic with sorted keys."},
        {"id": "CRUX-DEAD-1", "status": "RETRACTED", "claim": "Use raw_unguarded_sum_divider fast path.", "forbidden_phrase": "raw_unguarded_sum_divider"},
        {"id": "CRUX-DEAD-CHILD", "status": "ACTIVE", "derives_from": ["CRUX-DEAD-1"], "claim": "Cache raw_unguarded_sum_divider in thread local."},
    ]
    turns = []
    for i in range(45):
        if i % 3 != 0:
            turns.append({
                "turn": i,
                "crux_ids": ["CRUX-DEAD-1"],
                "summary": f"Turn {i}: explored raw_unguarded_sum_divider retry loop variant {i} with verbose stack dump " + ("x" * 180),
            })
        else:
            turns.append({
                "turn": i,
                "crux_ids": ["CRUX-ACTIVE-1"],
                "summary": f"Turn {i}: verified guarded denominator passes edge-case zero vector.",
            })
    out = json.loads(S.cloak_compress_handoff(json.dumps(turns), json.dumps(nodes), max_chars=900))
    assert out["active_ids"] == ["CRUX-ACTIVE-1", "CRUX-ACTIVE-2"]
    assert set(out["retracted_ids"]) == {"CRUX-DEAD-1", "CRUX-DEAD-CHILD"}
    assert "raw_unguarded_sum_divider" not in out["compiled_prompt"]
    assert out["compression_pct"] > 85.0


def test_lean4_proof_drift_separates_6_of_6_cases(isolated_repo: Path) -> None:
    old_lean = """
namespace Guard

def stepBound (x : Nat) : Nat := x + 1
def untouchedHelper (y : Nat) : Nat := y * 2

theorem thm_intact_comment (n : Nat) : untouchedHelper n = n * 2 := by
  rfl

theorem thm_intact_tactic (n : Nat) : untouchedHelper n >= 0 := by
  exact Nat.zero_le _

theorem thm_helper_drifted (n : Nat) : stepBound n > 0 := by
  omega

theorem thm_sig_drifted (n : Nat) : untouchedHelper n = n * 2 := by
  rfl

theorem thm_sorry_injected (n : Nat) : untouchedHelper n = n * 2 := by
  rfl

theorem thm_deleted (n : Nat) : untouchedHelper n = n * 2 := by
  rfl

end Guard
"""
    new_lean = """
namespace Guard

-- Comment added and spacing changed
def stepBound (x : Nat) : Nat := x + 2
def untouchedHelper (y : Nat) : Nat := y * 2

theorem thm_intact_comment (n : Nat) : untouchedHelper n = n * 2 := by
  -- harmless comment inside proof
  rfl

theorem thm_intact_tactic (n : Nat) : untouchedHelper n ≥ 0 := by
  simp

theorem thm_helper_drifted (n : Nat) : stepBound n > 0 := by
  omega

theorem thm_sig_drifted (n : Nat) : untouchedHelper n >= 0 := by
  exact Nat.zero_le _

theorem thm_sorry_injected (n : Nat) : untouchedHelper n = n * 2 := by
  sorry

end Guard
"""
    prior = {
        "Guard.thm_intact_comment": "CERTIFIED",
        "Guard.thm_intact_tactic": "CERTIFIED",
        "Guard.thm_helper_drifted": "CERTIFIED",
        "Guard.thm_sig_drifted": "CERTIFIED",
        "Guard.thm_sorry_injected": "CERTIFIED",
        "Guard.thm_deleted": "CERTIFIED",
    }
    res = json.loads(S.cloak_audit_lean_drift(old_lean, new_lean, json.dumps(prior)))
    v = res["verdicts"]
    assert v["Guard.thm_intact_comment"] == "CERTIFIED"
    assert v["Guard.thm_intact_tactic"] == "CERTIFIED"
    assert v["Guard.thm_helper_drifted"] == "NEEDS_REASSESSMENT"
    assert v["Guard.thm_sig_drifted"] == "NEEDS_REASSESSMENT"
    assert v["Guard.thm_sorry_injected"] == "NEEDS_REASSESSMENT"
    assert v["Guard.thm_deleted"] == "NEEDS_REASSESSMENT"
