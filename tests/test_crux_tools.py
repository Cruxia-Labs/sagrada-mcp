"""Tests for the repo-record tools (repo_asof / what_replaced /
stale_rule_check / crux_status).

Builds a tiny crux/v0 artifact with the kit's own shapes
(scripts.ert.crux collect_catches/timelines_doc write the files, so the
tools read exactly what a real transform writes) and points the tools at
it via SAGRADA_CRUX. Tools are called directly, per the server test pattern.
"""

import json

import pytest

import sagrada_mcp.server as server_module

HEAD = "f" * 40
HEAD_DATE = "2026-02-16T12:00:00Z"
STATE_ROOT = "sha256:" + "ab" * 32
RECEIPT_REL = "receipts/crux-transform-ffffffff.er1.json"


def _pages():
    """One tracked file, two fields: a zombie (deploy_target) and a plain
    supersession (retry_policy), plus a single-value field (log_format)."""
    return {
        "CLAUDE.md": {
            "meta": {"title": "CLAUDE.md", "category": "agent_rules"},
            "fields": {
                "deploy_target": [
                    {"start_idx": 0, "start_ts": "2026-01-05T12:00:00Z",
                     "ref": "aaaa1111", "value": "staging only",
                     "key": "staging only"},
                    {"start_idx": 1, "start_ts": "2026-01-19T12:00:00Z",
                     "ref": "bbbb2222", "value": "production allowed",
                     "key": "production allowed"},
                    {"start_idx": 2, "start_ts": "2026-01-26T12:00:00Z",
                     "ref": "cccc3333", "value": "staging only",
                     "key": "staging only", "restoration": True},
                ],
                "retry_policy": [
                    {"start_idx": 0, "start_ts": "2026-01-05T12:00:00Z",
                     "ref": "aaaa1111", "value": "three times",
                     "key": "three times"},
                    {"start_idx": 3, "start_ts": "2026-02-02T12:00:00Z",
                     "ref": "dddd4444", "value": "twice",
                     "key": "twice"},
                ],
                "log_format": [
                    {"start_idx": 0, "start_ts": "2026-01-05T12:00:00Z",
                     "ref": "aaaa1111", "value": "single-line JSON",
                     "key": "single-line JSON"},
                ],
            },
            "dead": {
                "deploy_target": {"production allowed"},
                "retry_policy": {"three times"},
                "log_format": set(),
            },
        }
    }


def _build_artifact(root):
    """A minimal on-disk crux/v0 artifact (no receipt bytes needed — the
    tools read manifest/timelines/catches, not the signature)."""
    from scripts.ert import crux as CX

    pages = _pages()
    catches = CX.collect_catches(pages)
    art = root / "fixture-repo.crux"
    (art / "events").mkdir(parents=True)
    (art / "timelines.json").write_text(
        json.dumps(CX.timelines_doc(pages), indent=1, sort_keys=True))
    (art / "catches.json").write_text(
        json.dumps(catches, indent=1, sort_keys=True))
    manifest = {
        "schema": CX.CRUX_SCHEMA,
        "kit_version": "sagrada-distill/test",
        "name": "fixture-repo",
        "source": {"repo": str(root), "head": HEAD, "head_date": HEAD_DATE},
        "counts": {"streams": 1, "events": 4, **catches["counts"]},
        "state_root": STATE_ROOT,
        "receipt": RECEIPT_REL,
        "files": {},
    }
    (art / "manifest.json").write_text(json.dumps(manifest, indent=1))
    return art


@pytest.fixture()
def artifact(tmp_path, monkeypatch):
    art = _build_artifact(tmp_path)
    monkeypatch.setenv("SAGRADA_CRUX", str(art))
    return art


class TestRepoAsof:
    def test_mid_span_value_is_dead_today(self, artifact):
        out = json.loads(server_module.repo_asof("deploy_target",
                                                 "2026-01-20"))
        assert out["answer"] == "production allowed"
        assert out["dead_today"] is True
        assert out["held_from"] == {"date": "2026-01-19", "ref": "bbbb2222"}
        assert out["held_until"]["date"] == "2026-01-26"
        assert out["record"]["state_root"] == STATE_ROOT
        assert out["record"]["receipt"] == RECEIPT_REL

    def test_current_value_is_a_restoration(self, artifact):
        out = json.loads(server_module.repo_asof("deploy_target",
                                                 "2026-02-01"))
        assert out["answer"] == "staging only"
        assert out["restored"] is True
        assert out["current"] is True

    def test_relative_date_anchors_to_head_commit(self, artifact):
        # HEAD commit date is 2026-02-16; two weeks back -> 2026-02-02,
        # inside the restored-staging span. The wall clock plays no part.
        out = json.loads(server_module.repo_asof("deploy_target",
                                                 "2 weeks ago"))
        assert out["answer"] == "staging only"
        assert out["asof"].startswith("2026-02-02")

    def test_prefixed_key_resolution(self, artifact):
        out = json.loads(server_module.repo_asof("rule:retry_policy",
                                                 "2026-02-10"))
        assert out["answer"] == "twice"
        assert out["key"] == "CLAUDE.md/retry_policy"

    def test_unknown_key_is_an_error(self, artifact):
        out = json.loads(server_module.repo_asof("nonexistent_rule",
                                                 "2026-01-20"))
        assert "matches nothing" in out["error"]

    def test_unreadable_date_is_an_error(self, artifact):
        out = json.loads(server_module.repo_asof("retry_policy",
                                                 "sometime last spring"))
        assert "error" in out


class TestWhatReplaced:
    def test_replacement_is_a_comeback(self, artifact):
        out = json.loads(server_module.what_replaced("deploy_target"))
        assert out["answer"] == "staging only"
        assert out["replaced"] == "production allowed"
        assert out["came_back"] is True
        assert out["on"] == {"date": "2026-01-26", "ref": "cccc3333"}
        assert out["record"]["receipt"] == RECEIPT_REL

    def test_plain_supersession(self, artifact):
        out = json.loads(server_module.what_replaced("retry_policy"))
        assert out["answer"] == "twice"
        assert out["replaced"] == "three times"
        assert out["came_back"] is False

    def test_single_value_field_never_replaced(self, artifact):
        out = json.loads(server_module.what_replaced("log_format"))
        assert out["answer"] is None
        assert "nothing was ever replaced" in out["text"]


class TestStaleRuleCheck:
    def test_reports_dead_and_zombies(self, artifact):
        out = json.loads(server_module.stale_rule_check("CLAUDE.md"))
        assert out["clean"] is False
        assert out["n_dead"] == 2
        assert out["n_zombies"] == 1
        z = out["zombies"][0]
        assert z["field"] == "deploy_target"
        assert z["value"] == "staging only"
        assert z["died"]["date"] == "2026-01-19"
        assert z["came_back"]["date"] == "2026-01-26"
        dead_values = {d["value"] for d in out["dead"]}
        assert dead_values == {"production allowed", "three times"}
        assert out["record"]["state_root"] == STATE_ROOT

    def test_basename_resolution(self, artifact):
        out = json.loads(server_module.stale_rule_check("./CLAUDE.md"))
        assert out["file"] == "CLAUDE.md"

    def test_unknown_file_is_an_error(self, artifact):
        out = json.loads(server_module.stale_rule_check("README.md"))
        assert "not a tracked file" in out["error"]


class TestCruxStatus:
    def test_status_carries_the_receipt_reference(self, artifact):
        out = json.loads(server_module.crux_status())
        assert out["name"] == "fixture-repo"
        assert out["schema"] == "crux/v0"
        assert out["state_root"] == STATE_ROOT
        assert out["receipt"] == RECEIPT_REL
        assert out["source"]["head"] == HEAD
        assert out["counts"]["zombies"] == 1
        assert out["counts"]["dead"] == 2
        # copy-pasteable from any machine: the er1-verify console script
        # (er1-spec's published package), not a repo-checkout path.
        assert out["verify_offline"].startswith("uvx er1-verify ")
        assert RECEIPT_REL in out["verify_offline"]


class TestArtifactResolution:
    def test_default_path_under_project(self, tmp_path, monkeypatch):
        results = tmp_path / "results"
        results.mkdir()
        art = _build_artifact(results)
        art = art.rename(results / f"{tmp_path.resolve().name}.crux")
        monkeypatch.delenv("SAGRADA_CRUX", raising=False)
        monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
        out = json.loads(server_module.crux_status())
        assert out["name"] == "fixture-repo"

    def test_single_glob_fallback(self, tmp_path, monkeypatch):
        results = tmp_path / "results"
        results.mkdir()
        _build_artifact(results)      # fixture-repo.crux != <cwd-name>.crux
        monkeypatch.delenv("SAGRADA_CRUX", raising=False)
        monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
        out = json.loads(server_module.crux_status())
        assert out["name"] == "fixture-repo"

    def test_missing_artifact_is_a_hint_not_a_crash(self, tmp_path,
                                                    monkeypatch):
        monkeypatch.delenv("SAGRADA_CRUX", raising=False)
        monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
        out = json.loads(server_module.crux_status())
        assert "SAGRADA_CRUX" in out["error"]

    def test_bad_env_path_is_an_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SAGRADA_CRUX", str(tmp_path / "nope.crux"))
        out = json.loads(server_module.repo_asof("x", "2026-01-01"))
        assert "does not exist" in out["error"]
