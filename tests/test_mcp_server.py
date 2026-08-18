"""Tests for Sagrada MCP server.

Tests tools and resources directly by calling the handler functions.
Uses a real tracker with temporary project directory.
"""

import json
import os

import pytest

import sagrada_mcp.server as server_module

# Bind the tracker classes THROUGH the server module rather than importing
# `sagrada_tracker` directly. The server resolves real-package-first with a
# vendored fallback (see sagrada_mcp/_vendor/README.md); importing the bare
# name here would (a) fail outright in a standalone clone, where only the
# vendored copy exists, and (b) in a monorepo checkout silently test a
# DIFFERENT copy than the server bound. This way the suite always exercises
# whatever the code under test actually imported.
TrackerConfig = server_module.TrackerConfig
ReasoningTracker = server_module.ReasoningTracker


@pytest.fixture(autouse=True)
def reset_tracker(tmp_path, monkeypatch):
    """Reset global tracker for each test and point to temp dir."""
    server_module._tracker = None
    monkeypatch.setenv("SAGRADA_PROJECT", str(tmp_path))
    monkeypatch.setenv("SAGRADA_NO_ML", "true")
    yield
    server_module._tracker = None


class TestGetTracker:
    def test_auto_creates_tracker(self):
        tracker = server_module._get_tracker()
        assert tracker is not None
        assert tracker.backend.project_exists()

    def test_singleton(self):
        t1 = server_module._get_tracker()
        t2 = server_module._get_tracker()
        assert t1 is t2


class TestTrackDecisionTool:
    def test_track_new(self):
        result = json.loads(server_module.track_decision("auth", "JWT tokens"))
        assert result["status"] == "tracked"
        assert result["classification"] == "assert"
        assert result["term"] == "auth"

    def test_track_refine(self):
        server_module.track_decision("auth", "JWT tokens")
        # Clear cached state to force reload
        server_module._get_tracker().reload()
        result = json.loads(
            server_module.track_decision("auth", "OAuth2 with JWT for stateless auth")
        )
        assert result["status"] == "tracked"
        assert result["classification"] in ("refine", "revise")


class TestTrackFromTextTool:
    def test_extract_and_track(self):
        result = json.loads(
            server_module.track_from_text(
                "Decision: Use PostgreSQL for persistent data storage"
            )
        )
        assert result["tracked"] >= 1

    def test_no_decisions_in_text(self):
        result = json.loads(server_module.track_from_text("Just a regular sentence."))
        assert result["tracked"] == 0


class TestQueryDecisionTool:
    def test_query_existing(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = json.loads(server_module.query_decision("auth"))
        assert result["term"] == "auth"
        assert result["definition"] == "JWT tokens"

    def test_query_nonexistent(self):
        result = json.loads(server_module.query_decision("nonexistent"))
        assert "error" in result


class TestCheckCoherenceTool:
    def test_coherence(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = json.loads(server_module.check_coherence())
        assert "report" in result
        assert "summary" in result

    def test_no_state_is_no_data_never_zero(self, monkeypatch):
        # FALSE-PASS guard: a missing state must read as "no data",
        # never as coherence_score 0.0 ("maximally incoherent").
        tracker = server_module._get_tracker()
        monkeypatch.setattr(tracker, "_load_state", lambda: None)
        result = json.loads(server_module.check_coherence())
        assert result["coherence_score"] is None
        assert result["status"] == "no data"


class TestCheckConsistencyTool:
    def test_nothing_compared_is_unknown_not_consistent(self):
        # Fresh project, no state ingested: the check compared nothing,
        # so it must not answer "consistent": true.
        result = json.loads(server_module.check_consistency(
            "Decision: Use PostgreSQL for storage"))
        assert result["consistent"] == "unknown"
        assert result["checked"] is False
        assert "reason" in result

    def test_ml_pipeline_absent_is_unknown(self):
        # SAGRADA_NO_ML=true (fixture): with state present but no NLI
        # pipeline, nothing is compared -> unknown, never a silent pass.
        server_module.track_decision("db", "Use PostgreSQL")
        server_module._get_tracker().reload()
        result = json.loads(server_module.check_consistency(
            "Decision: db should use MySQL everywhere"))
        assert result["consistent"] == "unknown"
        assert result["checked"] is False


class TestWhatChangedTool:
    def test_returns_json_like_everything_else(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = json.loads(server_module.what_changed(0))
        assert result["since_record"] == 0
        assert isinstance(result["diff"], str) and result["diff"]


class TestGetReasoningStatusTool:
    def test_status(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = json.loads(server_module.get_reasoning_status())
        assert result["concept_count"] == 1


class TestSearchDecisionsTool:
    def test_search_by_term(self):
        server_module.track_decision("auth_method", "JWT")
        server_module.track_decision("database", "PostgreSQL")
        server_module._get_tracker().reload()
        result = json.loads(server_module.search_decisions("auth"))
        assert result["count"] >= 1

    def test_search_no_match(self):
        result = json.loads(server_module.search_decisions("zzzzz"))
        assert result["count"] == 0


class TestGetDecisionHistoryTool:
    def test_history_all(self):
        server_module.track_decision("auth", "JWT")
        server_module._get_tracker().reload()
        result = json.loads(server_module.get_decision_history())
        assert result["count"] >= 1

    def test_history_for_term(self):
        server_module.track_decision("auth", "JWT")
        server_module._get_tracker().reload()
        result = json.loads(server_module.get_decision_history("auth"))
        assert result["count"] >= 1


class TestVerifyChainTool:
    def test_verify(self):
        server_module.track_decision("auth", "JWT")
        server_module._get_tracker().reload()
        result = json.loads(server_module.verify_chain())
        assert result["verified"] is True


class TestRetractDecisionTool:
    def test_retract(self):
        server_module.track_decision("auth", "JWT")
        server_module._get_tracker().reload()
        result = json.loads(server_module.retract_decision("auth"))
        assert result["status"] == "retracted"

    def test_retract_nonexistent(self):
        result = json.loads(server_module.retract_decision("nonexistent"))
        assert "error" in result


class TestResources:
    def test_state_summary(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        summary = server_module.state_summary()
        assert "auth" in summary

    def test_all_decisions_resource(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = server_module.all_decisions()
        assert "auth" in result
        assert "JWT" in result

    def test_contradictions_resource(self):
        server_module.track_decision("auth", "JWT tokens")
        server_module._get_tracker().reload()
        result = server_module.contradictions()
        assert "Coherence" in result

    def test_empty_state_resources(self):
        summary = server_module.state_summary()
        assert "No" in summary or "available" in summary.lower()
