"""ReasoningTracker — high-level API for tracking reasoning state.

Wraps PyKnowledgeState with persistence, classification, and extraction.
Generalized version of EvolutionService from evolution.py.

Usage:
    tracker = ReasoningTracker("/path/to/project")
    tracker.init()
    result = tracker.track("auth_method", "JWT-based authentication")
    print(tracker.status())
"""

import logging
import os
from typing import Dict, List, Optional

from .config import (
    ClassifiedDecision,
    Decision,
    StatusReport,
    TrackerConfig,
    TrackResult,
)
from .decision_extractor import DecisionExtractor
from .persistence import get_backend
from .persistence.base import PersistenceBackend
from .project import get_project_path
from .state_summarizer import StateSummarizer

logger = logging.getLogger(__name__)


def _import_vke():
    """Lazy import of VKE engine."""
    try:
        from sagrada import PyKnowledgeState
        return PyKnowledgeState
    except ImportError:
        logger.warning("sagrada not installed — VKE features disabled")
        return None


def _import_pipeline():
    """Lazy import of classification pipeline."""
    try:
        from sagrada_classify.pipeline import (
            ClassificationPipeline,
            normalize_term,
        )
        from sagrada_classify.config import PipelineConfig
        return ClassificationPipeline, PipelineConfig, normalize_term
    except ImportError:
        return None, None, None


class ReasoningTracker:
    """High-level API for tracking reasoning state.

    Wraps PyKnowledgeState with persistence, auto-classification,
    and decision extraction. Operates on a project directory with
    a .sagrada/ subdirectory.

    Example:
        tracker = ReasoningTracker("/path/to/project")
        tracker.init()
        result = tracker.track("auth_method", "JWT-based authentication")
        print(tracker.status())
    """

    def __init__(
        self,
        project_path: Optional[str] = None,
        backend: Optional[PersistenceBackend] = None,
        config: Optional[TrackerConfig] = None,
    ):
        """Initialize tracker.

        Args:
            project_path: Path to project root. Auto-discovers if None.
            backend: Custom persistence backend. Uses JsonFileBackend if None.
            config: Tracker configuration. Uses defaults if None.
        """
        self.config = config or TrackerConfig()
        self.project_path = get_project_path(
            override=project_path, sagrada_dir=self.config.sagrada_dir
        )
        # Backend selection: explicit `backend` arg wins; else $SAGRADA_BACKEND
        # overrides config.backend_type (the documented switch); else config
        # default ("json_file"). Both stay inside .sagrada/ — "we never see it".
        self.backend = backend or get_backend(
            os.environ.get("SAGRADA_BACKEND") or self.config.backend_type,
            str(self.project_path),
            sagrada_dir=self.config.sagrada_dir,
        )
        self.summarizer = StateSummarizer()
        self.extractor = DecisionExtractor()

        # Lazy-loaded
        self._PyKnowledgeState = None
        self._battery = None
        self._normalize_term = None
        self._state = None

    @property
    def PyKnowledgeState(self):
        if self._PyKnowledgeState is None:
            self._PyKnowledgeState = _import_vke()
        return self._PyKnowledgeState

    @property
    def battery(self):
        """The swappable perception battery (default: local-deberta = zero remote calls).

        Replaces the old hardcoded ML pipeline. Selection comes from config.battery /
        $SAGRADA_BATTERY; the battery exposes the same `.classify(term, def, existing)`
        surface the operator consumes. None → the deterministic Jaccard floor.
        """
        if self._battery is None and self.config.enable_ml_pipeline:
            try:
                from .battery import get_battery
                self._battery = get_battery(
                    getattr(self.config, "battery", "local-deberta"),
                    llm_model=getattr(self.config, "llm_model", "gpt-4o-mini"),
                    api_key=getattr(self.config, "llm_api_key", None),
                    embedding_model=self.config.embedding_model,
                    nli_model=self.config.nli_model,
                )
                _, _, normalize = _import_pipeline()
                self._normalize_term = normalize
            except Exception as e:
                logger.warning(f"Failed to initialize battery '{getattr(self.config,'battery','?')}': {e}")
        return self._battery

    # ── Lifecycle ──

    def init(self, project_name: str = "") -> None:
        """Initialize a new project. Creates .sagrada/ directory."""
        self.backend.init_project(project_name or self.config.project_name)

    # ── Core Operations ──

    def track(self, term: str, definition: str, source: str = "user") -> TrackResult:
        """Track a decision. Auto-classifies as assert/refine/revise.

        Args:
            term: Short label for the decision (e.g., "auth_method").
            definition: Full definition or description.
            source: Origin of the decision ("user", "ai", "system").

        Returns:
            TrackResult with classification, confidence, record.
        """
        state = self._load_state()
        if state is None:
            raise RuntimeError(
                "Sagrada engine not available. Install with: pip install sagrada"
            )

        result = self._classify_and_apply(state, term, definition)
        if result is None:
            raise RuntimeError(f"Failed to track decision '{term}'")

        new_state = result["new_state"]
        self._save_state(new_state)
        self._state = new_state

        record = result["record"]
        coherence_impact = self._detect_coherence_impact(state, new_state)

        return TrackResult(
            term=term,
            definition=definition,
            classification=result["classification"],
            confidence=result["confidence"],
            method=result["method"],
            record=record if isinstance(record, dict) else {},
            coherence_impact=coherence_impact,
            state_hash=new_state.state_hash(),
        )

    def track_from_text(self, text: str, source: str = "ai") -> List[TrackResult]:
        """Extract decisions from free text, then track each one.

        Args:
            text: Free text from AI coding tool output.
            source: Origin of the text.

        Returns:
            List of TrackResult for each extracted decision.
        """
        decisions = self.extractor.extract_decisions(text)
        results = []
        for decision in decisions:
            try:
                result = self.track(decision.term, decision.definition, source)
                results.append(result)
            except Exception as e:
                logger.warning(f"Failed to track extracted decision '{decision.term}': {e}")
        return results

    def retract(self, term: str) -> TrackResult:
        """Retract a decision by term.

        Args:
            term: The decision term to retract.

        Returns:
            TrackResult for the retraction.
        """
        state = self._load_state()
        if state is None:
            raise RuntimeError("Sagrada engine not available.")

        try:
            new_state = state.apply_retract(term)
        except Exception as e:
            raise RuntimeError(f"Failed to retract '{term}': {e}")

        record = new_state.last_record() or {}
        self._save_state(new_state)
        self._state = new_state

        return TrackResult(
            term=term,
            definition="",
            classification="retract",
            confidence=1.0,
            method="explicit",
            record=record if isinstance(record, dict) else {},
            state_hash=new_state.state_hash(),
        )

    def relate(self, from_term: str, to_term: str, relation_type: str) -> TrackResult:
        """Add a relation between two decisions.

        Args:
            from_term: Source decision term.
            to_term: Target decision term.
            relation_type: One of "derives_from", "contradicts", "exemplifies",
                          "tension", "subsumes", "enables".

        Returns:
            TrackResult for the relation.
        """
        state = self._load_state()
        if state is None:
            raise RuntimeError("Sagrada engine not available.")

        try:
            new_state = state.apply_relate(from_term, to_term, relation_type)
        except Exception as e:
            raise RuntimeError(
                f"Failed to relate '{from_term}' -> '{to_term}': {e}"
            )

        record = new_state.last_record() or {}
        self._save_state(new_state)
        self._state = new_state

        return TrackResult(
            term=from_term,
            definition=f"{relation_type} -> {to_term}",
            classification="relate",
            confidence=1.0,
            method="explicit",
            record=record if isinstance(record, dict) else {},
            state_hash=new_state.state_hash(),
        )

    # ── Queries ──

    def status(self) -> StatusReport:
        """Get full reasoning state status.

        Returns:
            StatusReport with concept count, coherence, direction, etc.
        """
        state = self._load_state()
        meta = self.backend.load_metadata() or {}

        if state is None:
            return StatusReport(
                project_name=meta.get("project_name", ""),
                concept_count=0,
                relation_count=0,
                record_count=0,
                state_hash="",
                coherence_score=0.0,
                direction="Unknown",
            )

        coherence = {}
        try:
            coherence = state.coherence_report()
        except Exception:
            pass

        direction_report = {}
        try:
            direction_report = state.epistemic_direction_report()
        except Exception:
            pass

        contradictions = []
        for c in coherence.get("unresolved_contradictions", []):
            if isinstance(c, (list, tuple)) and len(c) >= 2:
                contradictions.append((c[0], c[1]))

        recent = []
        try:
            all_recs = list(state.all_records())
            recent = all_recs[-5:] if len(all_recs) > 5 else all_recs
        except Exception:
            pass

        return StatusReport(
            project_name=meta.get("project_name", ""),
            concept_count=state.concept_count(),
            relation_count=state.relation_count(),
            record_count=state.record_count(),
            state_hash=state.state_hash(),
            coherence_score=coherence.get("coherence_score", 0.0),
            direction=direction_report.get("direction", "Unknown"),
            contradictions=contradictions,
            recent_changes=recent,
        )

    def coherence(self) -> dict:
        """Get coherence report.

        Returns:
            Dict with coherence_score, is_equilibrium, unresolved_contradictions.
        """
        state = self._load_state()
        if state is None:
            return {"coherence_score": 0.0, "is_equilibrium": True, "unresolved_contradictions": []}
        try:
            return dict(state.coherence_report())
        except Exception as e:
            return {"error": str(e)}

    def history(self, term: Optional[str] = None) -> List[dict]:
        """Get evolution history.

        Args:
            term: If provided, history for this term only. Otherwise all records.

        Returns:
            List of record dicts.
        """
        state = self._load_state()
        if state is None:
            return []
        try:
            if term:
                return list(state.concept_history(term))
            return list(state.all_records())
        except Exception:
            return []

    def get_decision(self, term: str) -> Optional[Decision]:
        """Get a tracked decision by term.

        Args:
            term: Decision term to look up.

        Returns:
            Decision object or None if not found.
        """
        state = self._load_state()
        if state is None:
            return None

        definition = state.get_concept_definition(term)
        if definition is None:
            return None

        concept_id = state.get_concept_id(term) or ""

        stability = None
        try:
            stability = dict(state.concept_stability_report(term))
        except Exception:
            pass

        history = []
        try:
            history = list(state.concept_history(term))
        except Exception:
            pass

        return Decision(
            term=term,
            definition=definition,
            concept_id=concept_id,
            classification="",  # Not stored on the decision itself
            stability=stability,
            history=history,
        )

    def decisions(self) -> List[Decision]:
        """List all tracked decisions.

        Returns:
            List of Decision objects.
        """
        state = self._load_state()
        if state is None:
            return []

        result = []
        for term in state.concept_terms():
            decision = self.get_decision(term)
            if decision is not None:
                result.append(decision)
        return result

    def context_summary(self, max_concepts: int = 20) -> str:
        """Get a concise summary for LLM context injection.

        Args:
            max_concepts: Maximum concepts to include.

        Returns:
            Human-readable summary string.
        """
        state = self._load_state()
        if state is None:
            return "No reasoning state available."
        return self.summarizer.summarize(state, max_concepts=max_concepts)

    # ── Verification ──

    def verify(self) -> dict:
        """Verify cryptographic chain integrity.

        Returns:
            Dict with verified (bool), record_count, state_hash.
        """
        state = self._load_state()
        if state is None:
            return {"verified": False, "error": "No state available"}
        try:
            valid = state.verify_chain_and_continuity()
            return {
                "verified": valid,
                "record_count": state.record_count(),
                "state_hash": state.state_hash(),
            }
        except Exception as e:
            return {"verified": False, "error": str(e)}

    def diff(self, since_record: int = 0) -> str:
        """Get a summary of changes since a record index.

        Args:
            since_record: Record index to diff from.

        Returns:
            Human-readable diff summary.
        """
        state = self._load_state()
        if state is None:
            return "No state available."
        return self.summarizer.summarize_changes(state, since_record)

    # ── Internal ──

    def _load_state(self):
        """Load state from persistence backend. Caches in self._state."""
        if self._state is not None:
            return self._state

        PyKS = self.PyKnowledgeState
        if PyKS is None:
            return None

        records_json = self.backend.load_state()
        if records_json is None:
            # Empty state
            self._state = PyKS()
            return self._state

        try:
            self._state = PyKS.from_records_json(records_json)
            return self._state
        except Exception as e:
            logger.error(f"Failed to load state from records: {e}")
            return None

    def _save_state(self, state) -> None:
        """Persist state to backend."""
        try:
            state_json = state.state_to_json()
            records_json = state.records_to_json()
            metadata = {
                "concept_count": state.concept_count(),
                "relation_count": state.relation_count(),
                "record_count": state.record_count(),
                "state_hash": state.state_hash(),
            }
            self.backend.save_state("default", state_json, records_json, metadata)
        except Exception as e:
            logger.error(f"Failed to save state: {e}")
            raise

    def _classify_and_apply(self, state, term: str, definition: str) -> Optional[Dict]:
        """Classify a decision and apply the appropriate VKE operation.

        Pattern from evolution.py:267 _classify_and_apply().
        """
        battery = self.battery
        normalize_term = self._normalize_term

        # Build existing concepts dict for the battery
        existing = {}
        if battery is not None and normalize_term is not None:
            for ct in state.concept_terms():
                norm = normalize_term(ct)
                cid = state.get_concept_id(ct)
                cdef = state.get_concept_definition(ct)
                if cid and cdef:
                    existing[norm] = (cid, cdef)

        # Classify via the swappable battery (None → the deterministic Jaccard floor)
        if battery is not None and normalize_term is not None:
            cr = battery.classify(term, definition, existing)
            label = cr.label
            confidence = cr.confidence
            method = cr.method
        else:
            # Fallback to Jaccard baseline
            result = state.classify_extraction(term, definition)
            label = result["classification"]
            confidence = 1.0
            method = "jaccard"

        # Apply operation
        try:
            if label == "assert":
                new_state = state.apply_assert(term, definition)
            elif label == "refine":
                new_state = state.apply_refine(term, definition)
            elif label == "revise":
                new_state = state.apply_revise(term, definition, [term])
            elif label == "reinforce":
                new_state = state.apply_reinforce(term)
            else:
                logger.warning(f"Unknown classification label: {label}")
                return None

            record = new_state.last_record()
            return {
                "new_state": new_state,
                "classification": label,
                "confidence": confidence,
                "method": method,
                "record": record,
            }
        except Exception as e:
            logger.error(f"VKE apply failed for '{term}': {e}")
            return None

    def _detect_coherence_impact(self, old_state, new_state) -> Optional[str]:
        """Detect if a track operation created or resolved contradictions."""
        try:
            old_report = old_state.coherence_report()
            new_report = new_state.coherence_report()
            old_contradictions = len(old_report.get("unresolved_contradictions", []))
            new_contradictions = len(new_report.get("unresolved_contradictions", []))

            if new_contradictions > old_contradictions:
                return "contradiction_created"
            elif new_contradictions < old_contradictions:
                return "contradiction_resolved"
        except Exception:
            pass
        return None

    def reload(self) -> None:
        """Force reload state from persistence backend."""
        self._state = None
