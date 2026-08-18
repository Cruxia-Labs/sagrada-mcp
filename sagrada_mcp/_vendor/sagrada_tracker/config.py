"""Configuration and data types for ReasoningTracker."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class TrackerConfig:
    """Configuration for ReasoningTracker."""

    project_name: str = ""
    backend_type: str = "json_file"  # "json_file" | "sqlite"
    sagrada_dir: str = ".sagrada"
    enable_ml_pipeline: bool = True  # Use ML classification if available
    enable_extraction: bool = True  # Auto-extract decisions from text
    auto_relate: bool = False  # Auto-discover relations between decisions
    embedding_model: str = "all-MiniLM-L6-v2"
    nli_model: str = "cross-encoder/nli-deberta-v3-base"
    # Swappable perception battery (sagrada_tracker/battery.py).
    # "local-deberta" (DEFAULT) = embedding + NLI only, ZERO remote calls ("we never see it").
    # "byok-llm" = adds an LLM cascade for ambiguous cases, using your key.
    battery: str = "local-deberta"
    llm_model: str = "gpt-4o-mini"  # only used by byok-llm
    llm_api_key: Optional[str] = None  # only used by byok-llm (else SAGRADA_LLM_API_KEY / OPENAI_API_KEY)


@dataclass
class TrackResult:
    """Result of tracking a decision."""

    term: str
    definition: str
    classification: str  # "assert" | "refine" | "revise" | "reinforce"
    confidence: float
    method: str  # "term_lookup" | "embedding" | "nli" | "jaccard"
    record: Dict
    coherence_impact: Optional[str] = None  # "contradiction_created" | "contradiction_resolved"
    state_hash: str = ""


@dataclass
class StatusReport:
    """Full status of reasoning state."""

    project_name: str
    concept_count: int
    relation_count: int
    record_count: int
    state_hash: str
    coherence_score: float
    direction: str  # "Broadening" | "Deepening" | "Restructuring"
    contradictions: List[Tuple[str, str]] = field(default_factory=list)
    recent_changes: List[Dict] = field(default_factory=list)


@dataclass
class Decision:
    """A tracked design decision."""

    term: str
    definition: str
    concept_id: str
    classification: str  # How it entered: assert/refine/revise
    stability: Optional[Dict] = None
    relations: List[Dict] = field(default_factory=list)
    history: List[Dict] = field(default_factory=list)


@dataclass
class ExtractedDecision:
    """A decision extracted from free text."""

    term: str
    definition: str
    source_text: str  # Original text fragment the decision was extracted from
    confidence: float = 1.0
    extraction_method: str = "pattern"  # "pattern" | "embedding" | "llm"


@dataclass
class ClassifiedDecision:
    """A decision that has been extracted and classified against existing state."""

    extracted: ExtractedDecision
    classification: str  # "assert" | "refine" | "revise" | "reinforce"
    matched_term: Optional[str] = None  # Existing term this matches (None for assert)
    similarity: Optional[float] = None
    method: str = "jaccard"
