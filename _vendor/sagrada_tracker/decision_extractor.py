"""Decision extractor — extracts design decisions from AI coding tool output.

Strategy v1: Pattern-based extraction using regex for common decision language.
Strategy v2 (future): Embedding-based matching using ConceptMatcher.

Reference: concept_matcher.py:158 match_and_classify()
"""

import logging
import re
from typing import Dict, List, Optional, Tuple

from .config import ClassifiedDecision, ExtractedDecision

logger = logging.getLogger(__name__)

# Patterns that indicate a design decision in AI coding output.
# Each pattern has a named group "decision" capturing the decision text.
DECISION_PATTERNS = [
    # Explicit decision markers
    r"(?:Decision|Architecture|Pattern|Approach|Strategy|Convention):\s*(?P<decision>.+?)(?:\n|$)",
    # Action statements
    r"(?:I'll|I will|We'll|We should|Let's|We need to|Going to)\s+(?:use|implement|add|create|build|set up|configure)\s+(?P<decision>.+?)(?:\.|,\s*(?:because|since|so|which)|$)",
    # Choice statements
    r"(?:Using|Choosing|Going with|Opting for|Picking)\s+(?P<decision>.+?)(?:\s+(?:for|because|since|as|over)|\.|\n|$)",
    # "The approach is" style
    r"(?:The (?:approach|plan|solution|strategy|design) is(?: to)?)\s+(?P<decision>.+?)(?:\.|$)",
]

# Compiled patterns
_COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in DECISION_PATTERNS]

# Minimum decision text length to avoid noise
MIN_DECISION_LENGTH = 10

# Stop words that indicate the text is not a real decision
NOISE_WORDS = {"the", "a", "an", "this", "that", "it", "is", "are", "was", "were"}


def _extract_term_from_decision(decision_text: str) -> Tuple[str, str]:
    """Extract a short term and full definition from decision text.

    Heuristic: if text contains a colon, split on first colon.
    Otherwise, take the first 2-5 words as the term.

    Returns:
        (term, definition) tuple.
    """
    text = decision_text.strip()

    # Colon-separated: "jwt_auth: JWT-based authentication with middleware"
    if ":" in text:
        parts = text.split(":", 1)
        term = parts[0].strip()
        definition = parts[1].strip()
        if len(term) > 0 and len(definition) > 0:
            return _normalize_term(term), definition

    # Otherwise: first N words as term, full text as definition
    words = text.split()
    if len(words) <= 5:
        term = "_".join(w.lower() for w in words[:3])
    else:
        # Take first 2-3 meaningful words
        meaningful = [w for w in words if w.lower() not in NOISE_WORDS]
        term = "_".join(w.lower() for w in meaningful[:3])

    return term, text


def _normalize_term(term: str) -> str:
    """Normalize a term for use as a concept label.

    Converts to lowercase, replaces spaces/hyphens with underscores,
    removes non-alphanumeric characters.
    """
    term = term.lower().strip()
    term = re.sub(r"[\s\-]+", "_", term)
    term = re.sub(r"[^\w]", "", term)
    return term


class DecisionExtractor:
    """Extract design decisions from AI coding tool output.

    Uses pattern-based extraction (v1) to find decision-like statements,
    then optionally classifies them against existing VKE state.
    """

    def __init__(self, additional_patterns: Optional[List[str]] = None):
        """Initialize extractor.

        Args:
            additional_patterns: Extra regex patterns with named group "decision".
        """
        self.patterns = list(_COMPILED_PATTERNS)
        if additional_patterns:
            for p in additional_patterns:
                self.patterns.append(re.compile(p, re.IGNORECASE | re.MULTILINE))

    def extract_decisions(self, text: str) -> List[ExtractedDecision]:
        """Extract decision-like statements from free text.

        Args:
            text: Free text from AI coding tool output.

        Returns:
            List of ExtractedDecision objects.
        """
        if not text or len(text.strip()) < MIN_DECISION_LENGTH:
            return []

        decisions = []
        seen_terms = set()

        for pattern in self.patterns:
            for match in pattern.finditer(text):
                decision_text = match.group("decision").strip()

                # Filter noise
                if len(decision_text) < MIN_DECISION_LENGTH:
                    continue

                term, definition = _extract_term_from_decision(decision_text)

                if not term or term in seen_terms:
                    continue
                seen_terms.add(term)

                decisions.append(
                    ExtractedDecision(
                        term=term,
                        definition=definition,
                        source_text=match.group(0).strip(),
                        confidence=0.8,
                        extraction_method="pattern",
                    )
                )

        return decisions

    def extract_inline(self, text: str) -> Optional[ExtractedDecision]:
        """Extract a decision from inline "term: definition" format.

        Used by CLI: `sagrada track "jwt_auth: JWT-based authentication"`

        Args:
            text: Inline decision text in "term: definition" format.

        Returns:
            ExtractedDecision or None if format doesn't match.
        """
        text = text.strip()
        if ":" not in text:
            return None

        term, definition = text.split(":", 1)
        term = _normalize_term(term.strip())
        definition = definition.strip()

        if not term or not definition:
            return None

        return ExtractedDecision(
            term=term,
            definition=definition,
            source_text=text,
            confidence=1.0,
            extraction_method="inline",
        )

    def classify_against_state(
        self,
        decisions: List[ExtractedDecision],
        state,
        pipeline=None,
    ) -> List[ClassifiedDecision]:
        """Classify extracted decisions against existing VKE state.

        Uses the classification pipeline if available, otherwise falls back
        to the Jaccard baseline in the Rust engine.

        Args:
            decisions: Extracted decisions to classify.
            state: PyKnowledgeState instance.
            pipeline: Optional ClassificationPipeline instance (for ML classification).

        Returns:
            List of ClassifiedDecision objects.
        """
        results = []

        for decision in decisions:
            classified = self._classify_one(decision, state, pipeline)
            results.append(classified)

        return results

    def _classify_one(
        self,
        decision: ExtractedDecision,
        state,
        pipeline=None,
    ) -> ClassifiedDecision:
        """Classify a single decision against state."""
        term = decision.term
        definition = decision.definition

        if pipeline is not None:
            try:
                # Build existing concepts dict for pipeline
                existing = self._build_existing_concepts(state, pipeline)
                from sagrada_classify.pipeline import normalize_term

                cr = pipeline.classify(term, definition, existing)
                return ClassifiedDecision(
                    extracted=decision,
                    classification=cr.label,
                    matched_term=term if cr.label != "assert" else None,
                    similarity=cr.similarity,
                    method=cr.method,
                )
            except ImportError:
                logger.debug("sagrada_classify not available, falling back to Jaccard")
            except Exception as e:
                logger.warning(f"Pipeline classification failed: {e}")

        # Fallback: Jaccard baseline from Rust engine
        try:
            result = state.classify_extraction(term, definition)
            label = result.get("classification", "assert")
            similarity = result.get("similarity")
            return ClassifiedDecision(
                extracted=decision,
                classification=label,
                matched_term=term if label != "assert" else None,
                similarity=similarity,
                method="jaccard",
            )
        except Exception as e:
            logger.debug(f"Jaccard classification failed: {e}")
            # Default to assert if all else fails
            return ClassifiedDecision(
                extracted=decision,
                classification="assert",
                method="fallback",
            )

    @staticmethod
    def _build_existing_concepts(state, pipeline) -> Dict[str, Tuple[str, str]]:
        """Build existing concepts dict for pipeline classification."""
        existing = {}
        try:
            from sagrada_classify.pipeline import normalize_term

            for ct in state.concept_terms():
                norm = normalize_term(ct)
                cid = state.get_concept_id(ct)
                cdef = state.get_concept_definition(ct)
                if cid and cdef:
                    existing[norm] = (cid, cdef)
        except ImportError:
            pass
        return existing
