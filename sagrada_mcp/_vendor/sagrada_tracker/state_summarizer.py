"""State summarizer — converts VKE state to concise text for LLM context injection.

Used by:
- Tier 1 MCP server (resource: sagrada://state/summary)
- Tier 2 streaming analyzer (feedback during analysis)
- Tier 3 inference loop (state injected between generation steps)

Reference: evolution.py:613 format_enrichment_for_prompt()
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


def _bucket_count(v) -> int:
    """How many items a diff bucket holds, whichever shape the engine returned.

    `range_diff` is not uniform: concept buckets come back as lists of names, relation
    buckets as bare counts. Anything that consumes it has to accept both or it dies on
    the first state with a relation in it."""
    if v is None:
        return 0
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    try:
        return len(v)
    except TypeError:
        return 0


class StateSummarizer:
    """Generate concise summaries of VKE state for LLM context injection."""

    def summarize(self, state, max_concepts: int = 20) -> str:
        """Full state summary: concepts, relations, coherence, direction.

        Args:
            state: PyKnowledgeState instance.
            max_concepts: Maximum concepts to list individually.

        Returns:
            Human-readable summary suitable for LLM context.
        """
        lines = []

        concept_count = state.concept_count()
        relation_count = state.relation_count()
        record_count = state.record_count()

        if concept_count == 0:
            return "No decisions tracked yet."

        lines.append(
            f"Reasoning State: {concept_count} decisions, "
            f"{relation_count} relations, {record_count} records"
        )

        # Coherence
        try:
            coherence = state.coherence_report()
            score = coherence.get("coherence_score", 0.0)
            is_eq = coherence.get("is_equilibrium", False)
            contradictions = coherence.get("unresolved_contradictions", [])

            lines.append(f"Coherence: {score:.2f}/1.00" + (" (equilibrium)" if is_eq else ""))

            if contradictions:
                lines.append(f"Contradictions ({len(contradictions)}):")
                for c in contradictions[:5]:
                    if isinstance(c, (list, tuple)) and len(c) >= 2:
                        lines.append(f"  - {c[0]} vs {c[1]}")
        except Exception as e:
            logger.debug(f"Coherence report failed: {e}")

        # Direction
        try:
            direction = state.epistemic_direction_report()
            d = direction.get("direction", "Unknown")
            lines.append(f"Direction: {d}")
        except Exception as e:
            logger.debug(f"Direction report failed: {e}")

        # Concepts
        terms = state.concept_terms()
        display_terms = terms[:max_concepts]
        lines.append(f"\nDecisions ({len(terms)}):")
        for term in display_terms:
            defn = state.get_concept_definition(term)
            if defn:
                # Truncate long definitions
                if len(defn) > 100:
                    defn = defn[:97] + "..."
                lines.append(f"  - {term}: {defn}")
            else:
                lines.append(f"  - {term}")

        if len(terms) > max_concepts:
            lines.append(f"  ... and {len(terms) - max_concepts} more")

        return "\n".join(lines)

    def summarize_for_decision(self, state, term: str) -> str:
        """Focused summary relevant to a specific decision.

        Includes the decision's definition, stability, relations, and any conflicts.
        """
        lines = []

        defn = state.get_concept_definition(term)
        if defn is None:
            return f"Decision '{term}' not found in state."

        lines.append(f"Decision: {term}")
        lines.append(f"Definition: {defn}")

        # Stability
        try:
            stability = state.concept_stability_report(term)
            version = stability.get("semantic_version", {})
            major = version.get("major", 0)
            minor = version.get("minor", 0)
            volatility = stability.get("volatility", 0.0)
            since = stability.get("records_since_last_change", 0)

            lines.append(f"Version: {major}.{minor} (volatility: {volatility:.2f})")
            lines.append(f"Stable for: {since} records")

            arc = stability.get("definition_arc", [])
            if arc and len(arc) > 1:
                lines.append("Evolution arc:")
                for step in arc[-5:]:  # Last 5 steps
                    op = step.get("operation_type", "?")
                    d = step.get("definition", "")
                    if d and len(d) > 80:
                        d = d[:77] + "..."
                    lines.append(f"  [{op}] {d}")
        except Exception as e:
            logger.debug(f"Stability report failed for {term}: {e}")

        # Argumentation status
        try:
            arg = state.argumentation_status_report()
            attacked = arg.get("attacked", [])
            grounded = arg.get("grounded_extension", [])

            if term in attacked:
                lines.append("Status: ATTACKED (has unresolved contradictions)")
            elif term in grounded:
                lines.append("Status: Grounded (defensible)")
            else:
                lines.append("Status: Uncontested")
        except Exception as e:
            logger.debug(f"Argumentation report failed: {e}")

        return "\n".join(lines)

    def summarize_changes(self, state, since_record: int) -> str:
        """Summary of changes since a specific record index.

        Uses state.range_diff() for the diff.
        """
        record_count = state.record_count()
        if record_count == 0:
            return "No records."

        if since_record >= record_count:
            return "No changes since the specified record."

        try:
            diff = state.range_diff(since_record, record_count - 1)
        except Exception as e:
            return f"Could not compute diff: {e}"

        lines = [f"Changes since record {since_record} (current: {record_count - 1}):"]

        added = diff.get("concepts_added", [])
        removed = diff.get("concepts_removed", [])
        modified = diff.get("concepts_modified", [])

        if added:
            lines.append(f"  Added ({len(added)}): {', '.join(str(a) for a in added[:5])}")
        if removed:
            lines.append(f"  Removed ({len(removed)}): {', '.join(str(r) for r in removed[:5])}")
        if modified:
            lines.append(f"  Modified ({len(modified)}): {', '.join(str(m) for m in modified[:5])}")

        if not added and not removed and not modified:
            lines.append("  No concept changes.")

        # `range_diff` returns the CONCEPT buckets as lists and the RELATION buckets as
        # counts (verified against the engine: concepts_added -> list, relations_added ->
        # int). Calling len() on the int raised TypeError, so `what_changed` crashed on
        # any state that had ever added a relation — i.e. on every non-trivial record.
        # Measured on this repo's own 118-record state: 7 relations, tool dead.
        rel_added = _bucket_count(diff.get("relations_added"))
        rel_removed = _bucket_count(diff.get("relations_removed"))
        if rel_added:
            lines.append(f"  Relations added: {rel_added}")
        if rel_removed:
            lines.append(f"  Relations removed: {rel_removed}")

        return "\n".join(lines)

    def coherence_summary(self, state) -> str:
        """Focused summary on contradictions, argumentation, and convergence."""
        lines = []

        try:
            coherence = state.coherence_report()
            score = coherence.get("coherence_score", 0.0)
            is_eq = coherence.get("is_equilibrium", False)
            contradictions = coherence.get("unresolved_contradictions", [])

            lines.append(f"Coherence Score: {score:.2f}/1.00")
            lines.append(f"Equilibrium: {'Yes' if is_eq else 'No'}")

            if contradictions:
                lines.append(f"Unresolved Contradictions ({len(contradictions)}):")
                for c in contradictions:
                    if isinstance(c, (list, tuple)) and len(c) >= 2:
                        lines.append(f"  - {c[0]} conflicts with {c[1]}")
            else:
                lines.append("No contradictions.")
        except Exception as e:
            lines.append(f"Coherence analysis unavailable: {e}")

        # Argumentation
        try:
            arg = state.argumentation_status_report()
            attacked = arg.get("attacked", [])
            grounded = arg.get("grounded_extension", [])

            if attacked:
                lines.append(f"Attacked decisions ({len(attacked)}): {', '.join(attacked[:5])}")
            lines.append(f"Grounded extension: {len(grounded)} decisions defensible")
        except Exception as e:
            logger.debug(f"Argumentation report failed: {e}")

        # Direction
        try:
            direction = state.epistemic_direction_report()
            d = direction.get("direction", "Unknown")
            trend = direction.get("trend", [])
            lines.append(f"Direction: {d}")
            if trend:
                recent = [t.get("direction", "?") for t in trend[-3:]]
                lines.append(f"Recent trend: {' -> '.join(recent)}")
        except Exception as e:
            logger.debug(f"Direction report failed: {e}")

        return "\n".join(lines)
