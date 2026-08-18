"""Abstract persistence backend for ReasoningTracker state."""

from abc import ABC, abstractmethod
from typing import Dict, List, Optional


class PersistenceBackend(ABC):
    """Abstract persistence for reasoning state.

    Implementations store VKE records JSON and metadata per project.
    The ReasoningTracker reconstructs PyKnowledgeState from records
    using PyKnowledgeState.from_records_json().
    """

    @abstractmethod
    def load_state(self, project_id: str) -> Optional[str]:
        """Load records JSON for a project.

        Returns:
            Records JSON string, or None if project not found.
        """

    @abstractmethod
    def save_state(
        self, project_id: str, state_json: str, records_json: str, metadata: Dict
    ) -> None:
        """Save state and records JSON with metadata.

        Args:
            project_id: Project identifier.
            state_json: Serialized KnowledgeState JSON.
            records_json: Serialized EvolutionRecords JSON.
            metadata: Dict with concept_count, state_hash, record_count, version.
        """

    @abstractmethod
    def load_metadata(self, project_id: str) -> Optional[Dict]:
        """Load project metadata without full state.

        Returns:
            Dict with project_name, concept_count, state_hash, record_count,
            version, last_updated. Or None if not found.
        """

    @abstractmethod
    def list_projects(self) -> List[Dict]:
        """List all tracked projects with summary metadata."""

    @abstractmethod
    def project_exists(self, project_id: str) -> bool:
        """Check if a project exists in this backend."""
