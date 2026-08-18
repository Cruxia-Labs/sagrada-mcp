"""JSON file persistence backend for ReasoningTracker.

Stores state in a .sagrada/ directory structure:
    .sagrada/
        meta.json       - Project metadata (name, counts, hash, version)
        state.json      - Full KnowledgeState JSON
        records.json    - EvolutionRecords JSON array
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .base import PersistenceBackend


class JsonFileBackend(PersistenceBackend):
    """JSON file persistence backend.

    Stores state files in a .sagrada/ directory within the project root.
    Simple, no dependencies, good for single-user CLI and dogfooding.
    """

    def __init__(self, project_path: str, sagrada_dir: str = ".sagrada"):
        """Initialize backend.

        Args:
            project_path: Path to project root directory.
            sagrada_dir: Name of the sagrada directory (default: .sagrada).
        """
        self.project_path = Path(project_path).resolve()
        self.sagrada_dir = self.project_path / sagrada_dir

    @property
    def meta_path(self) -> Path:
        return self.sagrada_dir / "meta.json"

    @property
    def state_path(self) -> Path:
        return self.sagrada_dir / "state.json"

    @property
    def records_path(self) -> Path:
        return self.sagrada_dir / "records.json"

    def _ensure_dir(self) -> None:
        """Create .sagrada/ directory if it doesn't exist."""
        self.sagrada_dir.mkdir(parents=True, exist_ok=True)

    def init_project(self, project_name: str = "") -> None:
        """Initialize a new project directory.

        Creates .sagrada/ with empty state files.
        """
        self._ensure_dir()

        if not self.meta_path.exists():
            meta = {
                "project_name": project_name or self.project_path.name,
                "concept_count": 0,
                "relation_count": 0,
                "record_count": 0,
                "state_hash": "",
                "version": 0,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last_updated": datetime.now(timezone.utc).isoformat(),
            }
            self.meta_path.write_text(json.dumps(meta, indent=2))

        if not self.records_path.exists():
            self.records_path.write_text("[]")

    def load_state(self, project_id: str = "default") -> Optional[str]:
        """Load records JSON for the project.

        project_id is ignored for JsonFileBackend (single project per directory).
        """
        if not self.records_path.exists():
            return None
        content = self.records_path.read_text().strip()
        if not content or content == "[]":
            return None
        return content

    def save_state(
        self, project_id: str, state_json: str, records_json: str, metadata: Dict
    ) -> None:
        """Save state and records to JSON files."""
        self._ensure_dir()

        # Write records
        self.records_path.write_text(records_json)

        # Write state
        self.state_path.write_text(state_json)

        # Update metadata
        existing_meta = self._load_meta_dict()
        existing_meta.update(
            {
                "concept_count": metadata.get("concept_count", 0),
                "relation_count": metadata.get("relation_count", 0),
                "record_count": metadata.get("record_count", 0),
                "state_hash": metadata.get("state_hash", ""),
                "version": existing_meta.get("version", 0) + 1,
                "last_updated": datetime.now(timezone.utc).isoformat(),
            }
        )
        self.meta_path.write_text(json.dumps(existing_meta, indent=2))

    def load_metadata(self, project_id: str = "default") -> Optional[Dict]:
        """Load project metadata."""
        if not self.meta_path.exists():
            return None
        return self._load_meta_dict()

    def list_projects(self) -> List[Dict]:
        """List projects. For JsonFileBackend, returns the single project."""
        meta = self.load_metadata()
        if meta is None:
            return []
        return [meta]

    def project_exists(self, project_id: str = "default") -> bool:
        """Check if .sagrada/ exists with valid metadata."""
        return self.meta_path.exists()

    def _load_meta_dict(self) -> Dict:
        """Load metadata dict from file."""
        try:
            return json.loads(self.meta_path.read_text())
        except (json.JSONDecodeError, FileNotFoundError):
            return {}
