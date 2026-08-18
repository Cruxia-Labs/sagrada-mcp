"""SQLite persistence backend for ReasoningTracker.

A durable, single-file mirror of JsonFileBackend. State lives in one SQLite
database inside the project's .sagrada/ directory:

    .sagrada/
        sagrada.db   - one row per project (state + records blobs + metadata)

Design (per the dogfood plan, Piece 3): JSON-blob-at-rest. We store the SAME
canonical records/state JSON the engine emits, keyed by project_id, plus the
metadata columns JsonFileBackend tracks. No schema is imposed on the belief
graph itself — the engine remains the single source of truth for record shape;
SQLite only gives us a transactional, single-file store that "never leaves the
machine" ("we never see it"). Decompose into per-record rows only if queries
ever demand it; today nothing does.

Why SQLite over the JSON files: atomic writes (no half-written records.json on
a crash mid-save), a single file to back up / sync, and free multi-project
support in one store (list_projects returns every row). The on-disk footprint
and the public contract are otherwise identical to JsonFileBackend.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .base import PersistenceBackend

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    project_id     TEXT PRIMARY KEY,
    project_name   TEXT NOT NULL DEFAULT '',
    state_json     TEXT,
    records_json   TEXT,
    concept_count  INTEGER NOT NULL DEFAULT 0,
    relation_count INTEGER NOT NULL DEFAULT 0,
    record_count   INTEGER NOT NULL DEFAULT 0,
    state_hash     TEXT NOT NULL DEFAULT '',
    version        INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT,
    last_updated   TEXT
);
"""

# Columns surfaced as metadata (everything except the large JSON blobs).
_META_COLUMNS = [
    "project_name",
    "concept_count",
    "relation_count",
    "record_count",
    "state_hash",
    "version",
    "created_at",
    "last_updated",
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SqliteBackend(PersistenceBackend):
    """SQLite persistence backend.

    Drop-in for JsonFileBackend: same constructor signature, same .sagrada/
    location, same metadata contract. Selected via TrackerConfig.backend_type
    == "sqlite" or the SAGRADA_BACKEND=sqlite environment switch.
    """

    def __init__(self, project_path: str, sagrada_dir: str = ".sagrada"):
        """Initialize backend.

        Args:
            project_path: Path to project root directory.
            sagrada_dir: Name of the sagrada directory (default: .sagrada).
        """
        self.project_path = Path(project_path).resolve()
        self.sagrada_dir = self.project_path / sagrada_dir
        self.db_path = self.sagrada_dir / "sagrada.db"

    # ── connection / schema ──

    def _connect(self) -> sqlite3.Connection:
        """Open a connection, ensuring the directory + schema exist.

        A fresh connection per operation keeps the backend stateless and safe
        for a single-user CLI; WAL mode gives us durable, non-blocking reads.
        """
        self.sagrada_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(_SCHEMA)
        return conn

    # ── lifecycle ──

    def init_project(self, project_name: str = "", project_id: str = "default") -> None:
        """Initialize a new project row (idempotent)."""
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            if existing is None:
                now = _now()
                conn.execute(
                    "INSERT INTO projects (project_id, project_name, records_json, "
                    "created_at, last_updated) VALUES (?, ?, '[]', ?, ?)",
                    (project_id, project_name or self.project_path.name, now, now),
                )

    # ── records / state ──

    def load_state(self, project_id: str = "default") -> Optional[str]:
        """Load records JSON for the project (None if empty/absent)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT records_json FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
        if row is None:
            return None
        content = (row["records_json"] or "").strip()
        if not content or content == "[]":
            return None
        return content

    def save_state(
        self, project_id: str, state_json: str, records_json: str, metadata: Dict
    ) -> None:
        """Save state + records with metadata (UPSERT; version auto-increments)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT version, project_name, created_at FROM projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            now = _now()
            version = (row["version"] if row else 0) + 1
            created_at = row["created_at"] if row and row["created_at"] else now
            project_name = (row["project_name"] if row else "") or self.project_path.name
            conn.execute(
                """
                INSERT INTO projects (
                    project_id, project_name, state_json, records_json,
                    concept_count, relation_count, record_count, state_hash,
                    version, created_at, last_updated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    state_json     = excluded.state_json,
                    records_json   = excluded.records_json,
                    concept_count  = excluded.concept_count,
                    relation_count = excluded.relation_count,
                    record_count   = excluded.record_count,
                    state_hash     = excluded.state_hash,
                    version        = excluded.version,
                    last_updated   = excluded.last_updated
                """,
                (
                    project_id,
                    project_name,
                    state_json,
                    records_json,
                    metadata.get("concept_count", 0),
                    metadata.get("relation_count", 0),
                    metadata.get("record_count", 0),
                    metadata.get("state_hash", ""),
                    version,
                    created_at,
                    now,
                ),
            )

    # ── metadata / listing ──

    def load_metadata(self, project_id: str = "default") -> Optional[Dict]:
        """Load project metadata without the JSON blobs."""
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT {', '.join(_META_COLUMNS)} FROM projects WHERE project_id = ?",
                (project_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_projects(self) -> List[Dict]:
        """List every tracked project's metadata."""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT {', '.join(_META_COLUMNS)} FROM projects ORDER BY project_id"
            ).fetchall()
        return [dict(r) for r in rows]

    def project_exists(self, project_id: str = "default") -> bool:
        """Check if a project row exists."""
        if not self.db_path.exists():
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
        return row is not None
