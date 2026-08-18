"""Persistence backends for ReasoningTracker state."""

import os
from typing import Optional

from .base import PersistenceBackend
from .json_file import JsonFileBackend
from .sqlite_backend import SqliteBackend

__all__ = ["PersistenceBackend", "JsonFileBackend", "SqliteBackend", "get_backend"]

# Backend kind -> class. The string contract is shared with TrackerConfig.backend_type.
_BACKENDS = {
    "json_file": JsonFileBackend,
    "json": JsonFileBackend,  # convenient alias for SAGRADA_BACKEND=json
    "sqlite": SqliteBackend,
}


def get_backend(
    kind: Optional[str], project_path: str, sagrada_dir: str = ".sagrada"
) -> PersistenceBackend:
    """Construct a persistence backend by kind.

    Resolution order: explicit `kind` arg → $SAGRADA_BACKEND → "json_file".
    Both backends share the same constructor signature and .sagrada/ location,
    so this is a transparent, drop-in switch. "we never see it" holds for both
    (everything stays inside the project's .sagrada/ directory).
    """
    resolved = (kind or os.environ.get("SAGRADA_BACKEND") or "json_file").lower()
    cls = _BACKENDS.get(resolved)
    if cls is None:
        raise ValueError(
            f"unknown persistence backend '{resolved}'. "
            f"Valid: {', '.join(sorted(set(_BACKENDS)))}"
        )
    return cls(project_path, sagrada_dir=sagrada_dir)
