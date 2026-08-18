"""Project management utilities for ReasoningTracker."""

import os
from pathlib import Path
from typing import Optional


def find_project_root(start_path: str = ".", sagrada_dir: str = ".sagrada") -> Optional[Path]:
    """Find the project root by walking up from start_path looking for .sagrada/.

    Similar to how git finds .git/ by walking up the directory tree.

    Args:
        start_path: Directory to start searching from.
        sagrada_dir: Name of the sagrada directory to look for.

    Returns:
        Path to project root, or None if not found.
    """
    current = Path(start_path).resolve()

    while True:
        if (current / sagrada_dir).is_dir():
            return current

        parent = current.parent
        if parent == current:
            # Reached filesystem root
            return None
        current = parent


def get_project_path(override: Optional[str] = None, sagrada_dir: str = ".sagrada") -> Path:
    """Get the project path from override, environment, or auto-discovery.

    Priority:
    1. Explicit override parameter
    2. SAGRADA_PROJECT environment variable
    3. Auto-discover by walking up from CWD

    Args:
        override: Explicit project path override.
        sagrada_dir: Name of the sagrada directory.

    Returns:
        Resolved project path.

    Raises:
        FileNotFoundError: If no project found and no override specified.
    """
    if override:
        return Path(override).resolve()

    env_path = os.environ.get("SAGRADA_PROJECT")
    if env_path:
        return Path(env_path).resolve()

    discovered = find_project_root(".", sagrada_dir)
    if discovered:
        return discovered

    # Default to current directory (caller should init first)
    return Path(".").resolve()
