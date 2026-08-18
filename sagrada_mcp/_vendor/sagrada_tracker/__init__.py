"""Vendored copy of the Sagrada ReasoningTracker SDK (see _vendor/README.md).

Intra-package imports rewritten to relative form; everything else verbatim.
"""

from .config import TrackerConfig, TrackResult, StatusReport

__all__ = ["TrackerConfig", "TrackResult", "StatusReport"]

try:
    from .tracker import ReasoningTracker
    __all__.append("ReasoningTracker")
except ImportError:
    pass
