"""Log Sentinel: a tiny, dependency-free log analyzer."""

from .engine import analyze_paths
from .models import Event, Finding, Report
from .rules import RULE_CATALOG, run_rules

__version__ = "0.1.0"
__all__ = [
    "Event",
    "Finding",
    "RULE_CATALOG",
    "Report",
    "analyze_paths",
    "run_rules",
    "__version__",
]
