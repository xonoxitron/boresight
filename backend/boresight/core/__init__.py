"""Core deterministic corpus, taxonomy, defences, CVEs, subdomains, and tools."""

from .taxonomy import CLASSES, MENTIONS, OTHER, SEVERITIES, STATUSES, TITLE_RULES, class_of, guess_weakness, sev_index, status_label

__all__ = [
    "CLASSES",
    "MENTIONS",
    "OTHER",
    "SEVERITIES",
    "STATUSES",
    "TITLE_RULES",
    "class_of",
    "guess_weakness",
    "sev_index",
    "status_label",
]
