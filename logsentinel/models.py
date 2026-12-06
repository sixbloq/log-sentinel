"""Shared data model for Log Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
SEVERITY_LABELS = {
    "info": "INFO",
    "low": "BAJO",
    "medium": "MEDIO",
    "high": "ALTO",
    "critical": "CRÍTICO",
}


@dataclass(frozen=True)
class Event:
    """A normalized log event."""

    kind: str
    source_ip: str | None
    timestamp: datetime | None = None
    user: str | None = None
    path: str | None = None
    method: str | None = None
    status: int | None = None
    user_agent: str | None = None
    raw: str = ""


@dataclass(frozen=True)
class Finding:
    """A correlated security observation."""

    rule: str
    severity: str
    title: str
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    sources: tuple[str, ...] = ()
    details: str | None = None
    evidence: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "count": self.count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "sources": list(self.sources),
            "details": self.details,
            "evidence": list(self.evidence),
        }


@dataclass
class Report:
    """Result of analyzing one or more log files."""

    files: list[str]
    lines: int
    events: int
    findings: list[Finding]
    top_sources: list[tuple[str, int]]
    first_event: datetime | None
    last_event: datetime | None

    def as_dict(self) -> dict:
        return {
            "files": self.files,
            "lines": self.lines,
            "events": self.events,
            "first_event": self.first_event.isoformat() if self.first_event else None,
            "last_event": self.last_event.isoformat() if self.last_event else None,
            "summary": {
                severity: sum(1 for f in self.findings if f.severity == severity)
                for severity in SEVERITIES
            },
            "findings": [finding.as_dict() for finding in self.findings],
            "top_sources": [
                {"ip": ip, "events": count} for ip, count in self.top_sources
            ],
        }
