"""File reading, parsing and report assembly."""

from __future__ import annotations

import gzip
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .models import Report
from .parsers import parse_line
from .rules import run_rules


def read_lines(path: str) -> Iterator[str]:
    """Yield lines from a file, a ``.gz`` file or stdin (``-``)."""
    if path == "-":
        yield from sys.stdin
        return
    if path.endswith(".gz"):
        handle = gzip.open(path, "rt", encoding="utf-8", errors="replace")
    else:
        handle = open(path, encoding="utf-8", errors="replace")
    with handle:
        yield from handle


def analyze_paths(
    paths: list[str],
    window_minutes: int = 10,
    reference: datetime | None = None,
) -> Report:
    """Parse every file and correlate the resulting events."""
    events = []
    lines = 0
    for path in paths:
        for line in read_lines(path):
            lines += 1
            event = parse_line(line, reference=reference)
            if event is not None:
                events.append(event)

    findings = run_rules(events, window_minutes)
    stamps = sorted(event.timestamp for event in events if event.timestamp)
    sources = Counter(event.source_ip for event in events if event.source_ip)
    return Report(
        files=[str(Path(path)) if path != "-" else "-" for path in paths],
        lines=lines,
        events=len(events),
        findings=findings,
        top_sources=sources.most_common(10),
        first_event=stamps[0] if stamps else None,
        last_event=stamps[-1] if stamps else None,
    )
