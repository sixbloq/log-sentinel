"""Line parsers for SSH/auth and web access logs."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .models import Event

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$"
)
_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) "
    r"for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
_SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
_SUDO_FAIL_RE = re.compile(
    r"sudo\[\d+\]:\s+(?P<user>\S+)\s*:\s+\d+ incorrect password attempts"
)
_SUDO_PAM_RE = re.compile(
    r"sudo\[\d+\]:.*authentication failure.*user=(?P<user>\S+)"
)

_WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
_WEB_TS_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?: (?P<tz>[+-]\d{4}))?$"
)

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _parse_syslog_timestamp(text: str, reference: datetime) -> datetime | None:
    match = re.match(
        r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
        r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$",
        text,
    )
    if not match:
        return None
    month = _MONTHS.get(match.group("mon").lower())
    if month is None:
        return None
    try:
        parsed = datetime(
            reference.year,
            month,
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
        )
    except ValueError:
        return None
    if parsed > reference + timedelta(days=1):
        parsed = parsed.replace(year=parsed.year - 1)
    return parsed


def _parse_iso_timestamp(text: str) -> datetime | None:
    cleaned = text.replace(",", ".").replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _split_timestamp(line: str, reference: datetime) -> tuple[datetime | None, str]:
    match = _ISO_RE.match(line)
    if match:
        return _parse_iso_timestamp(match.group("ts")), match.group("rest")
    match = _SYSLOG_RE.match(line)
    if match:
        return _parse_syslog_timestamp(match.group("ts"), reference), match.group("rest")
    return None, line


def _parse_web_timestamp(text: str) -> datetime | None:
    match = _WEB_TS_RE.match(text.strip())
    if not match:
        return None
    month = _MONTHS.get(match.group("mon").lower())
    if month is None:
        return None
    try:
        parsed = datetime(
            int(match.group("year")),
            month,
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
        )
    except ValueError:
        return None
    tz = match.group("tz")
    if tz:
        offset = timedelta(hours=int(tz[:3]), minutes=int(tz[3:]) * (1 if tz[0] == "+" else -1))
        parsed = (parsed - offset).replace(tzinfo=None)
    return parsed


def _parse_web(line: str) -> Event | None:
    match = _WEB_RE.match(line)
    if not match:
        return None
    return Event(
        kind="web_request",
        source_ip=match.group("ip"),
        timestamp=_parse_web_timestamp(match.group("ts")),
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        user_agent=match.group("ua"),
        raw=line,
    )


def parse_line(line: str, reference: datetime | None = None) -> Event | None:
    """Parse one log line into an :class:`Event`, or return None."""
    reference = reference or datetime.now()
    stripped = line.strip()
    if not stripped:
        return None

    web_event = _parse_web(stripped)
    if web_event is not None:
        return web_event

    timestamp, rest = _split_timestamp(stripped, reference)

    match = _SSH_FAILED_RE.search(rest)
    if match:
        return Event(
            "ssh_failed", match.group("ip"), timestamp,
            user=match.group("user"), raw=stripped,
        )
    match = _SSH_ACCEPTED_RE.search(rest)
    if match:
        return Event(
            "ssh_accepted", match.group("ip"), timestamp,
            user=match.group("user"), raw=stripped,
        )
    match = _SSH_INVALID_RE.search(rest)
    if match:
        return Event(
            "ssh_invalid_user", match.group("ip"), timestamp,
            user=match.group("user"), raw=stripped,
        )
    match = _SUDO_FAIL_RE.search(rest) or _SUDO_PAM_RE.search(rest)
    if match:
        return Event(
            "sudo_failed", None, timestamp, user=match.group("user"), raw=stripped
        )
    return None
