"""Correlation rules that turn events into findings."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable, Sequence
from urllib.parse import unquote

from .models import SEVERITY_RANK, Event, Finding

RULE_CATALOG: dict[str, str] = {
    "ssh_bruteforce": "Muchos fallos de contraseña SSH desde una IP en una ventana de tiempo",
    "ssh_success_after_failure": "Login SSH exitoso desde una IP con fallos previos (posible compromiso)",
    "ssh_user_enumeration": "Muchos usuarios distintos probados desde una IP",
    "sudo_failures": "Intentos repetidos de sudo con contraseña incorrecta",
    "web_scanning": "Gran cantidad de respuestas 404 desde una IP (escaneo de rutas)",
    "web_sensitive_paths": "Peticiones a rutas sensibles (.env, .git, /etc/passwd, traversal...)",
    "web_injection": "Intentos de inyección SQL o XSS en peticiones web",
    "web_bad_agent": "User-Agent de herramienta de escaneo o explotación conocida",
}

BRUTE_FORCE_THRESHOLD = 5
ENUMERATION_THRESHOLD = 5
SUDO_THRESHOLD = 3
WEB_SCAN_THRESHOLD = 10

SENSITIVE_MARKERS: dict[str, str] = {
    "/.env": "high",
    "/.git": "high",
    "/etc/passwd": "high",
    "/etc/shadow": "high",
    "../": "high",
    "/.ssh": "high",
    "/phpmyadmin": "medium",
    "/wp-login": "medium",
    "/wp-admin": "medium",
    "/xmlrpc.php": "medium",
    "/server-status": "medium",
    "/config.php": "medium",
}

SQLI_RE = re.compile(
    r"(?i)(union(?:\s+all)?\s+select|'\s*(?:or|and)\s*'?\d+|or\s+1\s*=\s*1"
    r"|sleep\s*\(|benchmark\s*\(|information_schema)"
)
XSS_RE = re.compile(r"(?i)(<script|onerror\s*=|onload\s*=|javascript:)")

BAD_AGENTS = (
    "sqlmap", "nikto", "nmap", "masscan", "hydra", "gobuster", "dirbuster",
    "wpscan", "acunetix", "nessus", "openvas", "zgrab", "ffuf",
)


def _group(
    events: Iterable[Event], kind: str, attribute: str = "source_ip"
) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind != kind:
            continue
        key = getattr(event, attribute)
        if key:
            groups[key].append(event)
    return groups


def _span(events: Sequence[Event]) -> tuple[datetime | None, datetime | None]:
    stamps = sorted(event.timestamp for event in events if event.timestamp)
    if not stamps:
        return None, None
    return stamps[0], stamps[-1]


def _evidence(events: Sequence[Event], limit: int = 3) -> tuple[str, ...]:
    return tuple(event.raw for event in events[:limit] if event.raw)


def max_in_window(events: Sequence[Event], window_minutes: int) -> int:
    """Highest number of timestamped events inside any sliding window."""
    stamps = sorted(event.timestamp for event in events if event.timestamp)
    if not stamps:
        return len(events)
    window = timedelta(minutes=window_minutes)
    best = 0
    left = 0
    for right, stamp in enumerate(stamps):
        while stamp - stamps[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def rule_ssh_bruteforce(
    events: Iterable[Event], window_minutes: int = 10
) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "ssh_failed").items():
        peak = max_in_window(group, window_minutes)
        if peak < BRUTE_FORCE_THRESHOLD:
            continue
        first, last = _span(group)
        users = sorted({event.user for event in group if event.user})
        findings.append(
            Finding(
                rule="ssh_bruteforce",
                severity="high",
                title=f"Fuerza bruta SSH desde {ip}: {peak} fallos en {window_minutes} min",
                count=len(group),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                details="usuarios probados: " + ", ".join(users[:8]),
                evidence=_evidence(group),
            )
        )
    return findings


def rule_ssh_success_after_failure(events: Iterable[Event]) -> list[Finding]:
    findings: list[Finding] = []
    failures = _group(events, "ssh_failed")
    accepted = _group(events, "ssh_accepted")
    for ip, successes in accepted.items():
        failed = failures.get(ip, [])
        if not failed:
            continue
        successes_with_ts = [event for event in successes if event.timestamp]
        ordered = False
        first_success = None
        if successes_with_ts:
            first_success = min(successes_with_ts, key=lambda event: event.timestamp)
            ordered = any(
                event.timestamp and event.timestamp <= first_success.timestamp
                for event in failed
            )
        if ordered and first_success is not None:
            severity = "critical"
            title = f"Éxito de login SSH tras fallos previos desde {ip}"
            users = sorted({event.user for event in failed if event.user})
            details = (
                f"usuario con éxito: {first_success.user}; "
                f"usuarios fallidos: {', '.join(users[:8])}"
            )
        else:
            severity = "medium"
            title = f"Fallos y éxito de SSH desde la misma IP ({ip}) sin orden temporal claro"
            details = None
        first, last = _span(failed + successes)
        evidence = ([first_success.raw] if first_success and first_success.raw else []) + [
            event.raw for event in failed[-1:]
        ]
        findings.append(
            Finding(
                rule="ssh_success_after_failure",
                severity=severity,
                title=title,
                count=len(failed) + len(successes),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                details=details,
                evidence=tuple(evidence[:3]),
            )
        )
    return findings


def rule_ssh_user_enumeration(events: Iterable[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "ssh_invalid_user").items():
        users = sorted({event.user for event in group if event.user})
        if len(users) < ENUMERATION_THRESHOLD:
            continue
        first, last = _span(group)
        findings.append(
            Finding(
                rule="ssh_user_enumeration",
                severity="medium",
                title=f"Enumeración de usuarios SSH desde {ip}: {len(users)} usuarios distintos",
                count=len(group),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                details=", ".join(users[:10]),
                evidence=_evidence(group),
            )
        )
    return findings


def rule_sudo_failures(
    events: Iterable[Event], window_minutes: int = 10
) -> list[Finding]:
    findings: list[Finding] = []
    for user, group in _group(events, "sudo_failed", attribute="user").items():
        peak = max_in_window(group, window_minutes)
        if peak < SUDO_THRESHOLD:
            continue
        first, last = _span(group)
        findings.append(
            Finding(
                rule="sudo_failures",
                severity="medium",
                title=f"Fallos repetidos de sudo para el usuario {user}: {peak} en {window_minutes} min",
                count=len(group),
                first_seen=first,
                last_seen=last,
                details=f"usuario: {user}",
                evidence=_evidence(group),
            )
        )
    return findings


def rule_web_scanning(
    events: Iterable[Event], window_minutes: int = 10
) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "web_request").items():
        not_found = [event for event in group if event.status == 404]
        peak = max_in_window(not_found, window_minutes)
        if peak < WEB_SCAN_THRESHOLD:
            continue
        first, last = _span(not_found)
        findings.append(
            Finding(
                rule="web_scanning",
                severity="medium",
                title=f"Posible escaneo web desde {ip}: {peak} respuestas 404 en {window_minutes} min",
                count=len(not_found),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                evidence=_evidence(not_found),
            )
        )
    return findings


def rule_web_sensitive_paths(events: Iterable[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "web_request").items():
        hits: list[tuple[str, str, Event]] = []
        for event in group:
            path = unquote(event.path or "")
            for marker, marker_severity in SENSITIVE_MARKERS.items():
                if marker in path:
                    hits.append((marker, path, event))
                    break
        if not hits:
            continue
        severity = "high" if any(
            SENSITIVE_MARKERS[marker] == "high" for marker, _path, _event in hits
        ) else "medium"
        matched = list(dict.fromkeys(path for _marker, path, _event in hits))
        first, last = _span([event for _m, _p, event in hits])
        findings.append(
            Finding(
                rule="web_sensitive_paths",
                severity=severity,
                title=f"Peticiones a rutas sensibles desde {ip}: {len(hits)} en total",
                count=len(hits),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                details="rutas: " + ", ".join(matched[:8]),
                evidence=_evidence([event for _m, _p, event in hits]),
            )
        )
    return findings


def rule_web_injection(events: Iterable[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "web_request").items():
        sqli: list[Event] = []
        xss: list[Event] = []
        for event in group:
            path = unquote(event.path or "")
            if SQLI_RE.search(path):
                sqli.append(event)
            if XSS_RE.search(path):
                xss.append(event)
        if sqli:
            first, last = _span(sqli)
            findings.append(
                Finding(
                    rule="web_injection",
                    severity="high",
                    title=f"Posible inyección SQL desde {ip}: {len(sqli)} petición(es)",
                    count=len(sqli),
                    first_seen=first,
                    last_seen=last,
                    sources=(ip,),
                    details="patrón SQL detectado en la URL",
                    evidence=_evidence(sqli),
                )
            )
        if xss:
            first, last = _span(xss)
            findings.append(
                Finding(
                    rule="web_injection",
                    severity="medium",
                    title=f"Posible XSS desde {ip}: {len(xss)} petición(es)",
                    count=len(xss),
                    first_seen=first,
                    last_seen=last,
                    sources=(ip,),
                    details="patrón XSS detectado en la URL",
                    evidence=_evidence(xss),
                )
            )
    return findings


def rule_web_bad_agent(events: Iterable[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for ip, group in _group(events, "web_request").items():
        tools: dict[str, str] = {}
        for event in group:
            agent = (event.user_agent or "").lower()
            for tool in BAD_AGENTS:
                if tool in agent:
                    tools.setdefault(tool, event.raw)
        if not tools:
            continue
        first, last = _span(group)
        findings.append(
            Finding(
                rule="web_bad_agent",
                severity="medium",
                title=f"User-Agent de herramienta de ataque desde {ip}",
                count=len(tools),
                first_seen=first,
                last_seen=last,
                sources=(ip,),
                details="herramientas: " + ", ".join(sorted(tools)),
                evidence=tuple(tools.values())[:3],
            )
        )
    return findings


def run_rules(
    events: Iterable[Event], window_minutes: int = 10
) -> list[Finding]:
    """Run every correlation rule and return findings sorted by severity."""
    event_list = list(events)
    findings: list[Finding] = []
    findings.extend(rule_ssh_bruteforce(event_list, window_minutes))
    findings.extend(rule_ssh_success_after_failure(event_list))
    findings.extend(rule_ssh_user_enumeration(event_list))
    findings.extend(rule_sudo_failures(event_list, window_minutes))
    findings.extend(rule_web_scanning(event_list, window_minutes))
    findings.extend(rule_web_sensitive_paths(event_list))
    findings.extend(rule_web_injection(event_list))
    findings.extend(rule_web_bad_agent(event_list))
    findings.sort(key=lambda finding: (-SEVERITY_RANK[finding.severity], -finding.count))
    return findings
