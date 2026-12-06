"""Command-line interface for Log Sentinel."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .engine import analyze_paths
from .models import SEVERITY_LABELS, SEVERITY_RANK, Finding, Report
from .rules import RULE_CATALOG


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description=(
            "Mini-SIEM de línea de comandos: analiza auth.log, secure, "
            "access.log de nginx/Apache o journald y correlaciona eventos."
        ),
        epilog=(
            "Ejemplos:\n"
            "  python -m logsentinel /var/log/auth.log\n"
            "  python -m logsentinel auth.log access.log --window 5\n"
            "  zcat access.log.gz | python -m logsentinel -\n"
            "  python -m logsentinel auth.log --json informe.json\n\n"
            "Analiza solo logs de sistemas que administres o para los que "
            "tengas autorización."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "files",
        nargs="*",
        metavar="ARCHIVO",
        help="logs a analizar, .gz incluido ('-' para stdin; por defecto: stdin)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=10,
        metavar="MIN",
        help="ventana en minutos para correlacionar eventos (por defecto: 10)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["info", "low", "medium", "high", "critical"],
        default="info",
        help="ocultar hallazgos por debajo de este nivel (por defecto: info)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="número de IPs a listar en el resumen (por defecto: 10)",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar el informe en un archivo JSON",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="listar las reglas de detección disponibles y salir",
    )
    return parser


def _format_time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "?"


def print_finding(finding: Finding) -> None:
    label = SEVERITY_LABELS[finding.severity]
    print(f"[{label:<8}] {finding.rule}  {finding.title}")
    meta = []
    if finding.sources:
        meta.append(", ".join(finding.sources[:5]))
    if finding.first_seen or finding.last_seen:
        meta.append(f"{_format_time(finding.first_seen)} -> {_format_time(finding.last_seen)}")
    if finding.details:
        meta.append(finding.details)
    if meta:
        print(f"           {' | '.join(meta)}")
    for line in finding.evidence[:2]:
        print(f"           > {line[:160]}")


def print_report(
    report: Report, min_severity: str = "info", top: int = 10
) -> None:
    print("Log Sentinel")
    print(f"Archivos: {', '.join(report.files)}")
    print(
        f"Líneas: {report.lines:,} | Eventos: {report.events:,} | "
        f"Rango: {_format_time(report.first_event)} -> {_format_time(report.last_event)}"
    )
    print()

    threshold = SEVERITY_RANK[min_severity]
    visible = [
        finding
        for finding in report.findings
        if SEVERITY_RANK[finding.severity] >= threshold
    ]
    if not visible:
        print("Sin hallazgos.")
    else:
        print("Hallazgos:")
        for finding in visible:
            print_finding(finding)
            print()

    counts = Counter(finding.severity for finding in report.findings)
    print(
        "Resumen: "
        f"{counts['critical']} críticos, {counts['high']} altos, "
        f"{counts['medium']} medios, {counts['low']} bajos, {counts['info']} info"
    )
    if report.top_sources and top:
        print("Top IPs:")
        for ip, count in report.top_sources[:top]:
            print(f"  {ip:<18} {count:>5} eventos")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule, description in RULE_CATALOG.items():
            print(f"{rule:<28} {description}")
        return 0

    if args.window < 1:
        parser.error("--window debe ser al menos 1 minuto")
    if args.top < 0:
        parser.error("--top no puede ser negativo")

    paths = args.files or ["-"]
    try:
        report = analyze_paths(paths, window_minutes=args.window)
    except OSError as exc:
        parser.error(f"no se pudo leer el log: {exc}")

    print_report(report, args.min_severity, args.top)

    if args.json:
        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "window_minutes": args.window,
            **report.as_dict(),
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Informe guardado en {args.json}")

    has_serious = any(
        finding.severity in {"high", "critical"} for finding in report.findings
    )
    return 1 if has_serious else 0
