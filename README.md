# Log Sentinel

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/log-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/log-sentinel/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A command-line mini-SIEM: it reads `auth.log`/`secure`, nginx/Apache
`access.log` or any log in combined format, normalizes events and correlates
them with detection rules. No external dependencies and nothing is sent to any
service.

> **Responsible use**: analyze only logs from systems you administer or have
> authorization for.

## Features

- **Formats**: syslog (`auth.log`, `secure`, exported journald), ISO 8601
  timestamps and combined web logs (nginx/Apache). Reads `.gz` and `stdin`.
- **Correlation rules** with configurable time windows.
- **Normalization**: every line becomes a typed event (`ssh_failed`,
  `ssh_accepted`, `ssh_invalid_user`, `sudo_failed`, `web_request`).
- **Readable report** or **JSON** for integration with other tools.
- **Top IPs**: summary of the most active sources.
- Standard library only: `re`, `gzip`, `datetime`, `argparse`...

## Detection rules

| Rule | What it detects | Severity |
| --- | --- | --- |
| `ssh_bruteforce` | ≥ 5 SSH password failures from one IP inside the window | high |
| `ssh_success_after_failure` | Successful SSH login from an IP with previous failures (possible compromise) | critical |
| `ssh_user_enumeration` | ≥ 5 distinct users tried from one IP | medium |
| `sudo_failures` | ≥ 3 sudo attempts with a wrong password | medium |
| `web_scanning` | ≥ 10 404 responses from one IP in the window | medium |
| `web_sensitive_paths` | Requests to `/.env`, `/.git`, `/etc/passwd`, traversal, phpMyAdmin... | high/medium |
| `web_injection` | SQL injection patterns (`UNION SELECT`, `or 1=1`...) or XSS (`<script>`, `javascript:`...) | high/medium |
| `web_bad_agent` | User-Agent of sqlmap, nikto, nmap, hydra, gobuster, ffuf... | medium |

Always up to date with:

```bash
python -m logsentinel --list-rules
```

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/sixbloq/log-sentinel.git
cd log-sentinel
python -m logsentinel --help
```

Optionally install the `logsentinel` command:

```bash
pip install -e .
```

## Usage

```bash
# A single authentication log
python -m logsentinel /var/log/auth.log

# Several logs at once
python -m logsentinel auth.log access.log

# 5-minute correlation window
python -m logsentinel auth.log --window 5

# Compressed logs through stdin
zcat access.log.gz | python -m logsentinel -

# Save the report as JSON
python -m logsentinel auth.log access.log --json report.json

# Demos included in the repo
python -m logsentinel examples/auth-demo.log examples/access-demo.log
```

The exit code is `1` when there are high or critical findings, `0` otherwise,
and `2` on a usage or read error.

### Sample output

```
Log Sentinel
Archivos: examples/auth-demo.log, examples/access-demo.log
Líneas: 35 | Eventos: 35 | Rango: 2026-12-05 08:40:01 -> 2026-12-05 08:45:13

Hallazgos:
[CRÍTICO ] ssh_success_after_failure  Éxito de login SSH tras fallos previos desde 198.51.100.23
           198.51.100.23 | 2026-12-05 08:41:00 -> 2026-12-05 08:41:10 | usuario con éxito: analista; usuarios fallidos: analista
           > Dec  5 08:41:10 server01 sshd[102]: Accepted publickey for analista from 198.51.100.23 port 40010 ssh2

[ALTO    ] ssh_bruteforce  Fuerza bruta SSH desde 203.0.113.5: 7 fallos en 10 min
           203.0.113.5 | 2026-12-05 08:40:01 -> 2026-12-05 08:40:15 | usuarios probados: admin, oracle, postgres, root, test, ubuntu
           > Dec  5 08:40:01 server01 sshd[101]: Failed password for invalid user admin from 203.0.113.5 port 51022 ssh2

[ALTO    ] web_injection  Posible inyección SQL desde 203.0.113.50: 1 petición(es)
           203.0.113.50 | 2026-12-05 08:45:11 -> 2026-12-05 08:45:11 | patrón SQL detectado en la URL

[MEDIO   ] web_scanning  Posible escaneo web desde 203.0.113.50: 11 respuestas 404 en 10 min
...
Resumen: 1 críticos, 3 altos, 5 medios, 0 bajos, 0 info
Top IPs:
  203.0.113.50          15 eventos
  203.0.113.5           12 eventos
```

CLI messages are currently printed in Spanish.

### JSON report

`--json` saves the full report. Structure (trimmed):

```json
{
  "generated_at": "2026-12-06T18:20:00",
  "window_minutes": 10,
  "files": ["examples/auth-demo.log"],
  "lines": 17,
  "events": 17,
  "first_event": "2026-12-05T08:40:01",
  "last_event": "2026-12-05T08:41:50",
  "summary": { "info": 0, "low": 0, "medium": 2, "high": 1, "critical": 1 },
  "findings": [
    {
      "rule": "ssh_success_after_failure",
      "severity": "critical",
      "title": "Éxito de login SSH tras fallos previos desde 198.51.100.23",
      "count": 2,
      "first_seen": "2026-12-05T08:41:00",
      "last_seen": "2026-12-05T08:41:10",
      "sources": ["198.51.100.23"],
      "details": "usuario con éxito: analista; usuarios fallidos: analista",
      "evidence": ["Dec  5 08:41:10 server01 sshd[102]: Accepted publickey ..."]
    }
  ],
  "top_sources": [{ "ip": "203.0.113.5", "events": 12 }]
}
```

## CLI reference

| Option | Description | Default |
| --- | --- | --- |
| `FILE...` | Logs to analyze, `.gz` included; `-` for stdin | stdin |
| `--window MIN` | Correlation window in minutes | `10` |
| `--min-severity` | `info`, `low`, `medium`, `high` or `critical` | `info` |
| `--top N` | IPs listed in the summary | `10` |
| `--json FILE` | Save the report as JSON | — |
| `--list-rules` | Show the rule catalogue and exit | — |

## How it works

```
log lines -> parsers -> Event (kind, IP, user, path, status, date)
          -> correlation rules (sliding window) -> Finding
          -> text / JSON report
```

- Parsers recognize the combined web format first, then syslog or ISO
  timestamps with SSH/sudo messages.
- Rules group by IP (or user) and use a sliding window so five failures in ten
  seconds are not confused with five failures spread over a day.
- Events without a timestamp do not enter the window; if no event has one, the
  total is used as an approximation.

## Project structure

```
log-sentinel/
├── logsentinel/
│   ├── models.py      # Event, Finding, Report and severity levels
│   ├── parsers.py     # auth/SSH, sudo and combined web logs
│   ├── rules.py       # correlation rules and catalogue
│   ├── engine.py      # file reading and correlation
│   ├── cli.py         # arguments and reports
│   └── __main__.py    # enables `python -m logsentinel`
├── examples/
│   ├── auth-demo.log
│   └── access-demo.log
├── tests/
│   ├── test_parsers.py
│   ├── test_rules.py
│   ├── test_engine.py
│   └── test_cli.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limitations

- It is not a real SIEM: no continuous ingestion, no state between runs and no
  enrichment (GeoIP, IP reputation, threat intel).
- Only specific log formats are supported; unknown lines are counted but do not
  generate events.
- The rules are heuristics and may produce false positives (for example, a
  legitimate user failing their password several times).
- For syslog without a year, the current year is inferred (adjusted when the
  date looks more than a day in the future).
- Rotated logs or logs split across files must all be passed together.

## Legal notice

Defensive tool for systems administration, labs and training. Respect the
privacy of the logs you analyze.

## License

MIT. See [LICENSE](LICENSE).
