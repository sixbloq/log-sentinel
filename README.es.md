# Log Sentinel

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/log-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/log-sentinel/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Sin dependencias](https://img.shields.io/badge/dependencias-ninguna-brightgreen)
[![License: MIT](https://img.shields.io/badge/licencia-MIT-yellow.svg)](LICENSE)

Mini-SIEM de línea de comandos: lee `auth.log`/`secure`, `access.log` de
nginx/Apache o cualquier log con formato combinado, normaliza los eventos y los
correlaciona con reglas de detección. Sin dependencias externas y sin enviar
nada a ningún servicio.

> **Uso responsable**: analiza solo logs de sistemas que administres o para los
> que tengas autorización.

## Características

- **Formatos**: syslog (`auth.log`, `secure`, journald exportado), timestamps
  ISO 8601 y web combinado (nginx/Apache). Lee `.gz` y `stdin`.
- **Reglas de correlación** con ventanas de tiempo configurables.
- **Normalización**: cada línea se convierte en un evento tipado
  (`ssh_failed`, `ssh_accepted`, `ssh_invalid_user`, `sudo_failed`, `web_request`).
- **Informe legible** o **JSON** para integrarlo con otras herramientas.
- **Top IPs**: resumen de las fuentes más activas.
- Solo biblioteca estándar: `re`, `gzip`, `datetime`, `argparse`...

## Reglas de detección

| Regla | Qué detecta | Gravedad |
| --- | --- | --- |
| `ssh_bruteforce` | ≥ 5 fallos de contraseña SSH desde una IP dentro de la ventana | alto |
| `ssh_success_after_failure` | Login SSH exitoso desde una IP con fallos previos (posible compromiso) | crítico |
| `ssh_user_enumeration` | ≥ 5 usuarios distintos probados desde una IP | medio |
| `sudo_failures` | ≥ 3 intentos de sudo con contraseña incorrecta | medio |
| `web_scanning` | ≥ 10 respuestas 404 desde una IP en la ventana | medio |
| `web_sensitive_paths` | Peticiones a `/.env`, `/.git`, `/etc/passwd`, traversal, phpMyAdmin... | alto/medio |
| `web_injection` | Patrones de inyección SQL (`UNION SELECT`, `or 1=1`...) o XSS (`<script>`, `javascript:`...) | alto/medio |
| `web_bad_agent` | User-Agent de sqlmap, nikto, nmap, hydra, gobuster, ffuf... | medio |

Lista siempre actualizada con:

```bash
python -m logsentinel --list-rules
```

## Instalación

Requiere Python 3.10 o superior.

```bash
git clone https://github.com/sixbloq/log-sentinel.git
cd log-sentinel
python -m logsentinel --help
```

Opcionalmente instala el comando `logsentinel`:

```bash
pip install -e .
```

## Uso

```bash
# Un archivo de autenticación
python -m logsentinel /var/log/auth.log

# Varios logs a la vez
python -m logsentinel auth.log access.log

# Ventana de correlación de 5 minutos
python -m logsentinel auth.log --window 5

# Logs comprimidos por stdin
zcat access.log.gz | python -m logsentinel -

# Guardar el informe en JSON
python -m logsentinel auth.log access.log --json informe.json

# Demos incluidas en el repo
python -m logsentinel examples/auth-demo.log examples/access-demo.log
```

El código de salida es `1` si hay hallazgos altos o críticos, `0` si no y `2`
ante un error de uso o lectura.

### Ejemplo de salida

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

### Informe JSON

`--json` guarda el informe completo. Estructura (recortada):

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

## Referencia del CLI

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `ARCHIVO...` | Logs a analizar, `.gz` incluido; `-` para stdin | stdin |
| `--window MIN` | Ventana de correlación en minutos | `10` |
| `--min-severity` | `info`, `low`, `medium`, `high` o `critical` | `info` |
| `--top N` | IPs a listar en el resumen | `10` |
| `--json ARCHIVO` | Guardar el informe en JSON | — |
| `--list-rules` | Mostrar el catálogo de reglas y salir | — |

## Cómo funciona

```
líneas de log -> parsers -> Event (tipo, IP, usuario, ruta, estado, fecha)
             -> reglas de correlación (ventana deslizante) -> Finding
             -> informe de texto / JSON
```

- Los parsers reconocen primero el formato web combinado y después syslog o
  ISO con mensajes SSH/sudo.
- Las reglas agrupan por IP (o usuario) y usan una ventana deslizante para no
  confundir 5 fallos en 10 segundos con 5 fallos repartidos en un día.
- Los eventos sin fecha no entran en la ventana; si ningún evento la tiene, se
  usa el total como aproximación.

## Estructura del proyecto

```
log-sentinel/
├── logsentinel/
│   ├── models.py      # Event, Finding, Report y niveles
│   ├── parsers.py     # auth/SSH, sudo y web combinado
│   ├── rules.py       # reglas de correlación y catálogo
│   ├── engine.py      # lectura de archivos y correlación
│   ├── cli.py         # argumentos e informes
│   └── __main__.py    # permite `python -m logsentinel`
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

## Limitaciones

- No es un SIEM real: no hay ingesta continua, estado entre ejecuciones ni
  enriquecimiento (GeoIP, reputación de IPs, threat intel).
- Solo se soportan formatos de log concretos; líneas desconocidas se cuentan
  pero no generan eventos.
- Las reglas son heurísticas y pueden dar falsos positivos (por ejemplo, un
  usuario legítimo que falla la contraseña varias veces).
- En syslog sin año, se infiere el año actual (con ajuste si la fecha parece
  futura en más de un día).
- Logs rotados o repartidos en varios archivos deben pasarse todos juntos.

## Aviso legal

Herramienta defensiva para administración de sistemas, laboratorios y
formación. Respeta la privacidad de los logs que analices.

## Licencia

MIT. Ver [LICENSE](LICENSE).
