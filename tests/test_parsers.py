import unittest
from datetime import datetime

from logsentinel.parsers import parse_line

REFERENCE = datetime(2026, 12, 6, 12, 0, 0)


class SshParserTests(unittest.TestCase):
    def test_failed_password(self):
        event = parse_line(
            "Dec  5 08:40:01 host sshd[101]: Failed password for invalid user "
            "admin from 203.0.113.5 port 51022 ssh2",
            reference=REFERENCE,
        )
        self.assertEqual(event.kind, "ssh_failed")
        self.assertEqual(event.source_ip, "203.0.113.5")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.timestamp, datetime(2026, 12, 5, 8, 40, 1))

    def test_accepted(self):
        event = parse_line(
            "Dec  5 08:41:10 host sshd[102]: Accepted publickey for analista "
            "from 198.51.100.23 port 40010 ssh2",
            reference=REFERENCE,
        )
        self.assertEqual(event.kind, "ssh_accepted")
        self.assertEqual(event.user, "analista")

    def test_invalid_user(self):
        event = parse_line(
            "Dec  5 08:40:01 host sshd[101]: Invalid user admin from 203.0.113.5 port 51022",
            reference=REFERENCE,
        )
        self.assertEqual(event.kind, "ssh_invalid_user")

    def test_sudo_failure(self):
        event = parse_line(
            "Dec  5 08:41:30 host sudo[200]: analista : 3 incorrect password attempts ; "
            "TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/pacman -Syu",
            reference=REFERENCE,
        )
        self.assertEqual(event.kind, "sudo_failed")
        self.assertEqual(event.user, "analista")

    def test_iso_timestamp(self):
        event = parse_line(
            "2026-12-05T08:40:01+00:00 host sshd[1]: Failed password for root "
            "from 10.0.0.9 port 22 ssh2"
        )
        self.assertEqual(event.timestamp, datetime(2026, 12, 5, 8, 40, 1))


class WebParserTests(unittest.TestCase):
    LINE = (
        '203.0.113.50 - - [05/Dec/2026:08:45:11 +0000] "GET /.env HTTP/1.1" '
        '404 153 "-" "sqlmap/1.8"'
    )

    def test_web_line(self):
        event = parse_line(self.LINE)
        self.assertEqual(event.kind, "web_request")
        self.assertEqual(event.source_ip, "203.0.113.50")
        self.assertEqual(event.status, 404)
        self.assertEqual(event.path, "/.env")
        self.assertEqual(event.user_agent, "sqlmap/1.8")
        self.assertEqual(event.timestamp, datetime(2026, 12, 5, 8, 45, 11))

    def test_unknown_line(self):
        self.assertIsNone(parse_line("esto no es un log"))


if __name__ == "__main__":
    unittest.main()
