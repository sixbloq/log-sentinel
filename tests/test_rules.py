import unittest
from datetime import datetime, timedelta

from logsentinel.models import Event
from logsentinel.rules import (
    rule_sudo_failures,
    rule_ssh_bruteforce,
    rule_ssh_success_after_failure,
    rule_ssh_user_enumeration,
    rule_web_bad_agent,
    rule_web_injection,
    rule_web_scanning,
    rule_web_sensitive_paths,
    run_rules,
)

BASE = datetime(2026, 12, 5, 10, 0, 0)


def ev(
    kind: str,
    ip: str | None = "203.0.113.5",
    offset: int = 0,
    user: str | None = None,
    path: str | None = None,
    status: int | None = None,
    ua: str | None = None,
) -> Event:
    return Event(
        kind=kind,
        source_ip=ip,
        timestamp=BASE + timedelta(seconds=offset),
        user=user,
        path=path,
        status=status,
        user_agent=ua,
        raw=f"{kind} {ip or ''} {path or ''}".strip(),
    )


class SshRuleTests(unittest.TestCase):
    def test_bruteforce_within_window(self):
        events = [ev("ssh_failed", user="root", offset=i * 10) for i in range(5)]
        findings = rule_ssh_bruteforce(events, window_minutes=10)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].sources, ("203.0.113.5",))

    def test_bruteforce_spread_over_time_is_not_flagged(self):
        events = [ev("ssh_failed", offset=i * 3600) for i in range(5)]
        self.assertEqual(rule_ssh_bruteforce(events, window_minutes=10), [])

    def test_success_after_failure_is_critical(self):
        events = [
            ev("ssh_failed", user="analista", offset=0),
            ev("ssh_accepted", user="analista", offset=60),
        ]
        findings = rule_ssh_success_after_failure(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_success_without_failures_is_ignored(self):
        self.assertEqual(rule_ssh_success_after_failure([ev("ssh_accepted")]), [])

    def test_user_enumeration(self):
        events = [
            ev("ssh_invalid_user", user=f"user{i}", offset=i) for i in range(5)
        ]
        findings = rule_ssh_user_enumeration(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_sudo_failures(self):
        events = [ev("sudo_failed", ip=None, user="analista", offset=i * 5) for i in range(3)]
        findings = rule_sudo_failures(events, window_minutes=10)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")


class WebRuleTests(unittest.TestCase):
    def test_scanning_by_404_count(self):
        events = [
            ev("web_request", path=f"/x{i}", status=404, offset=i) for i in range(10)
        ]
        findings = rule_web_scanning(events, window_minutes=10)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_few_404s_are_not_flagged(self):
        events = [ev("web_request", path="/x", status=404)]
        self.assertEqual(rule_web_scanning(events), [])

    def test_sensitive_path_is_high(self):
        events = [ev("web_request", path="/.env", status=404)]
        findings = rule_web_sensitive_paths(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_sqli_is_flagged(self):
        events = [ev("web_request", path="/p?id=1%20UNION%20SELECT%201", status=500)]
        findings = rule_web_injection(events)
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_xss_is_flagged(self):
        events = [ev("web_request", path="/q=<script>alert(1)</script>")]
        findings = rule_web_injection(events)
        self.assertTrue(any(f.severity == "medium" for f in findings))

    def test_bad_agent(self):
        events = [ev("web_request", path="/", ua="sqlmap/1.8.2")]
        findings = rule_web_bad_agent(events)
        self.assertEqual(len(findings), 1)
        self.assertIn("sqlmap", findings[0].details or "")

    def test_clean_request_has_no_findings(self):
        events = [ev("web_request", path="/", status=200, ua="Mozilla/5.0")]
        self.assertEqual(run_rules(events), [])


class WindowingTests(unittest.TestCase):
    def test_max_in_window(self):
        from logsentinel.rules import max_in_window

        events = [ev("ssh_failed", offset=i * 60) for i in range(5)]
        self.assertEqual(max_in_window(events, 10), 5)
        self.assertEqual(max_in_window(events, 2), 3)


if __name__ == "__main__":
    unittest.main()
