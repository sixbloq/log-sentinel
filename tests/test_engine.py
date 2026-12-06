import gzip
import tempfile
import unittest
from pathlib import Path

from logsentinel.engine import analyze_paths

EXAMPLES = Path(__file__).parent.parent / "examples"


class EngineTests(unittest.TestCase):
    def test_demo_logs(self):
        report = analyze_paths(
            [str(EXAMPLES / "auth-demo.log"), str(EXAMPLES / "access-demo.log")]
        )
        rules = {finding.rule for finding in report.findings}
        self.assertIn("ssh_bruteforce", rules)
        self.assertIn("ssh_success_after_failure", rules)
        self.assertIn("ssh_user_enumeration", rules)
        self.assertIn("sudo_failures", rules)
        self.assertIn("web_sensitive_paths", rules)
        self.assertIn("web_injection", rules)
        self.assertIn("web_bad_agent", rules)
        self.assertGreater(report.lines, 0)
        self.assertGreater(report.events, 0)
        self.assertIsNotNone(report.first_event)
        self.assertIsNotNone(report.last_event)

    def test_gzip_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log.gz"
            with gzip.open(path, "wt", encoding="utf-8") as handle:
                handle.write(
                    "Dec  5 08:40:01 host sshd[1]: Failed password for root "
                    "from 203.0.113.5 port 22 ssh2\n"
                )
            report = analyze_paths([str(path)])
            self.assertEqual(report.lines, 1)
            self.assertEqual(report.events, 1)

    def test_unknown_lines_are_counted_but_not_events(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write("linea sin formato\n\n")
            path = handle.name
        self.addCleanup(Path(path).unlink)
        report = analyze_paths([path])
        self.assertEqual(report.lines, 2)
        self.assertEqual(report.events, 0)


if __name__ == "__main__":
    unittest.main()
