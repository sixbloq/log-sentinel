import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from logsentinel.cli import main

EXAMPLES = Path(__file__).parent.parent / "examples"


class CliTests(unittest.TestCase):
    def run_main(self, argv: list[str]) -> tuple[int, str]:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_list_rules(self):
        code, output = self.run_main(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("ssh_bruteforce", output)

    def test_clean_log_exits_zero(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(
                '198.51.100.7 - - [05/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" '
                '200 10 "-" "Mozilla/5.0"\n'
            )
            path = handle.name
        self.addCleanup(Path(path).unlink)
        code, output = self.run_main([path])
        self.assertEqual(code, 0)
        self.assertIn("Sin hallazgos", output)

    def test_demo_logs_exit_one_and_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json_path = handle.name
        self.addCleanup(Path(json_path).unlink)
        code, output = self.run_main(
            [
                str(EXAMPLES / "auth-demo.log"),
                str(EXAMPLES / "access-demo.log"),
                "--json",
                json_path,
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("ssh_bruteforce", output)
        payload = Path(json_path).read_text(encoding="utf-8")
        self.assertIn('"rule": "ssh_bruteforce"', payload)
        self.assertIn('"summary"', payload)


if __name__ == "__main__":
    unittest.main()
