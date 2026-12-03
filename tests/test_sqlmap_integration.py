import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard.engine import Scanner


class SQLMapIntegrationTests(unittest.TestCase):

    def make_scanner(self):
        scanner = Scanner("http://127.0.0.1:3000/", delay=0)
        scanner.inputs = [{
            "url": "http://127.0.0.1:3000/search?q=test",
            "method": "GET",
            "name": "q",
            "type": "query",
            "source": "url",
        }]
        return scanner

    def test_passive_mode_does_not_run_sqlmap(self):
        scanner = self.make_scanner()

        with patch.object(scanner, "_run_sqlmap") as run:
            scanner.run_external(active=False)

        run.assert_not_called()

    @patch("webguard.engine.shutil.which", return_value=None)
    def test_missing_sqlmap_is_skipped(self, _which):
        scanner = self.make_scanner()

        with patch("webguard.engine.subprocess.run") as run:
            scanner._run_sqlmap()

        run.assert_not_called()

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/sqlmap")
    @patch("webguard.engine.subprocess.run")
    def test_only_same_origin_get_query_inputs_are_scanned(
        self, run, _which
    ):
        scanner = self.make_scanner()
        scanner.inputs.extend([
            {
                "url": "http://127.0.0.1:3000/search",
                "method": "POST",
                "name": "q",
                "source": "form",
            },
            {
                "url": "https://evil.example/search?q=test",
                "method": "GET",
                "name": "q",
                "source": "url",
            },
            {
                "url": "http://127.0.0.1:3000/search?q=test",
                "method": "GET",
                "name": "missing",
                "source": "url",
            },
        ])
        run.return_value = SimpleNamespace(
            stdout="", stderr="", returncode=0
        )

        scanner._run_sqlmap()

        run.assert_called_once()
        command = run.call_args.args[0]
        self.assertIn("-p", command)
        self.assertIn("q", command)
        self.assertIn("--batch", command)
        self.assertIn("--risk=1", command)
        self.assertIn("--level=1", command)
        self.assertIn("--technique=BEU", command)
        self.assertNotIn("--dump", command)
        self.assertNotIn("--os-shell", command)

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/sqlmap")
    @patch("webguard.engine.subprocess.run")
    def test_sqlmap_result_becomes_potential_sqli_finding(
        self, run, _which
    ):
        scanner = self.make_scanner()
        output = """
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
"""
        run.return_value = SimpleNamespace(
            stdout=output, stderr="", returncode=0
        )

        scanner._run_sqlmap()

        self.assertEqual(len(scanner.findings), 1)
        finding = scanner.findings[0]
        self.assertEqual(finding.category, "sqli")
        self.assertEqual(finding.source, "SQLMap")
        self.assertEqual(finding.parameter, "q")
        self.assertEqual(finding.method, "GET")
        self.assertEqual(finding.status, "potential")

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/sqlmap")
    @patch("webguard.engine.subprocess.run")
    def test_sqlmap_timeout_is_handled(self, run, _which):
        import subprocess

        scanner = self.make_scanner()
        run.side_effect = subprocess.TimeoutExpired("sqlmap", 90)

        scanner._run_sqlmap()

        self.assertTrue(
            any(f.category == "tool-error" for f in scanner.findings)
        )


if __name__ == "__main__":
    unittest.main()
