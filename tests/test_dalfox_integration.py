import json
import unittest
from unittest.mock import patch

from webguard.engine import Scanner


class DalfoxIntegrationTests(unittest.TestCase):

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

    def test_missing_dalfox_is_skipped(self):
        scanner = self.make_scanner()
        with patch("webguard.engine.shutil.which", return_value=None), \
             patch("webguard.engine.subprocess.run") as run:
            scanner._run_dalfox()
        run.assert_not_called()

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/dalfox")
    @patch("webguard.engine.subprocess.run")
    def test_only_same_origin_get_query_inputs_are_scanned(self, run, _which):
        scanner = self.make_scanner()
        scanner.inputs.extend([
            {
                "url": "http://127.0.0.1:3000/search",
                "method": "POST", "name": "q",
            },
            {
                "url": "https://evil.example/?q=test",
                "method": "GET", "name": "q",
            },
        ])
        run.return_value = type(
            "Result", (), {"stdout": "", "stderr": "", "returncode": 0}
        )()

        scanner._run_dalfox()

        run.assert_called_once()
        command = run.call_args.args[0]
        self.assertIn("--param", command)
        self.assertIn("q", command)
        self.assertIn("--format", command)
        self.assertIn("json", command)
        self.assertIn("--worker", command)
        self.assertEqual(command[command.index("--worker") + 1], "1")

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/dalfox")
    @patch("webguard.engine.subprocess.run")
    def test_vulnerability_record_becomes_potential_xss(self, run, _which):
        scanner = self.make_scanner()
        record = {
            "type": "V",
            "param": "q",
            "message": "Reflected input detected",
            "evidence": "HTML context",
            "payload": "<test>",
        }
        run.return_value = type(
            "Result", (),
            {
                "stdout": json.dumps(record),
                "stderr": "",
                "returncode": 0,
            },
        )()

        scanner._run_dalfox()

        self.assertEqual(len(scanner.findings), 1)
        finding = scanner.findings[0]
        self.assertEqual(finding.category, "xss")
        self.assertEqual(finding.source, "Dalfox")
        self.assertEqual(finding.parameter, "q")
        self.assertEqual(finding.method, "GET")
        self.assertEqual(finding.status, "potential")

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/dalfox")
    @patch("webguard.engine.subprocess.run")
    def test_unrelated_parameter_result_is_ignored(self, run, _which):
        scanner = self.make_scanner()
        run.return_value = type(
            "Result", (),
            {
                "stdout": json.dumps({
                    "type": "V", "param": "other",
                    "message": "unrelated",
                }),
                "stderr": "",
                "returncode": 0,
            },
        )()

        scanner._run_dalfox()

        self.assertEqual(scanner.findings, [])

    @patch("webguard.engine.shutil.which", return_value="/usr/bin/dalfox")
    @patch("webguard.engine.subprocess.run")
    def test_timeout_is_handled(self, run, _which):
        import subprocess

        scanner = self.make_scanner()
        run.side_effect = subprocess.TimeoutExpired("dalfox", 90)

        scanner._run_dalfox()

        self.assertTrue(
            any(f.category == "tool-error" for f in scanner.findings)
        )


if __name__ == "__main__":
    unittest.main()
