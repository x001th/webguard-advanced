import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard.engine import Scanner
from webguard.validation import validate_findings


class ReflectedXSSEngineTests(unittest.TestCase):

    def test_baseline_detects_reflection_without_extra_requests(self):
        target = "http://127.0.0.1:3000/?search=marker123"

        response = SimpleNamespace(
            url=target,
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            cookies=[],
        )

        scanner = Scanner(target, delay=0)

        with patch.object(
            scanner, "fetch", return_value=(response, "<html><body>marker123</body></html>")
        ) as fetch, patch.object(scanner, "_headers"), \
             patch.object(scanner, "_cookies"), \
             patch.object(scanner, "_cors"), \
             patch.object(scanner, "_sensitive_files"), \
             patch.object(scanner, "_secrets"), \
             patch.object(scanner, "_sql_error_indicators"), \
             patch("webguard.engine.time.sleep"):

            scanner.baseline()

        fetch.assert_called_once_with(target)

        findings = [
            finding for finding in scanner.deduplicated()
            if finding.category == "reflected-xss"
        ]

        self.assertEqual(len(findings), 1)

        finding = findings[0]
        self.assertEqual(finding.parameter, "search")
        self.assertEqual(finding.method, "GET")
        self.assertEqual(finding.status, "potential")
        self.assertNotIn("marker123", finding.evidence)

        validate_findings(findings)
        self.assertEqual(finding.status, "potential")


if __name__ == "__main__":
    unittest.main()
