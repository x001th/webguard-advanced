import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard.engine import Scanner


class NucleiMetadataTests(unittest.TestCase):

    @patch("webguard.engine.subprocess.run")
    def test_nuclei_metadata_is_preserved(self, mock_run):
        record = {
            "template-id": "test-cve-template",
            "matcher-name": "vulnerable-version",
            "matched-at": "http://127.0.0.1:3000/test",
            "info": {
                "name": "Test vulnerability",
                "severity": "high",
                "description": "Synthetic test finding.",
                "classification": {
                    "cve-id": "CVE-2024-1234",
                    "cwe-id": "CWE-79",
                    "cvss-score": 8.1,
                },
                "reference": [
                    "https://example.com/advisory",
                    "https://example.com/details",
                ],
            },
        }

        mock_run.return_value = SimpleNamespace(
            stdout=json.dumps(record),
            stderr="",
            returncode=0,
        )

        scanner = Scanner("http://127.0.0.1:3000")
        scanner._run_jsonl(["nuclei"], "Nuclei", timeout=10)

        self.assertEqual(len(scanner.findings), 1)
        finding = scanner.findings[0]

        self.assertEqual(finding.cve, "CVE-2024-1234")
        self.assertEqual(finding.cwe, "CWE-79")
        self.assertEqual(finding.cvss_score, 8.1)
        self.assertEqual(
            finding.references,
            [
                "https://example.com/advisory",
                "https://example.com/details",
            ],
        )
        self.assertEqual(finding.template_id, "test-cve-template")
        self.assertEqual(finding.matcher_name, "vulnerable-version")
        self.assertEqual(finding.status, "potential")


    @patch("webguard.engine.subprocess.run")
    def test_partial_output_is_preserved_on_timeout(self, mock_run):
        record = {
            "template-id": "partial-test",
            "matcher-name": "test-matcher",
            "matched-at": "http://127.0.0.1:3000/test",
            "info": {
                "name": "Partial Nuclei finding",
                "severity": "medium",
                "description": "Synthetic partial result.",
            },
        }

        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd=["nuclei"],
            timeout=10,
            output=json.dumps(record),
            stderr="scanner timed out",
        )

        scanner = Scanner("http://127.0.0.1:3000")
        scanner._run_jsonl(["nuclei"], "Nuclei", timeout=10)

        titles = [finding.title for finding in scanner.findings]
        self.assertIn("Partial Nuclei finding", titles)
        self.assertIn("Nuclei execution timed out", titles)



if __name__ == "__main__":
    unittest.main()
