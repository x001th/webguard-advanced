import unittest

from webguard.models import Finding
from webguard.validation import (
    record_verification,
    validate_findings,
)


class VerificationEngineTests(unittest.TestCase):

    def make_finding(self):
        return Finding(
            "Potential SQL Injection",
            "high",
            "medium",
            "sqli",
            "http://localhost/item?id=1",
            "Possible SQL injection.",
            "Synthetic test evidence.",
            "Use parameterized queries.",
            "SQLMap",
            parameter="id",
            method="GET",
        )

    def test_verified_requires_independent_evidence(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="verified",
            method="controlled-response-differential",
            evidence="Synthetic differential evidence.",
            independent=False,
            conclusive=True,
        )

        self.assertFalse(result)
        self.assertEqual(finding.status, "potential")

    def test_verified_requires_conclusive_evidence(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="verified",
            method="controlled-response-differential",
            evidence="Some evidence.",
            independent=True,
            conclusive=False,
        )

        self.assertFalse(result)
        self.assertEqual(finding.status, "potential")

    def test_verified_requires_evidence_text(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="verified",
            method="browser-execution",
            evidence="",
            independent=True,
            conclusive=True,
        )

        self.assertFalse(result)

    def test_accepts_documented_verified_result(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="verified",
            method="controlled-response-differential",
            evidence="Synthetic independent confirmation.",
            independent=True,
            conclusive=True,
        )

        self.assertTrue(result)
        self.assertEqual(finding.status, "verified")
        self.assertEqual(
            finding.verification["method"],
            "controlled-response-differential",
        )
        self.assertEqual(
            finding.verification["evidence"],
            "Synthetic independent confirmation.",
        )

    def test_accepts_conclusive_false_positive_review(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="false-positive",
            method="manual-review",
            evidence="Synthetic review disproved the reported condition.",
            conclusive=True,
        )

        self.assertTrue(result)
        self.assertEqual(finding.status, "false-positive")

    def test_rejects_unknown_verification_method(self):
        finding = self.make_finding()

        result = record_verification(
            finding,
            outcome="verified",
            method="sqlmap-output",
            evidence="Tool reported injectable parameter.",
            independent=True,
            conclusive=True,
        )

        self.assertFalse(result)
        self.assertEqual(finding.status, "potential")

    def test_validation_preserves_verified_status(self):
        finding = self.make_finding()
        finding.status = "verified"
        finding.validation_reason = "Previously verified."

        validate_findings([finding])

        self.assertEqual(finding.status, "verified")
        self.assertEqual(finding.validation_reason, "Previously verified.")

    def test_validation_preserves_false_positive_status(self):
        finding = self.make_finding()
        finding.status = "false-positive"
        finding.validation_reason = "Previously disproved."

        validate_findings([finding])

        self.assertEqual(finding.status, "false-positive")
        self.assertEqual(finding.validation_reason, "Previously disproved.")

    def test_verification_is_serializable(self):
        finding = self.make_finding()

        record_verification(
            finding,
            outcome="verified",
            method="browser-execution",
            evidence="Synthetic execution evidence.",
            independent=True,
            conclusive=True,
        )

        data = finding.to_dict()
        self.assertEqual(data["verification"]["outcome"], "verified")


if __name__ == "__main__":
    unittest.main()
