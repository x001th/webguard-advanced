import unittest

from webguard.models import Finding
from webguard.validation import classify_finding, validate_findings


class ValidationTests(unittest.TestCase):

    def make_finding(self, category, severity="high", confidence="high"):
        return Finding(
            "Test finding",
            severity,
            confidence,
            category,
            "http://localhost",
            "Test description",
            "Test evidence",
            "Test remediation",
            "WebGuard",
        )

    def test_technology_is_detection(self):
        f = self.make_finding("technology-detection")
        self.assertEqual(classify_finding(f)[0], "detection")

    def test_network_service_is_detection(self):
        f = self.make_finding("network-service")
        self.assertEqual(classify_finding(f)[0], "detection")

    def test_missing_header_is_potential(self):
        f = self.make_finding("security-headers")
        self.assertEqual(classify_finding(f)[0], "potential")

    def test_scanner_alert_is_not_confirmed(self):
        f = self.make_finding("scanner-alert")
        self.assertNotEqual(classify_finding(f)[0], "confirmed")

    def test_validation_preserves_severity_and_confidence(self):
        f = self.make_finding("security-headers")
        validate_findings([f])

        self.assertEqual(f.severity, "high")
        self.assertEqual(f.confidence, "high")
        self.assertEqual(f.status, "potential")
        self.assertTrue(f.validation_reason)

    def test_all_findings_are_classified(self):
        findings = [
            self.make_finding("technology-detection"),
            self.make_finding("security-headers"),
            self.make_finding("network-service"),
        ]

        result = validate_findings(findings)

        self.assertEqual(len(result), 3)
        self.assertEqual(
            [f.status for f in result],
            ["detection", "potential", "detection"],
        )

    def test_owasp_juice_shop_detection(self):
        f = self.make_finding("scanner-alert")
        f.template_id = "owasp-juice-shop-detect"
        self.assertEqual(classify_finding(f)[0], "detection")

    def test_zap_modern_web_app_is_detection(self):
        f = self.make_finding("web-security")
        f.title = "Modern Web Application"
        self.assertEqual(classify_finding(f)[0], "detection")

    def test_zap_dangerous_js_functions_remain_potential(self):
        f = self.make_finding("web-security", severity="low", confidence="low")
        f.title = "Dangerous JS Functions"
        self.assertEqual(classify_finding(f)[0], "potential")

    def test_nuclei_missing_headers_remain_potential(self):
        f = self.make_finding("security-headers", severity="info")
        f.template_id = "http-missing-security-headers"
        self.assertEqual(classify_finding(f)[0], "potential")


if __name__ == "__main__":
    unittest.main()
