import unittest
from unittest.mock import patch
from http.cookies import SimpleCookie
from types import SimpleNamespace

from webguard.engine import Scanner


class CookieSecurityTests(unittest.TestCase):

    def make_response(self, values):
        class RawHeaders:
            def getlist(self, name):
                return values if name.lower() == "set-cookie" else []

        return SimpleNamespace(
            headers={
                "Set-Cookie": ", ".join(values)
            },
            raw=SimpleNamespace(headers=RawHeaders()),
            status_code=200,
        )

    def test_multiple_cookies_are_checked_independently(self):
        scanner = Scanner("https://example.test")

        response = self.make_response([
            "id=abc; Secure; HttpOnly; SameSite=Lax",
            "userid=xyz; HttpOnly",
        ])

        scanner._cookies("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "cookie-security"
        ]

        self.assertEqual(len(findings), 1)
        self.assertIn("userid", findings[0].description)
        self.assertIn("Secure", findings[0].evidence)
        self.assertIn("SameSite", findings[0].evidence)

    def test_cookie_attributes_are_case_insensitive(self):
        scanner = Scanner("https://example.test")

        response = self.make_response([
            "session=abc; sEcUrE; hTtPoNlY; sAmEsItE=Lax",
        ])

        scanner._cookies("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "cookie-security"
        ]

        self.assertEqual(findings, [])

    def test_secure_not_required_for_http(self):
        scanner = Scanner("http://example.test")

        response = self.make_response([
            "session=abc; HttpOnly; SameSite=Lax",
        ])

        scanner._cookies("http://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "cookie-security"
        ]

        self.assertEqual(findings, [])


    def test_fallback_splits_combined_cookies_without_breaking_expires(self):
        scanner = Scanner("https://example.test")

        response = SimpleNamespace(
            headers={
                "Set-Cookie": (
                    "id=abc; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax, "
                    "userid=xyz; HttpOnly"
                )
            },
            raw=None,
        )

        scanner._cookies("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "cookie-security"
        ]

        self.assertEqual(len(findings), 1)
        self.assertIn("userid", findings[0].description)

    def test_samesite_none_requires_secure(self):
        scanner = Scanner("http://example.test")

        response = self.make_response([
            "session=abc; SameSite=None; HttpOnly",
        ])

        scanner._cookies("http://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "cookie-security"
        ]

        self.assertEqual(len(findings), 1)
        self.assertIn("Secure", findings[0].evidence)


    def test_detects_apache_server_version(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Server": "Apache/2.4.58"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "information-disclosure"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Server header exposes version")

    def test_detects_nginx_server_version(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Server": "nginx/1.24.0"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "information-disclosure"
        ]
        self.assertEqual(len(findings), 1)

    def test_server_without_version_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Server": "nginx"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "information-disclosure"
        ]
        self.assertEqual(findings, [])

    def test_hsts_is_not_required_over_http(self):
        scanner = Scanner("http://example.test")
        response = SimpleNamespace(headers={}, status_code=200)

        scanner._headers("http://example.test/", response)

        hsts = [
            f for f in scanner.findings
            if "HSTS" in f.title
        ]
        self.assertEqual(hsts, [])

    def test_missing_hsts_is_reported_over_https(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(headers={}, status_code=200)

        scanner._headers("https://example.test/", response)

        hsts = [
            f for f in scanner.findings
            if "HSTS" in f.title
        ]
        self.assertEqual(len(hsts), 1)

    def test_present_csp_is_not_reported_missing(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Content-Security-Policy": "default-src 'self'"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        csp = [
            f for f in scanner.findings
            if f.title == "Content Security Policy missing"
        ]
        self.assertEqual(csp, [])


    def test_server_version_detection_does_not_flag_generic_proxy(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Server": "edge proxy; protocol 2.0"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "information-disclosure"
        ]
        self.assertEqual(findings, [])

    def test_server_version_detection_handles_patch_versions(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Server": "Apache/2.4.58 (Debian)"},
            status_code=200,
        )

        scanner._headers("https://example.test/", response)

        findings = [
            f for f in scanner.findings
            if f.category == "information-disclosure"
        ]
        self.assertEqual(len(findings), 1)


    def test_cors_wildcard_with_credentials_is_low_severity_warning(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
            status_code=200,
        )

        scanner._cors("https://example.test/", response)

        findings = [f for f in scanner.findings if f.category == "cors"]

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")
        self.assertEqual(findings[0].status, "potential")

    def test_cors_wildcard_without_credentials_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Access-Control-Allow-Origin": "*"},
            status_code=200,
        )

        scanner._cors("https://example.test/", response)

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

    def test_cors_credentials_without_allow_origin_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={"Access-Control-Allow-Credentials": "true"},
            status_code=200,
        )

        scanner._cors("https://example.test/", response)

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

    def test_cors_header_values_are_trimmed_and_case_insensitive(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            headers={
                "Access-Control-Allow-Origin": "  *  ",
                "Access-Control-Allow-Credentials": " TRUE ",
            },
            status_code=200,
        )

        scanner._cors("https://example.test/", response)

        findings = [f for f in scanner.findings if f.category == "cors"]

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")


class SensitiveFileDetectionTests(unittest.TestCase):

    def make_response(self, status=200, headers=None):
        return SimpleNamespace(status_code=status, headers=headers or {})

    def run_with_responses(self, scanner, responses):
        with patch.object(scanner.session, "get", side_effect=responses) as mocked:
            scanner._sensitive_files("http://example.test/", None)
        return mocked

    def test_detects_successful_binary_sensitive_resource(self):
        scanner = Scanner("http://example.test")
        responses = [
            self.make_response(200, {
                "Content-Type": "application/octet-stream",
                "Content-Length": "128",
            })
        ] + [self.make_response(404) for _ in range(4)]

        self.run_with_responses(scanner, responses)
        findings = [f for f in scanner.findings if f.category == "exposure"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_404_with_content_length_is_not_detected(self):
        scanner = Scanner("http://example.test")
        responses = [
            self.make_response(404, {
                "Content-Type": "application/octet-stream",
                "Content-Length": "5000",
            }) for _ in range(5)
        ]

        self.run_with_responses(scanner, responses)
        findings = [f for f in scanner.findings if f.category == "exposure"]
        self.assertEqual(findings, [])

    def test_html_fallback_is_not_detected(self):
        scanner = Scanner("http://example.test")
        responses = [
            self.make_response(200, {
                "Content-Type": "text/html",
                "Content-Length": "4096",
            }) for _ in range(5)
        ]

        self.run_with_responses(scanner, responses)
        findings = [f for f in scanner.findings if f.category == "exposure"]
        self.assertEqual(findings, [])

    def test_missing_content_length_is_not_detected(self):
        scanner = Scanner("http://example.test")
        responses = [
            self.make_response(200, {
                "Content-Type": "application/octet-stream",
            }) for _ in range(5)
        ]

        self.run_with_responses(scanner, responses)
        findings = [f for f in scanner.findings if f.category == "exposure"]
        self.assertEqual(findings, [])

    def test_requests_are_streamed_without_following_redirects(self):
        scanner = Scanner("http://example.test")
        responses = [self.make_response(404) for _ in range(5)]

        mocked = self.run_with_responses(scanner, responses)

        self.assertEqual(mocked.call_count, 5)
        for call in mocked.call_args_list:
            self.assertTrue(call.kwargs["stream"])
            self.assertFalse(call.kwargs["allow_redirects"])



class CORSOriginReflectionTests(unittest.TestCase):

    def test_reflected_origin_with_credentials_is_potential(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "https://untrusted.example",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        scanner._cors_origin_reflection(
            "https://example.test/", response,
            "https://untrusted.example",
        )

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].status, "potential")

    def test_non_reflected_origin_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "https://trusted.example",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        scanner._cors_origin_reflection(
            "https://example.test/", response,
            "https://untrusted.example",
        )

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

    def test_reflection_without_credentials_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "https://untrusted.example",
            },
        )

        scanner._cors_origin_reflection(
            "https://example.test/", response,
            "https://untrusted.example",
        )

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

    def test_wildcard_origin_is_not_reflection(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        scanner._cors_origin_reflection(
            "https://example.test/", response,
            "https://untrusted.example",
        )

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

    def test_non_200_response_is_not_flagged(self):
        scanner = Scanner("https://example.test")
        response = SimpleNamespace(
            status_code=500,
            headers={
                "Access-Control-Allow-Origin": "https://untrusted.example",
                "Access-Control-Allow-Credentials": "true",
            },
        )

        scanner._cors_origin_reflection(
            "https://example.test/", response,
            "https://untrusted.example",
        )

        findings = [f for f in scanner.findings if f.category == "cors"]
        self.assertEqual(findings, [])

if __name__ == "__main__":
    unittest.main()
