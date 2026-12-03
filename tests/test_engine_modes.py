import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard.engine import Scanner


class ScanModeTests(unittest.TestCase):

    def make_scanner(self):
        target = "http://127.0.0.1:3000/"
        response = SimpleNamespace(
            url=target,
            status_code=200,
            headers={"Content-Type": "text/plain"},
            cookies=[],
        )
        scanner = Scanner(target, delay=0)
        return scanner, target, response

    def test_passive_baseline_does_not_probe_sensitive_files(self):
        scanner, target, response = self.make_scanner()

        with patch.object(
            scanner, "fetch", return_value=(response, "baseline")
        ), patch.object(scanner, "_headers"), \
             patch.object(scanner, "_cookies"), \
             patch.object(scanner, "_cors"), \
             patch.object(scanner, "_sensitive_files") as sensitive, \
             patch.object(scanner, "_secrets"), \
             patch.object(scanner, "_sql_error_indicators"), \
             patch("webguard.engine.time.sleep"):

            scanner.baseline()

        sensitive.assert_not_called()

    def test_active_baseline_probes_sensitive_files(self):
        scanner, target, response = self.make_scanner()

        with patch.object(
            scanner, "fetch", return_value=(response, "baseline")
        ), patch.object(scanner, "_headers"), \
             patch.object(scanner, "_cookies"), \
             patch.object(scanner, "_cors"), \
             patch.object(scanner, "_sensitive_files") as sensitive, \
             patch.object(scanner, "_secrets"), \
             patch.object(scanner, "_sql_error_indicators"), \
             patch("webguard.engine.time.sleep"):

            scanner.baseline(active=True)

        sensitive.assert_called_once_with(target, response)


    def test_passive_mode_skips_cors_origin_probe(self):
        scanner, target, response = self.make_scanner()

        with patch.object(
            scanner, "fetch", return_value=(response, "baseline")
        ), patch.object(scanner, "_headers"), \
             patch.object(scanner, "_cookies"), \
             patch.object(scanner, "_cors"), \
             patch.object(scanner, "_sensitive_files"), \
             patch.object(scanner, "_probe_cors_origin") as cors_probe, \
             patch.object(scanner, "_secrets"), \
             patch.object(scanner, "_sql_error_indicators"), \
             patch("webguard.engine.time.sleep"):

            scanner.baseline(active=False)

        cors_probe.assert_not_called()

    def test_active_mode_runs_cors_origin_probe(self):
        scanner, target, response = self.make_scanner()

        with patch.object(
            scanner, "fetch", return_value=(response, "baseline")
        ), patch.object(scanner, "_headers"), \
             patch.object(scanner, "_cookies"), \
             patch.object(scanner, "_cors"), \
             patch.object(scanner, "_sensitive_files"), \
             patch.object(scanner, "_probe_cors_origin") as cors_probe, \
             patch.object(scanner, "_secrets"), \
             patch.object(scanner, "_sql_error_indicators"), \
             patch("webguard.engine.time.sleep"):

            scanner.baseline(active=True)

        cors_probe.assert_called_once_with(target)


if __name__ == "__main__":
    unittest.main()
