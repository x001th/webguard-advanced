import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard import cli


class CLIModeTests(unittest.TestCase):
    def args(self, active=False, zap=False):
        return SimpleNamespace(active=active, zap=zap)

    def test_passive_label(self):
        self.assertEqual(
            cli._scan_mode_label(self.args()),
            "PASSIVE BASELINE",
        )

    def test_active_label(self):
        self.assertEqual(
            cli._scan_mode_label(self.args(active=True)),
            "ACTIVE (authorized)",
        )

    def test_zap_label_is_not_passive_only(self):
        self.assertEqual(
            cli._scan_mode_label(self.args(zap=True)),
            "PASSIVE + ZAP BASELINE (authorized)",
        )

    def test_active_and_zap_label(self):
        self.assertEqual(
            cli._scan_mode_label(self.args(active=True, zap=True)),
            "ACTIVE + ZAP BASELINE (authorized)",
        )

    def test_passive_recon_completion_label(self):
        self.assertEqual(
            cli._recon_completion_label(self.args()),
            "Passive Recon completed",
        )

    def test_active_recon_completion_label(self):
        self.assertEqual(
            cli._recon_completion_label(self.args(active=True)),
            "Active Recon completed (including endpoint verification)",
        )

    def test_zap_requires_authorization(self):
        args = SimpleNamespace(
            authorized=False,
            target="http://127.0.0.1:3000",
        )

        with (
            patch.object(cli.console, "print"),
            patch.object(cli, "Scanner") as scanner,
            patch.object(cli, "run_zap_baseline") as zap,
        ):
            result = cli.scan(args)

        self.assertEqual(result, 2)
        scanner.assert_not_called()
        zap.assert_not_called()


if __name__ == "__main__":
    unittest.main()
