import unittest

from webguard.config import ScanConfig
from webguard.engine import Scanner


class EngineConfigTests(unittest.TestCase):

    def test_nuclei_command_uses_config(self):
        config = ScanConfig(
            nuclei_rate_limit=3,
            nuclei_concurrency=2,
            nuclei_timeout=8,
            nuclei_retries=0,
            nuclei_tags=("misconfig", "exposure"),
            nuclei_severities=("medium", "high"),
        )

        scanner = Scanner(
            "http://127.0.0.1:3000",
            config=config,
        )

        command = scanner._build_nuclei_command()

        self.assertIn("3", command)
        self.assertIn("2", command)
        self.assertIn("8", command)
        self.assertIn("misconfig,exposure", command)
        self.assertIn("medium,high", command)

        self.assertEqual(command[0], "nuclei")
        self.assertIn("-no-interactsh", command)
        self.assertIn("-disable-clustering", command)

    def test_nuclei_process_timeout_default(self):
        config = ScanConfig()
        self.assertEqual(config.nuclei_process_timeout, 180)

    def test_reject_invalid_process_timeout(self):
        with self.assertRaises(ValueError):
            ScanConfig(nuclei_process_timeout=10)


    def test_nuclei_adds_detected_technology_tags(self):
        scanner = Scanner("http://127.0.0.1:3000")
        recon_data = {
            "technology_details": [
                {"name": "WordPress"},
                {"name": "Laravel"},
                {"name": "Unknown CMS"},
            ]
        }

        command = scanner._build_nuclei_command(recon_data=recon_data)
        tags = command[command.index("-tags") + 1].split(",")

        for tag in ("misconfig", "exposure", "cve", "sqli", "xss"):
            self.assertIn(tag, tags)
        self.assertIn("wordpress", tags)
        self.assertIn("laravel", tags)
        self.assertNotIn("Unknown CMS", tags)
        self.assertEqual(tags.count("wordpress"), 1)

    def test_nuclei_keeps_default_tags_without_recon(self):
        scanner = Scanner("http://127.0.0.1:3000")
        command = scanner._build_nuclei_command()
        tags = command[command.index("-tags") + 1].split(",")

        self.assertEqual(
            tags,
            ["misconfig", "exposure", "cve", "sqli", "xss"],
        )


if __name__ == "__main__":
    unittest.main()
