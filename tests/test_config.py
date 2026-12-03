import unittest

from webguard.config import ScanConfig


class ScanConfigTests(unittest.TestCase):

    def test_default_configuration(self):
        config = ScanConfig()

        self.assertEqual(config.max_pages, 30)
        self.assertEqual(config.max_requests, 150)
        self.assertEqual(config.nuclei_rate_limit, 5)
        self.assertEqual(config.nuclei_retries, 0)

    def test_reject_invalid_request_limit(self):
        with self.assertRaises(ValueError):
            ScanConfig(max_requests=0)

    def test_reject_excessive_nuclei_rate(self):
        with self.assertRaises(ValueError):
            ScanConfig(nuclei_rate_limit=100)

    def test_reject_invalid_timeout(self):
        with self.assertRaises(ValueError):
            ScanConfig(timeout=0)

    def test_reject_empty_nuclei_tags(self):
        with self.assertRaises(ValueError):
            ScanConfig(nuclei_tags=())


if __name__ == "__main__":
    unittest.main()
