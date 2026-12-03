import unittest
from webguard.scope import normalize_target, origin, is_local_host

class ScopeTests(unittest.TestCase):
    def test_add_scheme(self):
        self.assertEqual(normalize_target("example.com"), "https://example.com/")
    def test_reject_bad_scheme(self):
        with self.assertRaises(ValueError): normalize_target("ftp://example.com")
    def test_origin(self):
        self.assertEqual(origin("https://example.com/a"), "https://example.com")
    def test_loopback(self):
        self.assertTrue(is_local_host("127.0.0.1"))

if __name__ == "__main__": unittest.main()
