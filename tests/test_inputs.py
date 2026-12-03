import unittest

from webguard.inputs import discover_inputs
from webguard.scope import origin


class InputDiscoveryTests(unittest.TestCase):

    def test_extract_get_parameters(self):
        url = "http://127.0.0.1:3000/search?q=test&page=2"

        result = discover_inputs(url, "", origin(url))

        self.assertEqual(len(result), 2)
        self.assertEqual(
            {item["name"] for item in result},
            {"q", "page"},
        )

    def test_extract_form_fields(self):
        url = "http://127.0.0.1:3000/login"

        html = """
        <form action="/login" method="POST">
            <input name="email" type="email">
            <input name="password" type="password">
        </form>
        """

        result = discover_inputs(url, html, origin(url))

        self.assertEqual(len(result), 2)
        self.assertTrue(all(item["method"] == "POST" for item in result))

    def test_reject_external_form(self):
        url = "http://127.0.0.1:3000/"

        html = """
        <form action="https://example.com/submit" method="POST">
            <input name="test">
        </form>
        """

        result = discover_inputs(url, html, origin(url))

        self.assertEqual(result, [])

    def test_ignore_unnamed_fields(self):
        url = "http://127.0.0.1:3000/"

        html = """
        <form>
            <input type="text">
            <input name="username">
        </form>
        """

        result = discover_inputs(url, html, origin(url))

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "username")


if __name__ == "__main__":
    unittest.main()
