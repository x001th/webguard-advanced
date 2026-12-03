import unittest

from webguard.xss import detect_reflected_parameters


class ReflectedXSSTests(unittest.TestCase):

    def test_detects_html_body_reflection(self):
        result = detect_reflected_parameters(
            "http://localhost/search?q=marker123",
            "<p>marker123</p>",
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["context"], "html-body")

    def test_detects_html_attribute_reflection(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=marker123",
            '<input value="marker123">',
        )
        self.assertEqual(result[0]["context"], "html-attribute")

    def test_detects_javascript_reflection(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=marker123",
            '<script>const value = "marker123";</script>',
        )
        self.assertEqual(result[0]["context"], "javascript")

    def test_detects_url_attribute_reflection(self):
        result = detect_reflected_parameters(
            "http://localhost/?next=marker123",
            '<a href="marker123">Open</a>',
        )
        self.assertEqual(result[0]["context"], "url-attribute")

    def test_detects_javascript_event_attribute(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=marker123",
            '<button onclick="run(\'marker123\')">Go</button>',
        )
        self.assertEqual(
            result[0]["context"],
            "javascript-attribute",
        )

    def test_ignores_html_escaped_value(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=%3Cscript%3Emarker123%3C%2Fscript%3E",
            "&lt;script&gt;marker123&lt;/script&gt;",
        )
        self.assertEqual(result, [])

    def test_ignores_short_values(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=ab",
            "<p>ab</p>",
        )
        self.assertEqual(result, [])

    def test_ignores_unreflected_parameters(self):
        result = detect_reflected_parameters(
            "http://localhost/?q=marker123",
            "<p>Welcome</p>",
        )
        self.assertEqual(result, [])

    def test_does_not_store_reflected_value(self):
        result = detect_reflected_parameters(
            "http://localhost/?secret=private-marker-123",
            "<p>private-marker-123</p>",
        )
        self.assertNotIn("value", result[0])


if __name__ == "__main__":
    unittest.main()
