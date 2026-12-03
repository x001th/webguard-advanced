import unittest

from webguard.recon import detect_technologies


class TechnologyDetectionTests(unittest.TestCase):

    def detected_names(self, content, source):
        return {
            item["name"]
            for item in detect_technologies(content, source)
        }

    def test_detect_angular_from_html(self):
        result = detect_technologies(
            '<html ng-version="17.3.0"></html>',
            "html",
        )
        self.assertEqual(result[0]["name"], "Angular")
        self.assertEqual(result[0]["confidence"], "high")

    def test_detect_react_from_html(self):
        self.assertIn(
            "React",
            self.detected_names(
                '<script src="/static/react.production.min.js"></script>',
                "html",
            ),
        )

    def test_detect_wordpress_from_html(self):
        self.assertIn(
            "WordPress",
            self.detected_names(
                '<link href="/wp-content/themes/site/style.css">',
                "html",
            ),
        )

    def test_detect_nextjs_from_html(self):
        self.assertIn(
            "Next.js",
            self.detected_names(
                '<script src="/_next/static/chunks/main.js"></script>',
                "html",
            ),
        )

    def test_detect_angular_from_javascript(self):
        self.assertIn(
            "Angular",
            self.detected_names(
                'import { Component } from "@angular/core";',
                "javascript",
            ),
        )

    def test_detect_angular_from_production_javascript_bundle(self):
        result = detect_technologies(
            "this._ngZone.runOutsideAngular(()=>{return true})",
            "javascript",
        )
        self.assertTrue(result)
        self.assertEqual(result[0]["name"], "Angular")
        self.assertEqual(result[0]["confidence"], "high")

    def test_does_not_detect_angular_from_unrelated_javascript(self):
        self.assertEqual(
            detect_technologies(
                "function app(){ console.log('hello'); }",
                "javascript",
            ),
            [],
        )

    def test_source_type_is_respected(self):
        self.assertEqual(
            detect_technologies(
                '<html ng-version="17.0"></html>',
                "javascript",
            ),
            [],
        )

    def test_unknown_content_returns_no_technology(self):
        self.assertEqual(
            detect_technologies(
                "<html><body>Hello world</body></html>",
                "html",
            ),
            [],
        )

    def test_detection_includes_evidence(self):
        result = detect_technologies(
            '<app-root ng-version="17.0"></app-root>',
            "html",
        )
        self.assertTrue(result)
        self.assertIn("evidence", result[0])
        self.assertIn("source", result[0])
        self.assertIn("confidence", result[0])


class TechnologyResultsTests(unittest.TestCase):

    def test_results_contains_technology_details(self):
        from webguard.recon import ReconEngine

        engine = ReconEngine("http://127.0.0.1:3000")
        try:
            engine._record_technology({
                "name": "Angular",
                "source": "html",
                "evidence": "ng-version",
                "confidence": "high",
            })

            result = engine.results()

            self.assertIn("Angular", result["technologies"])
            self.assertEqual(len(result["technology_details"]), 1)
            self.assertEqual(
                result["technology_details"][0]["name"],
                "Angular",
            )
        finally:
            engine.session.close()


if __name__ == "__main__":
    unittest.main()
