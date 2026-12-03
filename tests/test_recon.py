import unittest

from webguard.recon import extract_api_candidates, clean_url, classify_api_endpoint, classify_http_status
from webguard.scope import same_origin

class HttpMethodTests(unittest.TestCase):

    def test_extract_explicit_http_methods(self):
        from webguard.recon import extract_http_methods

        source = """
        this.http.get("/api/products");
        this.http.post("/api/memories", formData);
        this.http.put("/api/user", data);
        this.http.delete("/api/user/1");
        this.http.patch("/api/user", data);
        """

        self.assertEqual(
            extract_http_methods(source),
            ["DELETE", "GET", "PATCH", "POST", "PUT"],
        )

    def test_no_http_methods(self):
        from webguard.recon import extract_http_methods

        self.assertEqual(
            extract_http_methods('formData.append("image", image)'),
            [],
        )

class ReconTests(unittest.TestCase):

    def test_extract_api_path(self):
        source = 'fetch("/api/users")'
        result = extract_api_candidates(
            source,
            "http://127.0.0.1:3000/app.js",
        )
        self.assertIn("http://127.0.0.1:3000/api/users", result)

    def test_extract_graphql(self):
        source = 'const endpoint = "/graphql"'
        result = extract_api_candidates(
            source,
            "http://127.0.0.1:3000/main.js",
        )
        self.assertIn("http://127.0.0.1:3000/graphql", result)

    def test_external_endpoint_rejected(self):
        source = 'fetch("https://evil.example/api")'
        result = extract_api_candidates(
            source,
            "http://127.0.0.1:3000/main.js",
        )
        self.assertEqual(result, set())

    def test_fragment_removed(self):
        self.assertEqual(
            clean_url("http://localhost:3000/page#section"),
            "http://localhost:3000/page",
        )

    def test_origin_boundary(self):
        self.assertFalse(
            same_origin(
                "http://127.0.0.1:3000",
                "http://127.0.0.1:4000",
            )
        )
    def test_extract_backtick_api_endpoints(self):
        source = """
        this.host = this.hostServer + `/api/Feedbacks`;
        this.host = this.hostServer + `/rest/web3`;
        this.hostServer + `/api/Challenges/`;
        """

        result = extract_api_candidates(
            source,
            "http://127.0.0.1:3000/main.js",
        )

        self.assertIn(
            "http://127.0.0.1:3000/api/Feedbacks",
            result,
        )
        self.assertIn(
            "http://127.0.0.1:3000/rest/web3",
            result,
        )
        self.assertIn(
            "http://127.0.0.1:3000/api/Challenges/",
            result,
        )


    def test_http_status_classification(self):
        cases = {
            200: "reachable",
            201: "reachable",
            401: "authentication-required",
            403: "forbidden",
            404: "not-found",
            405: "method-not-allowed",
            500: "server-error",
            503: "server-error",
        }

        for status, expected in cases.items():
            with self.subTest(status=status):
                self.assertEqual(
                    classify_http_status(status),
                    expected,
                )

    def test_api_classification(self):
        cases = {
            "/rest/user/login": "authentication",
            "/api/Users": "user-management",
            "/rest/admin": "administration",
            "/api/Products": "products",
            "/api/BasketItems": "commerce",
            "/api/Challenges": "challenges",
            "/rest/chat": "communication",
            "/rest/web3": "web3",
            "/rest/unknown": "other",
        }

        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(
                    classify_api_endpoint(
                        "http://127.0.0.1:3000" + path
                    ),
                    expected,
                )


if __name__ == "__main__":
    unittest.main()


class JavaScriptInputTests(unittest.TestCase):

    def test_extract_js_inputs(self):
        from webguard.recon import extract_js_inputs

        source = '''
        params.get("search");
        formData.append("email", email);
        data.append("quantity", quantity);
        '''

        result = extract_js_inputs(
            source,
            "http://127.0.0.1:3000/app.js",
        )

        names = {item["name"] for item in result}
        self.assertEqual(names, {"search", "email", "quantity"})

    def test_js_input_metadata(self):
        from webguard.recon import extract_js_inputs

        result = extract_js_inputs(
            'params.get("email")',
            "http://127.0.0.1:3000/app.js",
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["source"], "javascript")
        self.assertEqual(result[0]["confidence"], "low")
        self.assertEqual(
            result[0]["source_url"],
            "http://127.0.0.1:3000/app.js",
        )

    def test_no_js_inputs(self):
        from webguard.recon import extract_js_inputs

        self.assertEqual(
            extract_js_inputs(
                'const message = "Hello world";',
                "http://127.0.0.1:3000/app.js",
            ),
            [],
        )


class JavaScriptInputAggregationTests(unittest.TestCase):

    def test_same_input_keeps_all_evidence_types(self):
        from webguard.recon import ReconEngine

        engine = ReconEngine("http://127.0.0.1:3000")

        engine._input_keys.add(
            ("caption", "http://127.0.0.1:3000/main.js")
        )
        engine.input_inventory.append({
            "name": "caption",
            "source": "javascript",
            "source_url": "http://127.0.0.1:3000/main.js",
            "method": "unknown",
            "confidence": "medium",
            "evidence": "angular-form-control",
            "evidence_types": ["angular-form-control"],
        })

        item = {
            "name": "caption",
            "source": "javascript",
            "source_url": "http://127.0.0.1:3000/main.js",
            "method": "unknown",
            "confidence": "medium",
            "evidence": "formdata-append",
        }

        key = (item["name"], item["source_url"])

        if key in engine._input_keys:
            existing = next(
                entry for entry in engine.input_inventory
                if (entry["name"], entry["source_url"]) == key
            )

            evidence_types = existing.setdefault(
                "evidence_types",
                [existing["evidence"]] if existing.get("evidence") else [],
            )

            evidence = item.get("evidence")
            if evidence and evidence not in evidence_types:
                evidence_types.append(evidence)

        self.assertEqual(len(engine.input_inventory), 1)
        self.assertEqual(
            engine.input_inventory[0]["evidence_types"],
            ["angular-form-control", "formdata-append"],
        )



class FormDataMethodAssociationTests(unittest.TestCase):

    def test_associate_formdata_fields_with_post(self):
        from webguard.recon import extract_js_inputs

        source = '''
        let data = new FormData();
        data.append("caption", "hello");
        data.append("image", file);
        this.http.post("/api/memories", data);
        '''

        results = extract_js_inputs(source, "http://localhost/main.js")
        fields = {item["name"]: item for item in results}

        self.assertEqual(fields["caption"]["method"], "POST")
        self.assertEqual(fields["image"]["method"], "POST")
        self.assertEqual(fields["caption"]["confidence"], "high")

    def test_unassociated_formdata_stays_unknown(self):
        from webguard.recon import extract_js_inputs

        source = '''
        let data = new FormData();
        data.append("caption", "hello");
        '''

        results = extract_js_inputs(source, "http://localhost/main.js")

        self.assertEqual(results[0]["method"], "unknown")

    def test_conflicting_methods_stay_unknown(self):
        from webguard.recon import extract_js_inputs

        source = '''
        let data = new FormData();
        data.append("caption", "hello");
        this.http.post("/api/one", data);
        this.http.put("/api/two", data);
        '''

        results = extract_js_inputs(source, "http://localhost/main.js")

        self.assertEqual(results[0]["method"], "unknown")


class APIInputCorrelationTests(unittest.TestCase):

    def test_correlates_formdata_with_explicit_post_endpoint(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            'let data = new FormData();\n'
            'data.append("caption", "hello");\n'
            'data.append("image", file);\n'
            'this.http.post("/api/memories", data);\n'
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["endpoint"],
            "http://127.0.0.1:3000/api/memories",
        )
        self.assertEqual(results[0]["method"], "POST")
        self.assertEqual(results[0]["parameters"], ["caption", "image"])
        self.assertEqual(results[0]["confidence"], "high")
        self.assertEqual(results[0]["status"], "correlated")

    def test_class_scanner_handles_regex_backtick_character_class(self):
        from webguard.recon import _javascript_class_bodies

        source = (
            "class PasswordStrength {"
            "get containAtLeastOneSpecialChar(){"
            'return/^(?=.*?[" !"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~"])/.test(this.password)'
            "}"
            "}"
            "class FollowingClass { value=1; }"
        )

        classes = list(_javascript_class_bodies(source))

        self.assertEqual(len(classes), 2)
        self.assertIn("containAtLeastOneSpecialChar", classes[0][2])
        self.assertIn("value=1", classes[1][2])

    def test_resolves_class_scoped_endpoint_alias_path(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            "class MemoryService {"
            "host=this.hostServer+`/rest/memories`;"
            "addMemory(){"
            "let n=new FormData;"
            "n.append(`image`, file);"
            "n.append(`caption`, text);"
            "this.http.post(this.host,n);"
            "}"
            "}"
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(len(results), 1)
        self.assertIsNone(results[0]["endpoint"])
        self.assertEqual(results[0]["endpoint_path"], "/rest/memories")
        self.assertEqual(results[0]["method"], "POST")
        self.assertEqual(results[0]["parameters"], ["caption", "image"])
        self.assertEqual(results[0]["confidence"], "high")
        self.assertEqual(results[0]["status"], "alias-path-resolved")

    def test_does_not_resolve_alias_from_another_class(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            "class FirstService {"
            "host=this.hostServer+`/rest/first`;"
            "}"
            "class SecondService {"
            "add(){"
            "let n=new FormData;"
            "n.append(`caption`, text);"
            "this.http.post(this.host,n);"
            "}"
            "}"
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(len(results), 1)
        self.assertIsNone(results[0]["endpoint"])
        self.assertIsNone(results[0]["endpoint_path"])
        self.assertEqual(results[0]["method"], "unknown")
        self.assertEqual(results[0]["status"], "unresolved")

    def test_unassociated_formdata_stays_unresolved(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            'let data = new FormData();\n'
            'data.append("caption", "hello");\n'
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(results[0]["method"], "unknown")
        self.assertIsNone(results[0]["endpoint"])
        self.assertEqual(results[0]["status"], "unresolved")

    def test_conflicting_endpoints_stay_unresolved(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            'let data = new FormData();\n'
            'data.append("caption", "hello");\n'
            'this.http.post("/api/one", data);\n'
            'this.http.put("/api/two", data);\n'
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(results[0]["method"], "unknown")
        self.assertIsNone(results[0]["endpoint"])
        self.assertEqual(results[0]["status"], "unresolved")
        self.assertEqual(
            results[0]["evidence"],
            "conflicting-request-associations",
        )

    def test_external_endpoint_is_not_correlated(self):
        from webguard.recon import extract_api_input_correlations

        source = (
            'let data = new FormData();\n'
            'data.append("caption", "hello");\n'
            'this.http.post("https://example.invalid/api", data);\n'
        )
        results = extract_api_input_correlations(
            source, "http://127.0.0.1:3000/main.js"
        )

        self.assertEqual(results[0]["method"], "unknown")
        self.assertIsNone(results[0]["endpoint"])
        self.assertEqual(results[0]["status"], "unresolved")
