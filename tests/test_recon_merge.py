import unittest

from webguard.recon import ReconEngine


class ReconMergeTests(unittest.TestCase):
    def setUp(self):
        self.engine = ReconEngine("http://127.0.0.1:3000")

    def item(self, method, confidence="medium", evidence="FormData"):
        return {
            "name": "caption",
            "source_url": "http://127.0.0.1:3000/app.js",
            "method": method,
            "confidence": confidence,
            "evidence": evidence,
        }

    def test_unknown_method_upgraded_to_post(self):
        self.engine._merge_input_item(self.item("unknown", "low"))
        self.engine._merge_input_item(self.item("POST", "high", "Angular"))
        result = self.engine.input_inventory[0]
        self.assertEqual(result["method"], "POST")
        self.assertEqual(result["confidence"], "high")

    def test_conflicting_methods_become_unknown(self):
        self.engine._merge_input_item(self.item("POST", "high"))
        self.engine._merge_input_item(self.item("PUT", "high", "Angular"))
        result = self.engine.input_inventory[0]
        self.assertEqual(result["method"], "unknown")
        self.assertEqual(result["confidence"], "low")

    def test_evidence_types_are_aggregated(self):
        self.engine._merge_input_item(self.item("unknown", "low"))
        self.engine._merge_input_item(self.item("unknown", "medium", "Angular"))
        self.assertEqual(
            self.engine.input_inventory[0]["evidence_types"],
            ["FormData", "Angular"],
        )


if __name__ == "__main__":
    unittest.main()
