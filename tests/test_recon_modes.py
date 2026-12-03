import unittest
from types import SimpleNamespace
from unittest.mock import patch

from webguard.recon import ReconEngine


class ReconModeTests(unittest.TestCase):
    target = "http://127.0.0.1:3000/"

    def run_engine(self, verify_endpoints=None):
        kwargs = {"max_pages": 1, "delay": 0}
        if verify_endpoints is not None:
            kwargs["verify_endpoints"] = verify_endpoints

        engine = ReconEngine(self.target, **kwargs)
        response = SimpleNamespace(
            url=self.target,
            status_code=200,
            headers={},
            close=lambda: None,
        )

        with (
            patch.object(engine, "_get", return_value=(response, "")),
            patch.object(engine, "_inspect_javascript") as inspect_js,
            patch.object(engine, "_verify_api_endpoints") as verify,
        ):
            engine.run()
            inspect_js.assert_called_once()

        return verify

    def test_default_passive_mode_skips_endpoint_verification(self):
        verify = self.run_engine()
        verify.assert_not_called()

    def test_active_mode_runs_endpoint_verification(self):
        verify = self.run_engine(verify_endpoints=True)
        verify.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
