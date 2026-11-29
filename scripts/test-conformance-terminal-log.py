#!/usr/bin/env python3
"""Verify acceptance against the release's original analyzer and completed exports."""
from contextlib import redirect_stdout
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


class ResultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        verifier = runpy.run_path("scripts/verify-conformance-results.py")
        cls.run_native = staticmethod(verifier["run"])
        cls.check_module = staticmethod(verifier["check_module"])
        suite = verifier["SUITE_SCRIPTS"]
        sys.path.insert(0, str(suite))
        with redirect_stdout(sys.stdout):
            cls.analyze = staticmethod(runpy.run_path(str(suite / "run-test-plan.py"))["analyze_result_logs"])
        cls.skips = json.loads(Path("examples/fapi2_sp_op_private_key_dpop/skips.json").read_bytes())
        cls.failures = json.loads(Path("examples/oidc/failures.json").read_bytes())

    def test_exact_skip(self):
        skip, = self.skips
        name, config = skip["test-name"], skip["configuration-filename"]
        info = {"testName": name, "testId": "synthetic", "variant": skip["variant"], "status": "FINISHED", "result": "SKIPPED"}
        event = {"src": name, "msg": skip["skip-message"], "result": "SKIPPED"}

        def check(details, events, config_file=config):
            return self.check_module({"testInfo": details, "results": events}, config_file, [], self.skips, self.analyze)

        self.assertEqual(check(info, [event]), self.skips)
        cases = [
            (info, [], config), (info, [dict(event, msg="other")], config),
            (info, [dict(event, src="another module")], config), (info, [event, event], config),
            (dict(info, result="FAILED"), [event], config), (dict(info, result="PASSED"), [event], config),
            (dict(info, status="INTERRUPTED"), [event], config), (info, [event], "./examples/other/config.json"),
            (dict(info, variant={**info["variant"], "client_auth_type": "mtls"}), [event], config),
            (dict(info, variant={**info["variant"], "sender_constrain": "mtls"}), [event], config),
            (info, [event, {"result": "FAILURE", "src": "RequiredCondition"}], config),
        ]
        for index, case in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                check(*case)

    def test_native_failures_cannot_pass(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = root / "run-test-plan.py"
            with patch.dict(self.run_native.__globals__, {"SUITE_SCRIPTS": root}):
                runner.write_text('raise SystemExit(7)\n')
                self.assertEqual(self.run_native(["--export-dir", tmp]), 7)
                runner.write_text('print("Unknown block ID in results: test-fixture")\n')
                with self.assertRaisesRegex(ValueError, "stopped reading"):
                    self.run_native(["--export-dir", tmp])

    def test_complete_log(self):
        start = {"startBlock": True, "src": "-START-BLOCK-", "blockId": "tied", "msg": "fixture", "time": 10}
        result = {"result": "SUCCESS", "src": "MapJwksToValidationLocation", "blockId": "tied", "time": 10}
        expected = {"result": "FAILURE", "src": "VerifyNewJwksHasNewSigningKey", "time": 11}
        info = {"testId": "synthetic", "testName": "oidcc-server-rotate-keys", "variant": {"response_type": "code"},
                "status": "FINISHED", "result": "FAILED"}

        def check(events):
            return self.check_module({"testInfo": info, "results": events}, "./examples/oidc/config.json",
                                     self.failures, [], self.analyze)

        tied = [result, start, expected]
        self.assertEqual(check([start, result, expected]), [])
        for index, events in enumerate((tied, [result, expected], [result, dict(start, time=12), expected],
                                        [start, result, dict(start), expected], [result, start],
                                        [*tied, {"result": "FAILURE", "src": "Unexpected", "time": 12}])):
            with self.subTest(index=index), self.assertRaises(ValueError):
                check(events)


if __name__ == "__main__":
    unittest.main()
