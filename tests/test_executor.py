import os
import sys
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.config import CommandRule, PolicyConfig
from ethical_server_agent.executor import CommandDeniedError, NonRootExecutor
from ethical_server_agent.policy import PolicyEngine


class TestNonRootExecutor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name)
        self.py_exe = Path(sys.executable).name  # e.g. "python.exe" on Windows or "python3" on Linux

        policy = PolicyConfig(
            allowed_read_paths=(str(self.workspace),),
            allowed_write_paths=(str(self.workspace),),
            allowed_root_write_paths=(),
            nonroot_allowlist={
                self.py_exe: CommandRule(self.py_exe, max_args=16),
            },
            root_allowlist={},
            default_cwd=str(self.workspace),
            nonroot_timeout_seconds=5,
            max_output_bytes=512,
            redact_secrets=True,
        )
        self.executor = NonRootExecutor(PolicyEngine(policy))

    def tearDown(self):
        self.tmp.cleanup()

    def test_runs_allowlisted_command_with_sanitized_env_and_redaction(self):
        script = self.workspace / "emit.py"
        script.write_text(
            "import os\n"
            "print('ENV_LEAK=' + os.environ.get('ESA_TEST_SUPER_SECRET', 'CLEAN'))\n"
            "print('Authorization: Bearer topsecret_tok_999')\n",
            encoding="utf-8",
        )
        old = os.environ.get("ESA_TEST_SUPER_SECRET")
        os.environ["ESA_TEST_SUPER_SECRET"] = "LEAKED_VALUE"
        try:
            res = self.executor.run_command([self.py_exe, str(script)], cwd=str(self.workspace))
        finally:
            if old is None:
                os.environ.pop("ESA_TEST_SUPER_SECRET", None)
            else:
                os.environ["ESA_TEST_SUPER_SECRET"] = old

        self.assertEqual(res["exit_code"], 0)
        self.assertIn("ENV_LEAK=CLEAN", res["stdout"])
        self.assertNotIn("topsecret_tok_999", res["stdout"])
        self.assertFalse(res["truncated"])

    def test_truncates_oversized_output(self):
        script = self.workspace / "big_out.py"
        script.write_text("print('X' * 5000)\n", encoding="utf-8")
        res = self.executor.run_command([self.py_exe, str(script)], cwd=str(self.workspace))
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(res["truncated"])
        self.assertLessEqual(len(res["stdout"].encode("utf-8")), 600)

    def test_enforces_timeout(self):
        script = self.workspace / "slow.py"
        script.write_text("import time; time.sleep(3)\n", encoding="utf-8")
        res = self.executor.run_command([self.py_exe, str(script)], cwd=str(self.workspace), timeout_seconds=1)
        self.assertTrue(res["timed_out"])
        self.assertEqual(res["exit_code"], -1)

    def test_denies_unallowlisted_and_tier0_commands(self):
        with self.assertRaises(CommandDeniedError):
            self.executor.run_command(["sudo", "id"], cwd=str(self.workspace))
        with self.assertRaises(CommandDeniedError):
            self.executor.run_command(["rm", "-rf", "/"], cwd=str(self.workspace))

    def test_server_health_returns_structured_metrics(self):
        health = self.executor.server_health()
        self.assertIn("hostname", health)
        self.assertIn("platform", health)
        self.assertIn("disk", health)


if __name__ == "__main__":
    unittest.main()
