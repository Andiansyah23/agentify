import json
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.config import PolicyConfig, RuntimePaths, load_policy
from ethical_server_agent.redactor import redact_obj, redact_text


class TestConfigAndRedactor(unittest.TestCase):
    def test_load_example_ubuntu_debian_policy(self):
        example = (
            Path(__file__).resolve().parents[1]
            / "config"
            / "policy.ubuntu-debian.example.json"
        )
        policy = load_policy(example)
        self.assertIsInstance(policy, PolicyConfig)
        self.assertIn("/srv/projects", policy.allowed_write_paths)
        self.assertIn("git", policy.nonroot_allowlist)
        self.assertIn("systemctl", policy.root_allowlist)
        self.assertEqual(policy.approval_ttl_seconds, 600)
        self.assertTrue(policy.redact_secrets)

    def test_load_policy_rejects_non_https_webhook(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.json"
            p.write_text(
                json.dumps(
                    {
                        "allowed_read_paths": [tmp],
                        "allowed_write_paths": [tmp],
                        "allowed_root_write_paths": [],
                        "nonroot_allowlist": {},
                        "root_allowlist": {},
                        "notifications": {
                            "webhook_url": "http://insecure.example/hook"
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_load_policy_rejects_invalid_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.json"
            p.write_text(
                json.dumps(
                    {
                        "allowed_read_paths": [tmp],
                        "allowed_write_paths": [],
                        "allowed_root_write_paths": [],
                        "nonroot_allowlist": {},
                        "root_allowlist": {},
                        "limits": {"approval_ttl_seconds": 0},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_policy(p)

    def test_redact_text_masks_keys_tokens_and_passwords(self):
        sample = (
            "Authorization: Bearer supersecret.jwt.token\n"
            "AWS=AKIA1234567890ABCDEF\n"
            "GH=ghp_1234567890abcdefghij1234567890abcd\n"
            "OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
            "DB_PASSWORD=my_secret_pw\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        redacted = redact_text(sample)
        self.assertNotIn("supersecret.jwt.token", redacted)
        self.assertNotIn("AKIA1234567890ABCDEF", redacted)
        self.assertNotIn("ghp_1234567890abcdefghij1234567890abcd", redacted)
        self.assertNotIn("sk-proj-abcdefghijklmnopqrstuvwxyz123456", redacted)
        self.assertNotIn("my_secret_pw", redacted)
        self.assertNotIn("abcdef123456", redacted)
        self.assertIn("[REDACTED", redacted)

    def test_redact_obj_handles_nested_structures(self):
        data = {
            "headers": ["Authorization: Bearer abcdef12345"],
            "nested": {"token": "API_TOKEN=xyz987654", "count": 3},
        }
        cleaned = redact_obj(data)
        self.assertNotIn("abcdef12345", cleaned["headers"][0])
        self.assertNotIn("xyz987654", cleaned["nested"]["token"])
        self.assertEqual(cleaned["nested"]["count"], 3)

    def test_runtime_paths_from_env(self):
        paths = RuntimePaths.from_env(
            {
                "ESA_POLICY_PATH": "/tmp/p.json",
                "ESA_STATE_DIR": "/tmp/state",
                "ESA_LOG_DIR": "/tmp/logs",
                "ESA_BACKUP_DIR": "/tmp/backups",
            }
        )
        self.assertEqual(paths.policy_path, Path("/tmp/p.json"))
        self.assertEqual(paths.state_dir, Path("/tmp/state"))
        self.assertEqual(paths.log_dir, Path("/tmp/logs"))
        self.assertEqual(paths.backup_dir, Path("/tmp/backups"))


if __name__ == "__main__":
    unittest.main()
