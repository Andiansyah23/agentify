import json
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.audit import (
    GENESIS_HASH,
    AuditLogger,
    read_audit_tail,
    verify_audit_log,
)


class TestAuditLogger(unittest.TestCase):
    def test_append_and_verify_valid_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "agent-audit.jsonl"
            logger = AuditLogger(log_path, actor="agent")

            e1 = logger.record("read_file", "ALLOWED", "/srv/projects/app.py", {"lines": 10})
            e2 = logger.record(
                "run_nonroot_command",
                "DENIED",
                "sudo ls",
                {"reason": "blocked", "leak": "Authorization: Bearer super_secret_tok"},
            )
            e3 = logger.record("request_root_command", "QUEUED", "systemctl restart nginx")

            self.assertEqual(e1["seq"], 1)
            self.assertEqual(e1["prev_hash"], GENESIS_HASH)
            self.assertEqual(e2["seq"], 2)
            self.assertEqual(e2["prev_hash"], e1["entry_hash"])
            self.assertEqual(e3["seq"], 3)
            self.assertEqual(e3["prev_hash"], e2["entry_hash"])
            self.assertNotIn("super_secret_tok", json.dumps(e2))

            ok, message, count = verify_audit_log(log_path)
            self.assertTrue(ok, message)
            self.assertEqual(count, 3)

            tail = read_audit_tail(log_path, limit=2)
            self.assertEqual([item["seq"] for item in tail], [2, 3])

    def test_detects_modified_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "agent-audit.jsonl"
            logger = AuditLogger(log_path, actor="agent")
            logger.record("a1", "ALLOWED", "t1")
            logger.record("a2", "ALLOWED", "t2")
            logger.record("a3", "ALLOWED", "t3")

            lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[1])
            tampered["decision"] = "DENIED"
            lines[1] = json.dumps(tampered)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, message, failed_line = verify_audit_log(log_path)
            self.assertFalse(ok)
            self.assertEqual(failed_line, 2)
            self.assertIn("hash mismatch", message.lower())

    def test_detects_deleted_first_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "agent-audit.jsonl"
            logger = AuditLogger(log_path, actor="agent")
            logger.record("a1", "ALLOWED", "t1")
            logger.record("a2", "ALLOWED", "t2")

            lines = log_path.read_text(encoding="utf-8").splitlines()
            log_path.write_text(lines[1] + "\n", encoding="utf-8")

            ok, message, failed_line = verify_audit_log(log_path)
            self.assertFalse(ok)
            self.assertEqual(failed_line, 1)

    def test_empty_or_missing_log_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.jsonl"
            ok, message, count = verify_audit_log(missing)
            self.assertTrue(ok)
            self.assertEqual(count, 0)
            self.assertEqual(read_audit_tail(missing, limit=5), [])


if __name__ == "__main__":
    unittest.main()
