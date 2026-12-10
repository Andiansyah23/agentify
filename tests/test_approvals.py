import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ethical_server_agent.approvals import (
    ApprovalIntegrityError,
    ApprovalQueue,
    ApprovalStateError,
)
from ethical_server_agent.notifier import send_webhook_notification


class TestApprovalQueueAndNotifier(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self.tmp.name)
        self.queue = ApprovalQueue(self.state_dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_command_request_lifecycle_and_redaction(self):
        rec = self.queue.create_command_request(
            argv=["systemctl", "restart", "nginx"],
            cwd=None,
            reason="Apply updated TLS config",
            rollback_note="Restore previous nginx site config",
            ttl_seconds=600,
        )
        self.assertEqual(rec.status, "PENDING")
        self.assertEqual(rec.kind, "root_command")
        self.assertEqual(len(rec.fingerprint), 64)

        verified, payload = self.queue.load_and_verify_for_approval(
            rec.request_id, expected_fingerprint_prefix=rec.fingerprint[:8]
        )
        self.assertIsNone(payload)
        self.assertEqual(verified.argv, ["systemctl", "restart", "nginx"])

        self.queue.mark_executing(rec.request_id, admin_user="admin")
        self.queue.mark_completed(
            rec.request_id,
            exit_code=0,
            stdout="restarted ok; token=Authorization: Bearer secret123",
            stderr="",
            failed=False,
        )

        final = self.queue.get_request(rec.request_id)
        self.assertIsNotNone(final)
        self.assertEqual(final.status, "COMPLETED")
        self.assertEqual(final.exit_code, 0)
        self.assertEqual(final.decided_by, "admin")
        self.assertNotIn("secret123", final.stdout or "")

    def test_file_write_request_and_anti_toctou_staged_tampering(self):
        content = b"server { listen 80; }\n"
        rec = self.queue.create_file_write_request(
            target_path="/etc/nginx/sites-available/demo.conf",
            content_bytes=content,
            diff_preview="+server { listen 80; }\n",
            reason="Add demo virtual host",
            rollback_note="Remove demo.conf",
            ttl_seconds=600,
        )
        verified, payload = self.queue.load_and_verify_for_approval(rec.request_id)
        self.assertEqual(payload, content)
        self.assertEqual(verified.target_path, "/etc/nginx/sites-available/demo.conf")

        # Tamper staged payload on disk -> MUST raise ApprovalIntegrityError
        Path(rec.staged_path).write_bytes(b"server { listen 9999; }\n")
        with self.assertRaises(ApprovalIntegrityError):
            self.queue.load_and_verify_for_approval(rec.request_id)

    def test_anti_toctou_db_tampering_and_wrong_fingerprint_prefix(self):
        rec = self.queue.create_command_request(
            argv=["apt-get", "update"],
            cwd=None,
            reason="Refresh apt cache",
            rollback_note=None,
            ttl_seconds=600,
        )

        # Wrong fingerprint prefix
        with self.assertRaises(ApprovalIntegrityError):
            self.queue.load_and_verify_for_approval(rec.request_id, expected_fingerprint_prefix="deadbeef")

        # Tamper argv directly inside SQLite
        conn = sqlite3.connect(self.state_dir / "approvals.db")
        try:
            conn.execute(
                "UPDATE approval_requests SET argv_json = ? WHERE request_id = ?",
                (json.dumps(["apt-get", "remove", "openssh-server"]), rec.request_id),
            )
            conn.commit()
        finally:
            conn.close()

        with self.assertRaises(ApprovalIntegrityError):
            self.queue.load_and_verify_for_approval(rec.request_id)

    def test_expired_request_cannot_be_approved(self):
        past = datetime.now(timezone.utc) - timedelta(seconds=10)
        rec = self.queue.create_command_request(
            argv=["systemctl", "reload", "nginx"],
            cwd=None,
            reason="Reload nginx",
            rollback_note=None,
            ttl_seconds=60,
            now=past - timedelta(seconds=120),
        )
        with self.assertRaises(ApprovalStateError):
            self.queue.load_and_verify_for_approval(rec.request_id)

        updated = self.queue.get_request(rec.request_id)
        self.assertEqual(updated.status, "EXPIRED")

    def test_reject_request(self):
        rec = self.queue.create_command_request(
            argv=["ufw", "allow", "8080/tcp"],
            cwd=None,
            reason="Open test port",
            rollback_note=None,
            ttl_seconds=600,
        )
        rejected = self.queue.reject_request(rec.request_id, admin_user="admin", note="Not needed")
        self.assertEqual(rejected.status, "REJECTED")
        self.assertEqual(rejected.decided_by, "admin")
        self.assertEqual(rejected.decision_note, "Not needed")

    def test_webhook_notifier_https_only_and_non_secret_payload(self):
        rec = self.queue.create_file_write_request(
            target_path="/etc/nginx/sites-available/app.conf",
            content_bytes=b"SUPER_SECRET_CONTENT=123",
            diff_preview="+SUPER_SECRET_CONTENT=123",
            reason="Update site",
            rollback_note=None,
            ttl_seconds=600,
        )
        captured = {}

        class _Resp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=5):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _Resp()

        # Non-HTTPS rejected
        self.assertFalse(send_webhook_notification("http://example.com/hook", rec, urlopen_fn=fake_urlopen))
        self.assertEqual(captured, {})

        # HTTPS succeeds and never sends staged content
        ok = send_webhook_notification("https://hooks.example.com/alert", rec, urlopen_fn=fake_urlopen)
        self.assertTrue(ok)
        self.assertEqual(captured["url"], "https://hooks.example.com/alert")
        self.assertEqual(captured["body"]["request_id"], rec.request_id)
        self.assertIn("sudo server-agent-approve inspect", captured["body"]["command_hint"])
        self.assertNotIn("SUPER_SECRET_CONTENT", json.dumps(captured["body"]))


if __name__ == "__main__":
    unittest.main()
