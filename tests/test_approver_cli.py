import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.approvals import ApprovalQueue
from ethical_server_agent.approver_cli import run_cli
from ethical_server_agent.audit import verify_audit_log
from ethical_server_agent.config import RuntimePaths


class TestApproverCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.workspace = self.base / "projects"
        self.root_cfg = self.base / "nginx_sites"
        self.state_dir = self.base / "state"
        self.log_dir = self.base / "logs"
        self.backup_dir = self.base / "backups"
        self.workspace.mkdir()
        self.root_cfg.mkdir()
        self.log_dir.mkdir()
        self.backup_dir.mkdir()

        self.policy_path = self.base / "policy.json"
        self.policy_path.write_text(
            json.dumps(
                {
                    "default_cwd": str(self.workspace),
                    "allowed_read_paths": [str(self.workspace), str(self.root_cfg)],
                    "allowed_write_paths": [str(self.workspace)],
                    "allowed_root_write_paths": [str(self.root_cfg)],
                    "nonroot_allowlist": {},
                    "root_allowlist": {
                        "systemctl": {"allowed_subcommands": ["restart", "reload"]},
                    },
                }
            ),
            encoding="utf-8",
        )
        self.paths = RuntimePaths(
            policy_path=self.policy_path,
            state_dir=self.state_dir,
            log_dir=self.log_dir,
            backup_dir=self.backup_dir,
        )
        self.queue = ApprovalQueue(self.state_dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_list_inspect_and_approve_root_command(self):
        rec = self.queue.create_command_request(
            argv=["systemctl", "restart", "nginx"],
            cwd=None,
            reason="Reload after cert update",
            rollback_note=None,
            ttl_seconds=600,
        )

        out = io.StringIO()
        code = run_cli(["list"], paths=self.paths, stdout=out, stderr=io.StringIO())
        self.assertEqual(code, 0)
        self.assertIn(rec.request_id, out.getvalue())

        out = io.StringIO()
        code = run_cli(["inspect", rec.request_id], paths=self.paths, stdout=out, stderr=io.StringIO())
        self.assertEqual(code, 0)
        self.assertIn("systemctl restart nginx", out.getvalue())
        self.assertIn(rec.fingerprint, out.getvalue())

        # Wrong confirmation token aborts without execution
        called = []

        def fake_runner(argv, cwd, timeout):
            called.append(argv)
            return subprocess.CompletedProcess(argv, 0, b"ok\n", b"")

        err = io.StringIO()
        code = run_cli(
            ["approve", rec.request_id],
            paths=self.paths,
            stdout=io.StringIO(),
            stderr=err,
            input_fn=lambda _: "NO",
            command_runner=fake_runner,
            admin_user="tester",
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(called, [])

        # Exact confirmation executes and marks COMPLETED
        out = io.StringIO()
        expected_confirm = f"APPROVE {rec.request_id[:12]}"
        code = run_cli(
            ["approve", rec.request_id, "--fingerprint", rec.fingerprint[:8]],
            paths=self.paths,
            stdout=out,
            stderr=io.StringIO(),
            input_fn=lambda _: expected_confirm,
            command_runner=fake_runner,
            admin_user="tester",
        )
        self.assertEqual(code, 0)
        self.assertEqual(called, [["systemctl", "restart", "nginx"]])

        updated = self.queue.get_request(rec.request_id)
        self.assertEqual(updated.status, "COMPLETED")
        self.assertEqual(updated.decided_by, "tester")

        ok, msg, count = verify_audit_log(self.paths.admin_audit_path)
        self.assertTrue(ok, msg)
        self.assertEqual(count, 1)

    def test_approve_root_file_write_creates_backup_and_writes_atomically(self):
        target = self.root_cfg / "site.conf"
        target.write_text("listen 80;\n", encoding="utf-8")
        new_bytes = b"listen 443 ssl;\n"
        rec = self.queue.create_file_write_request(
            target_path=str(target),
            content_bytes=new_bytes,
            diff_preview="-listen 80;\n+listen 443 ssl;\n",
            reason="Enable HTTPS",
            rollback_note="Restore backup",
            ttl_seconds=600,
        )

        out = io.StringIO()
        code = run_cli(
            ["approve", rec.request_id],
            paths=self.paths,
            stdout=out,
            stderr=io.StringIO(),
            input_fn=lambda _: f"APPROVE {rec.request_id[:12]}",
            admin_user="tester",
        )
        self.assertEqual(code, 0)
        self.assertEqual(target.read_bytes(), new_bytes)
        self.assertTrue(any(self.backup_dir.iterdir()))

        updated = self.queue.get_request(rec.request_id)
        self.assertEqual(updated.status, "COMPLETED")

    def test_reject_and_verify_audit_detects_tamper(self):
        rec = self.queue.create_command_request(
            argv=["systemctl", "reload", "nginx"],
            cwd=None,
            reason="Test reject",
            rollback_note=None,
            ttl_seconds=600,
        )
        code = run_cli(
            ["reject", rec.request_id, "--note", "Unnecessary"],
            paths=self.paths,
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            admin_user="tester",
        )
        self.assertEqual(code, 0)
        self.assertEqual(self.queue.get_request(rec.request_id).status, "REJECTED")

        # Valid audit passes
        code = run_cli(["verify-audit"], paths=self.paths, stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 0)

        # Tamper admin audit -> verify-audit fails with exit code 1
        self.paths.admin_audit_path.write_text('{"seq":1,"entry_hash":"fake"}\n', encoding="utf-8")
        code = run_cli(["verify-audit"], paths=self.paths, stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
