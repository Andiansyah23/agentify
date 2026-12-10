import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.approver_cli import run_cli
from ethical_server_agent.config import RuntimePaths


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestScriptsTemplatesAndE2E(unittest.TestCase):
    def test_shell_scripts_use_lf_and_enforce_ethical_constraints(self):
        install_sh = REPO_ROOT / "scripts" / "install.sh"
        bootstrap_sh = REPO_ROOT / "scripts" / "bootstrap.sh"
        uninstall_sh = REPO_ROOT / "scripts" / "uninstall.sh"

        for script in (install_sh, bootstrap_sh, uninstall_sh, REPO_ROOT / "bin" / "server-agent-mcp", REPO_ROOT / "bin" / "server-agent-approve"):
            self.assertTrue(script.exists(), f"Missing {script}")
            raw = script.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{script.name} must use LF line endings for Ubuntu/Debian")

        install_text = install_sh.read_text(encoding="utf-8")
        self.assertIn("/etc/os-release", install_text)
        self.assertIn("--dry-run", install_text)
        self.assertIn("/dev/tty", install_text)
        self.assertIn("no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding", install_text)
        self.assertNotIn("NOPASSWD", install_text)
        self.assertIn("Antigravity", install_text)
        self.assertIn("Codex", install_text)
        self.assertIn("OpenCode", install_text)

        bootstrap_text = bootstrap_sh.read_text(encoding="utf-8")
        self.assertIn("install.sh", bootstrap_text)
        self.assertNotIn("NOPASSWD", bootstrap_text)

    def test_client_templates_are_valid(self):
        tpl_dir = REPO_ROOT / "config" / "client-templates"
        for name in ("antigravity-mcp.json", "opencode.json", "claude-desktop-mcp.json"):
            p = tpl_dir / name
            self.assertTrue(p.exists(), f"Missing template {name}")
            parsed = json.loads(p.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict)
            self.assertIn("ssh", json.dumps(parsed))

        codex = tpl_dir / "codex-config.toml"
        self.assertTrue(codex.exists())
        self.assertIn("command = \"ssh\"", codex.read_text(encoding="utf-8"))

        tunnels = tpl_dir / "ssh-and-tunnels.md"
        self.assertTrue(tunnels.exists())
        tunnel_text = tunnels.read_text(encoding="utf-8")
        self.assertIn("Tailscale", tunnel_text)
        self.assertIn("cloudflared", tunnel_text)

    def test_full_end_to_end_stdio_mcp_and_root_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            workspace = base / "projects"
            root_cfg = base / "nginx_sites"
            state_dir = base / "state"
            log_dir = base / "logs"
            backup_dir = base / "backups"
            workspace.mkdir()
            root_cfg.mkdir()
            log_dir.mkdir()
            backup_dir.mkdir()

            existing_site = root_cfg / "app.conf"
            existing_site.write_text("listen 80;\n", encoding="utf-8")

            policy_path = base / "policy.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "default_cwd": str(workspace),
                        "allowed_read_paths": [str(workspace), str(root_cfg)],
                        "allowed_write_paths": [str(workspace)],
                        "allowed_root_write_paths": [str(root_cfg)],
                        "nonroot_allowlist": {},
                        "root_allowlist": {},
                    }
                ),
                encoding="utf-8",
            )

            env = dict(os.environ)
            env.update(
                {
                    "ESA_POLICY_PATH": str(policy_path),
                    "ESA_STATE_DIR": str(state_dir),
                    "ESA_LOG_DIR": str(log_dir),
                    "ESA_BACKUP_DIR": str(backup_dir),
                }
            )

            app_file = str(workspace / "hello.txt")
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {"path": app_file, "content": "direct non-root write\n"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": app_file}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "request_root_file_write",
                        "arguments": {
                            "target_path": str(existing_site),
                            "content": "listen 443 ssl;\n",
                            "reason": "Upgrade site to TLS",
                        },
                    },
                },
            ]
            stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "bin" / "server-agent-mcp")],
                input=stdin_payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(responses), 5)  # notification returns no reply
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "ethical-server-agent")
            self.assertEqual(len(responses[1]["result"]["tools"]), 12)
            self.assertIn("direct non-root write", json.loads(responses[3]["result"]["content"][0]["text"])["content"])

            req_data = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertEqual(req_data["status"], "PENDING")
            req_id = req_data["request_id"]
            # File must NOT have been changed yet before human approval
            self.assertEqual(existing_site.read_text(encoding="utf-8"), "listen 80;\n")

            # Human admin approves via CLI
            rt = RuntimePaths(policy_path=policy_path, state_dir=state_dir, log_dir=log_dir, backup_dir=backup_dir)
            code = run_cli(
                ["approve", req_id],
                paths=rt,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                input_fn=lambda _: f"APPROVE {req_id[:12]}",
                admin_user="owner",
            )
            self.assertEqual(code, 0)
            self.assertEqual(existing_site.read_text(encoding="utf-8"), "listen 443 ssl;\n")
            self.assertTrue(any(backup_dir.iterdir()))

            # AI checks status over MCP and sees COMPLETED
            status_msg = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "get_approval_status", "arguments": {"request_id": req_id}},
                }
            ) + "\n"
            proc2 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "bin" / "server-agent-mcp")],
                input=status_msg,
                text=True,
                capture_output=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            resp2 = json.loads(proc2.stdout.strip())
            status_obj = json.loads(resp2["result"]["content"][0]["text"])
            self.assertEqual(status_obj["status"], "COMPLETED")

            # Verify both hash-chained audit logs
            verify_code = run_cli(["verify-audit"], paths=rt, stdout=io.StringIO(), stderr=io.StringIO())
            self.assertEqual(verify_code, 0)


if __name__ == "__main__":
    unittest.main()
