import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agentify.approver_cli import run_cli
from agentify.config import RuntimePaths


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestScriptsTemplatesAndE2E(unittest.TestCase):
    def test_shell_scripts_use_lf_and_enforce_ethical_constraints(self):
        install_sh = REPO_ROOT / "scripts" / "install.sh"
        bootstrap_sh = REPO_ROOT / "scripts" / "bootstrap.sh"
        uninstall_sh = REPO_ROOT / "scripts" / "uninstall.sh"
        setup_laptop_sh = REPO_ROOT / "scripts" / "setup-laptop.sh"
        setup_laptop_ps1 = REPO_ROOT / "scripts" / "setup-laptop.ps1"

        for script in (
            install_sh,
            bootstrap_sh,
            uninstall_sh,
            setup_laptop_sh,
            REPO_ROOT / "bin" / "agentify-mcp",
            REPO_ROOT / "bin" / "agentify-approve",
        ):
            self.assertTrue(script.exists(), f"Missing {script}")
            raw = script.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{script.name} must use LF line endings for Ubuntu/Debian")

        self.assertTrue(setup_laptop_ps1.exists(), "Missing setup-laptop.ps1")
        self.assertFalse(
            setup_laptop_ps1.read_bytes().startswith(b"\xef\xbb\xbf"),
            "setup-laptop.ps1 must NOT have UTF-8 BOM (breaks irm | iex in PowerShell 5.1)",
        )

        install_text = install_sh.read_text(encoding="utf-8")
        self.assertIn("/etc/os-release", install_text)
        self.assertIn("--dry-run", install_text)
        self.assertIn("--use-invoker-ssh-keys", install_text)
        self.assertIn("extract_valid_ssh_keys", install_text)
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
                    "AGENTIFY_POLICY_PATH": str(policy_path),
                    "AGENTIFY_STATE_DIR": str(state_dir),
                    "AGENTIFY_LOG_DIR": str(log_dir),
                    "AGENTIFY_BACKUP_DIR": str(backup_dir),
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
                [sys.executable, str(REPO_ROOT / "bin" / "agentify-mcp")],
                input=stdin_payload,
                text=True,
                capture_output=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(responses), 5)  # notification returns no reply
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "agentify")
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
                [sys.executable, str(REPO_ROOT / "bin" / "agentify-mcp")],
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

    def test_setup_laptop_powershell_updates_isolated_temp_home_safely(self):
        if os.name != "nt":
            self.skipTest("PowerShell setup script test runs on Windows")
        ps1 = REPO_ROOT / "scripts" / "setup-laptop.ps1"
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "User With Space"
            fake_home.mkdir(parents=True)
            # Pre-populate existing configs to verify backup & non-destructive merge
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
            (fake_home / ".gemini" / "antigravity").mkdir(parents=True)
            (fake_home / ".gemini" / "antigravity" / "mcp_config.json").write_text(
                json.dumps({"mcpServers": {"other": {"command": "node", "args": ["x.js"]}}}),
                encoding="utf-8",
            )
            (fake_home / ".config" / "opencode").mkdir(parents=True)
            (fake_home / ".config" / "opencode" / "opencode.json").write_text(
                json.dumps({"mcp": {"other": {"type": "local", "command": ["echo"], "enabled": True}}}),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(ps1),
                    "-ServerHost",
                    "203.0.113.10",
                    "-HomeDir",
                    str(fake_home),
                    "-NewKey",
                    "-Clients",
                    "all",
                    "-SkipPing",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
            self.assertTrue((fake_home / ".ssh" / "id_ed25519_agentify").exists())
            self.assertTrue((fake_home / ".ssh" / "id_ed25519_agentify.pub").exists())
            ssh_cfg = (fake_home / ".ssh" / "config").read_text(encoding="utf-8")
            self.assertIn("Host agentify-server", ssh_cfg)
            self.assertIn("HostName 203.0.113.10", ssh_cfg)
            expected_id = str(fake_home / ".ssh" / "id_ed25519_agentify").replace("\\", "/")
            self.assertIn(f'IdentityFile "{expected_id}"', ssh_cfg)

            codex_toml = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertIn('model = "gpt-5"', codex_toml)
            self.assertIn("[mcp_servers.agentify]", codex_toml)

            ag_json = json.loads((fake_home / ".gemini" / "antigravity" / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertIn("other", ag_json["mcpServers"])
            self.assertIn("agentify", ag_json["mcpServers"])

            oc_json = json.loads((fake_home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
            self.assertIn("other", oc_json["mcp"])
            self.assertIn("agentify", oc_json["mcp"])
            self.assertIn("--ssh-pubkey", proc.stdout)

            # Multi-server: adding a second server (-ServerName prod) must preserve the first
            proc_prod = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(ps1),
                    "-ServerHost",
                    "198.51.100.20",
                    "-ServerName",
                    "prod",
                    "-HomeDir",
                    str(fake_home),
                    "-UseExistingKey",
                    "-Clients",
                    "all",
                    "-SkipPing",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_prod.returncode, 0, proc_prod.stdout + "\n" + proc_prod.stderr)

            ssh_cfg_multi = (fake_home / ".ssh" / "config").read_text(encoding="utf-8")
            self.assertIn("Host agentify-server", ssh_cfg_multi)
            self.assertIn("Host agentify-prod", ssh_cfg_multi)
            self.assertIn("HostName 198.51.100.20", ssh_cfg_multi)

            codex_multi = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertIn("[mcp_servers.agentify]", codex_multi)
            self.assertIn("[mcp_servers.agentify-prod]", codex_multi)

            ag_multi = json.loads((fake_home / ".gemini" / "antigravity" / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertIn("agentify", ag_multi["mcpServers"])
            self.assertIn("agentify-prod", ag_multi["mcpServers"])

            oc_multi = json.loads((fake_home / ".config" / "opencode" / "opencode.json").read_text(encoding="utf-8"))
            self.assertIn("agentify", oc_multi["mcp"])
            self.assertIn("agentify-prod", oc_multi["mcp"])

            # Empty 0-byte mcp_config.json must not crash on PowerShell 5.1 Get-Content -Raw -> $null
            (fake_home / ".gemini" / "antigravity" / "mcp_config.json").write_text("", encoding="utf-8")
            proc_empty = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(ps1),
                    "-ServerHost",
                    "203.0.113.10",
                    "-HomeDir",
                    str(fake_home),
                    "-UseExistingKey",
                    "-Clients",
                    "antigravity",
                    "-SkipPing",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_empty.returncode, 0, proc_empty.stdout + "\n" + proc_empty.stderr)
            ag_after_empty = json.loads((fake_home / ".gemini" / "antigravity" / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertIn("agentify", ag_after_empty["mcpServers"])

            # Verify `Get-Content ... -Raw | iex` parses & runs cleanly on Windows PowerShell 5.1
            iex_env = dict(os.environ)
            iex_env["AGENTIFY_SERVER_HOST"] = "203.0.113.10"
            iex_env["AGENTIFY_DRY_RUN"] = "1"
            iex_env["AGENTIFY_SKIP_PING"] = "1"
            iex_proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    f"[System.IO.File]::ReadAllText('{ps1}', [System.Text.Encoding]::UTF8) | Invoke-Expression",
                ],
                capture_output=True,
                text=True,
                env=iex_env,
                timeout=30,
            )
            self.assertEqual(iex_proc.returncode, 0, iex_proc.stdout + "\n" + iex_proc.stderr)
            self.assertIn("[dry-run]", iex_proc.stdout)


if __name__ == "__main__":
    unittest.main()
