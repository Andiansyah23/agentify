import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.approvals import ApprovalQueue
from ethical_server_agent.audit import AuditLogger, verify_audit_log
from ethical_server_agent.config import CommandRule, PolicyConfig
from ethical_server_agent.executor import NonRootExecutor
from ethical_server_agent.file_ops import FileOps
from ethical_server_agent.mcp_server import MCPDispatcher, StdioMCPServer
from ethical_server_agent.policy import PolicyEngine


class TestMCPServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.workspace = self.base / "projects"
        self.root_cfg = self.base / "nginx_sites"
        self.state_dir = self.base / "state"
        self.log_dir = self.base / "logs"
        self.workspace.mkdir()
        self.root_cfg.mkdir()

        py_exe = Path(sys.executable).name
        self.policy = PolicyConfig(
            allowed_read_paths=(str(self.workspace), str(self.root_cfg)),
            allowed_write_paths=(str(self.workspace),),
            allowed_root_write_paths=(str(self.root_cfg),),
            nonroot_allowlist={py_exe: CommandRule(py_exe, max_args=16)},
            root_allowlist={
                "systemctl": CommandRule("systemctl", allowed_subcommands=("restart", "reload")),
            },
            default_cwd=str(self.workspace),
        )
        engine = PolicyEngine(self.policy)
        self.approvals = ApprovalQueue(self.state_dir)
        self.agent_audit = AuditLogger(self.log_dir / "agent-audit.jsonl", actor="agent")
        self.dispatcher = MCPDispatcher(
            policy_engine=engine,
            file_ops=FileOps(engine),
            executor=NonRootExecutor(engine),
            approvals=self.approvals,
            agent_audit=self.agent_audit,
            admin_audit_path=self.log_dir / "admin-audit.jsonl",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_initialize_ping_and_tools_list(self):
        init = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
            }
        )
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertIn("tools", init["result"]["capabilities"])

        notif = self.dispatcher.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        self.assertIsNone(notif)

        pong = self.dispatcher.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(pong["result"], {})

        listed = self.dispatcher.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {t["name"] for t in listed["result"]["tools"]}
        expected = {
            "server_health",
            "list_directory",
            "search_files",
            "read_file",
            "write_file",
            "edit_file",
            "run_nonroot_command",
            "request_root_command",
            "request_root_file_write",
            "get_approval_status",
            "get_policy_summary",
            "get_audit_tail",
        }
        self.assertEqual(names, expected)

    def test_nonroot_file_tools_and_audit_logging(self):
        target = str(self.workspace / "demo.txt")
        w = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": target, "content": "hello world\n"}},
            }
        )
        self.assertFalse(w["result"]["isError"])

        e = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "edit_file",
                    "arguments": {"path": target, "target": "world", "replacement": "server"},
                },
            }
        )
        self.assertFalse(e["result"]["isError"])

        r = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": target}},
            }
        )
        self.assertFalse(r["result"]["isError"])
        payload = json.loads(r["result"]["content"][0]["text"])
        self.assertIn("hello server", payload["content"])

        ok, msg, count = verify_audit_log(self.log_dir / "agent-audit.jsonl")
        self.assertTrue(ok, msg)
        self.assertEqual(count, 3)

    def test_root_requests_queued_and_tier0_rejected_without_queueing(self):
        # Tier 0 dangerous command MUST NOT enter queue
        bad = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "request_root_command",
                    "arguments": {"argv": ["rm", "-rf", "/"], "reason": "bad idea"},
                },
            }
        )
        self.assertTrue(bad["result"]["isError"])
        self.assertEqual(len(self.approvals.list_requests()), 0)

        # Tier 2 allowed root command enters queue
        good = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "request_root_command",
                    "arguments": {
                        "argv": ["systemctl", "restart", "nginx"],
                        "reason": "Apply new config",
                    },
                },
            }
        )
        self.assertFalse(good["result"]["isError"])
        queued = json.loads(good["result"]["content"][0]["text"])
        self.assertEqual(queued["status"], "PENDING")
        req_id = queued["request_id"]

        # Status lookup works
        status_resp = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "get_approval_status", "arguments": {"request_id": req_id}},
            }
        )
        status_data = json.loads(status_resp["result"]["content"][0]["text"])
        self.assertEqual(status_data["status"], "PENDING")

        # Root file write to /etc/sudoers blocked; allowed nginx site staged
        bad_file = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 23,
                "method": "tools/call",
                "params": {
                    "name": "request_root_file_write",
                    "arguments": {
                        "target_path": "/etc/sudoers",
                        "content": "server-agent ALL=(ALL) NOPASSWD:ALL\n",
                        "reason": "escalate",
                    },
                },
            }
        )
        self.assertTrue(bad_file["result"]["isError"])

        ok_file = self.dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/call",
                "params": {
                    "name": "request_root_file_write",
                    "arguments": {
                        "target_path": str(self.root_cfg / "app.conf"),
                        "content": "server { listen 80; }\n",
                        "reason": "Add nginx site",
                    },
                },
            }
        )
        self.assertFalse(ok_file["result"]["isError"])

    def test_stdio_server_handles_valid_and_malformed_json(self):
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
            "{not-valid-json\n"
        )
        stdout = io.StringIO()
        server = StdioMCPServer(self.dispatcher, stdin=stdin, stdout=stdout)
        code = server.serve_forever()
        self.assertEqual(code, 0)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["result"], {})
        self.assertEqual(lines[1]["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
