"""Transport-agnostic MCP JSON-RPC 2.0 dispatcher and stdio server."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Callable, TextIO

from ethical_server_agent import __version__
from ethical_server_agent.approvals import ApprovalQueue
from ethical_server_agent.audit import AuditLogger, read_audit_tail
from ethical_server_agent.config import RuntimePaths, load_policy
from ethical_server_agent.executor import CommandDeniedError, NonRootExecutor
from ethical_server_agent.file_ops import FileOperationError, FileOps, FileValidationError
from ethical_server_agent.notifier import send_webhook_notification
from ethical_server_agent.policy import PolicyEngine


SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "server_health",
        "description": "Read non-root Ubuntu/Debian server health (OS release, hostname, uptime, load, memory, disk).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_directory",
        "description": "List files and folders inside an allowed_read_paths directory (non-root, immediate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path inside allowed_read_paths."},
                "max_entries": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_files",
        "description": "Search text across files inside allowed_read_paths (skips secrets, binaries, and symlink escapes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root_path": {"type": "string"},
                "query": {"type": "string"},
                "glob_pattern": {"type": "string"},
                "regex": {"type": "boolean", "default": False},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
            },
            "required": ["root_path", "query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_file",
        "description": "Read text lines from a file inside allowed_read_paths with automatic secret redaction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1, "default": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "write_file",
        "description": "Atomically create or overwrite a file inside allowed_write_paths (non-root, immediate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "create_dirs": {"type": "boolean", "default": False},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "edit_file",
        "description": "Atomically replace exact text occurrences in a file inside allowed_write_paths (non-root, immediate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "target": {"type": "string"},
                "replacement": {"type": "string"},
                "expected_occurrences": {"type": "integer", "minimum": 1, "default": 1},
            },
            "required": ["path", "target", "replacement"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_nonroot_command",
        "description": "Execute an allowlisted non-root command using explicit argv array (shell=False, no sudo).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "cwd": {"type": "string"},
                "timeout_seconds": {"type": "integer", "minimum": 1},
            },
            "required": ["argv"],
            "additionalProperties": False,
        },
    },
    {
        "name": "request_root_command",
        "description": "Queue an allowlisted root command for mandatory human admin approval over SSH. Never executes directly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "reason": {"type": "string", "description": "Clear justification shown to the human admin."},
                "cwd": {"type": "string"},
                "rollback_note": {"type": "string"},
            },
            "required": ["argv", "reason"],
            "additionalProperties": False,
        },
    },
    {
        "name": "request_root_file_write",
        "description": "Stage a proposed edit to a root-owned file in allowed_root_write_paths with diff preview for human approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string"},
                "content": {"type": "string"},
                "reason": {"type": "string"},
                "rollback_note": {"type": "string"},
            },
            "required": ["target_path", "content", "reason"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_approval_status",
        "description": "Check the status and (once approved and completed) redacted output of a root approval request.",
        "inputSchema": {
            "type": "object",
            "properties": {"request_id": {"type": "string"}},
            "required": ["request_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_policy_summary",
        "description": "Inspect active read/write paths, non-root allowlist, root allowlist, and resource limits.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_audit_tail",
        "description": "Read the latest entries from the tamper-evident agent and/or admin audit logs (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                "include_admin": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_response(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
        "isError": is_error,
    }


class MCPDispatcher:
    """Transport-agnostic MCP JSON-RPC 2.0 dispatcher enforcing ethical boundaries."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        file_ops: FileOps,
        executor: NonRootExecutor,
        approvals: ApprovalQueue,
        agent_audit: AuditLogger,
        admin_audit_path: Path,
        notifier_fn: Callable[[str | None, Any], bool] = send_webhook_notification,
    ) -> None:
        self.engine = policy_engine
        self.file_ops = file_ops
        self.executor = executor
        self.approvals = approvals
        self.agent_audit = agent_audit
        self.admin_audit_path = admin_audit_path
        self.notifier_fn = notifier_fn

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request.")

        method = message.get("method")
        req_id = message.get("id")
        params = message.get("params") or {}

        if not isinstance(method, str):
            return _jsonrpc_error(req_id, -32600, "Missing or invalid 'method'.")

        # Notifications have no id and expect no response.
        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion", "2024-11-05")
            negotiated = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[-1]
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ethical-server-agent", "version": __version__},
                    "instructions": (
                        "This server enforces strict privilege separation. "
                        "Call get_policy_summary first to see allowed paths and commands. "
                        "Non-root workspace file operations and allowlisted commands execute directly. "
                        "Any root command or root system-file change must use request_root_command "
                        "or request_root_file_write and wait for explicit human admin approval over SSH."
                    ),
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return _jsonrpc_error(req_id, -32602, "tools/call requires 'name' string.")
            tool_name = params["name"]
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "tools/call 'arguments' must be an object.")
            result = self._dispatch_tool(tool_name, arguments)
            return _jsonrpc_result(req_id, result)

        return _jsonrpc_error(req_id, -32601, f"Method '{method}' not found.")

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "server_health":
                res = self.executor.server_health()
                self.agent_audit.record(name, "ALLOWED", "server_health")
                return _tool_response(res)

            if name == "list_directory":
                path = str(args["path"])
                res = self.file_ops.list_directory(path, max_entries=int(args.get("max_entries", 200)))
                self.agent_audit.record(name, "ALLOWED", path, {"count": res["count"]})
                return _tool_response(res)

            if name == "search_files":
                root_path = str(args["root_path"])
                query = str(args["query"])
                res = self.file_ops.search_files(
                    root_path=root_path,
                    query=query,
                    glob_pattern=args.get("glob_pattern"),
                    regex=bool(args.get("regex", False)),
                    max_results=int(args.get("max_results", 100)),
                )
                self.agent_audit.record(name, "ALLOWED", root_path, {"count": res["count"]})
                return _tool_response(res)

            if name == "read_file":
                path = str(args["path"])
                res = self.file_ops.read_file(
                    path=path,
                    start_line=int(args.get("start_line", 1)),
                    end_line=int(args["end_line"]) if args.get("end_line") is not None else None,
                )
                self.agent_audit.record(name, "ALLOWED", path, {"lines": res["total_lines"]})
                return _tool_response(res)

            if name == "write_file":
                path = str(args["path"])
                res = self.file_ops.write_file(
                    path=path,
                    content=str(args["content"]),
                    create_dirs=bool(args.get("create_dirs", False)),
                )
                self.agent_audit.record(name, "ALLOWED", path, {"bytes_written": res["bytes_written"]})
                return _tool_response(res)

            if name == "edit_file":
                path = str(args["path"])
                res = self.file_ops.edit_file(
                    path=path,
                    target=str(args["target"]),
                    replacement=str(args["replacement"]),
                    expected_occurrences=int(args.get("expected_occurrences", 1)),
                )
                self.agent_audit.record(
                    name, "ALLOWED", path, {"occurrences_replaced": res["occurrences_replaced"]}
                )
                return _tool_response(res)

            if name == "run_nonroot_command":
                argv = args["argv"]
                cwd = args.get("cwd")
                timeout = args.get("timeout_seconds")
                res = self.executor.run_command(
                    argv=argv,
                    cwd=str(cwd) if cwd is not None else None,
                    timeout_seconds=int(timeout) if timeout is not None else None,
                )
                self.agent_audit.record(
                    name,
                    "ALLOWED",
                    " ".join(argv),
                    {"exit_code": res["exit_code"], "timed_out": res["timed_out"]},
                )
                return _tool_response(res)

            if name == "request_root_command":
                argv = args["argv"]
                cwd = args.get("cwd")
                reason = str(args["reason"])
                rollback_note = args.get("rollback_note")
                decision = self.engine.check_root_command(argv, str(cwd) if cwd is not None else None)
                if not decision.allowed:
                    self.agent_audit.record(
                        name, "DENIED", " ".join(argv) if isinstance(argv, list) else str(argv),
                        {"tier": decision.tier, "reason": decision.reason},
                    )
                    return _tool_response(
                        {"error": decision.reason, "tier": decision.tier},
                        is_error=True,
                    )
                rec = self.approvals.create_command_request(
                    argv=argv,
                    cwd=str(cwd) if cwd is not None else None,
                    reason=reason,
                    rollback_note=str(rollback_note) if rollback_note else None,
                    ttl_seconds=self.engine.policy.approval_ttl_seconds,
                )
                notified = self.notifier_fn(self.engine.policy.webhook_url, rec)
                self.agent_audit.record(
                    name,
                    "QUEUED",
                    " ".join(argv),
                    {
                        "request_id": rec.request_id,
                        "fingerprint_short": rec.fingerprint[:12],
                        "webhook_sent": notified,
                    },
                )
                return _tool_response(
                    {
                        "status": rec.status,
                        "request_id": rec.request_id,
                        "fingerprint_short": rec.fingerprint[:12],
                        "expires_at": rec.expires_at,
                        "admin_command": f"sudo server-agent-approve inspect {rec.request_id}",
                        "approve_command": f"sudo server-agent-approve approve {rec.request_id}",
                        "webhook_sent": notified,
                        "message": "Queued for human admin approval. Do not retry automatically; wait for admin decision and check get_approval_status.",
                    }
                )

            if name == "request_root_file_write":
                target_path = str(args["target_path"])
                content = str(args["content"])
                reason = str(args["reason"])
                rollback_note = args.get("rollback_note")

                decision = self.engine.check_root_write_path(target_path)
                if not decision.allowed:
                    self.agent_audit.record(
                        name,
                        "DENIED",
                        target_path,
                        {"tier": decision.tier, "reason": decision.reason},
                    )
                    return _tool_response(
                        {"error": decision.reason, "tier": decision.tier},
                        is_error=True,
                    )
                content_bytes = content.encode("utf-8")
                if len(content_bytes) > self.engine.policy.max_write_bytes:
                    raise FileValidationError(
                        f"Staged content ({len(content_bytes)} bytes) exceeds max_write_bytes ({self.engine.policy.max_write_bytes})."
                    )
                diff_preview, existed = self.file_ops.build_unified_diff(target_path, content)
                rec = self.approvals.create_file_write_request(
                    target_path=target_path,
                    content_bytes=content_bytes,
                    diff_preview=diff_preview,
                    reason=reason,
                    rollback_note=str(rollback_note) if rollback_note else None,
                    ttl_seconds=self.engine.policy.approval_ttl_seconds,
                )
                notified = self.notifier_fn(self.engine.policy.webhook_url, rec)
                self.agent_audit.record(
                    name,
                    "QUEUED",
                    target_path,
                    {
                        "request_id": rec.request_id,
                        "fingerprint_short": rec.fingerprint[:12],
                        "staged_sha256": rec.staged_sha256,
                        "existed": existed,
                        "webhook_sent": notified,
                    },
                )
                return _tool_response(
                    {
                        "status": rec.status,
                        "request_id": rec.request_id,
                        "target_path": target_path,
                        "fingerprint_short": rec.fingerprint[:12],
                        "expires_at": rec.expires_at,
                        "diff_preview": diff_preview[:4000],
                        "admin_command": f"sudo server-agent-approve inspect {rec.request_id}",
                        "approve_command": f"sudo server-agent-approve approve {rec.request_id}",
                        "webhook_sent": notified,
                    }
                )

            if name == "get_approval_status":
                request_id = str(args["request_id"])
                rec = self.approvals.get_request(request_id)
                if rec is None:
                    return _tool_response({"error": f"Request '{request_id}' not found."}, is_error=True)
                self.agent_audit.record(name, "ALLOWED", request_id, {"status": rec.status})
                return _tool_response(rec.to_public_dict())

            if name == "get_policy_summary":
                summary = self.engine.summary()
                self.agent_audit.record(name, "ALLOWED", "policy_summary")
                return _tool_response(summary)

            if name == "get_audit_tail":
                limit = min(max(int(args.get("limit", 20)), 1), 100)
                include_admin = bool(args.get("include_admin", False))
                result: dict[str, Any] = {"agent_audit": self.agent_audit.tail(limit=limit)}
                if include_admin:
                    result["admin_audit"] = read_audit_tail(self.admin_audit_path, limit=limit)
                self.agent_audit.record(name, "ALLOWED", "audit_tail", {"limit": limit})
                return _tool_response(result)

            return _tool_response({"error": f"Unknown tool '{name}'."}, is_error=True)

        except (CommandDeniedError, FileOperationError) as exc:
            self.agent_audit.record(name, "DENIED", str(args.get("path") or args.get("argv") or name), {"error": str(exc)})
            return _tool_response({"error": str(exc), "denied": True}, is_error=True)
        except (FileValidationError, KeyError, ValueError, FileNotFoundError) as exc:
            self.agent_audit.record(name, "ERROR", name, {"error": str(exc)})
            return _tool_response({"error": str(exc)}, is_error=True)
        except Exception as exc:
            self.agent_audit.record(name, "ERROR", name, {"error": f"{type(exc).__name__}: {exc}"})
            return _tool_response({"error": f"Internal error: {exc}"}, is_error=True)


class StdioMCPServer:
    """Line-delimited JSON-RPC 2.0 MCP server over stdio (stdout strictly protocol-only)."""

    def __init__(
        self,
        dispatcher: MCPDispatcher,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        self.dispatcher = dispatcher
        self.stdin = stdin if stdin is not None else sys.stdin
        self.stdout = stdout if stdout is not None else sys.stdout

    def serve_forever(self) -> int:
        for raw_line in self.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                self._write(_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            response = self.dispatcher.handle_message(message)
            if response is not None:
                self._write(response)
        return 0

    def _write(self, obj: dict[str, Any]) -> None:
        self.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        self.stdout.flush()


def main() -> int:
    paths = RuntimePaths.from_env()
    try:
        policy = load_policy(paths.policy_path)
    except ValueError as exc:
        sys.stderr.write(f"[ethical-server-agent] Policy configuration error: {exc}\n")
        return 2

    engine = PolicyEngine(policy)
    dispatcher = MCPDispatcher(
        policy_engine=engine,
        file_ops=FileOps(engine),
        executor=NonRootExecutor(engine),
        approvals=ApprovalQueue(paths.state_dir),
        agent_audit=AuditLogger(paths.agent_audit_path, actor="agent", redact=policy.redact_secrets),
        admin_audit_path=paths.admin_audit_path,
    )
    server = StdioMCPServer(dispatcher)
    return server.serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
