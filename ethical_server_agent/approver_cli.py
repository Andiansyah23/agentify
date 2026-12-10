"""Admin CLI for inspecting, approving, rejecting, and verifying root requests."""

from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Callable, TextIO

from ethical_server_agent.approvals import (
    ApprovalIntegrityError,
    ApprovalQueue,
    ApprovalStateError,
)
from ethical_server_agent.audit import AuditLogger, verify_audit_log
from ethical_server_agent.config import RuntimePaths, load_policy
from ethical_server_agent.executor import build_sanitized_env
from ethical_server_agent.file_ops import FileOps, atomic_root_write_with_backup
from ethical_server_agent.policy import PolicyEngine
from ethical_server_agent.redactor import redact_text


CommandRunner = Callable[[list[str], str | None, int], subprocess.CompletedProcess[bytes]]


def _default_admin_user() -> str:
    return os.environ.get("SUDO_USER") or getpass.getuser()


def _default_command_runner(
    argv: list[str], cwd: str | None, timeout: int
) -> subprocess.CompletedProcess[bytes]:
    safe_env = build_sanitized_env()
    resolved_exe = shutil.which(argv[0], path=safe_env.get("PATH"))
    if not resolved_exe:
        raise FileNotFoundError(f"Executable '{argv[0]}' not found in sanitized PATH.")
    return subprocess.run(
        [resolved_exe, *argv[1:]],
        shell=False,
        cwd=cwd,
        env=safe_env,
        capture_output=True,
        timeout=timeout,
    )


def _truncate_bytes(raw: bytes, limit: int) -> str:
    if len(raw) <= limit:
        return raw.decode("utf-8", errors="replace")
    return raw[:limit].decode("utf-8", errors="replace") + "\n...[OUTPUT TRUNCATED]"


def _format_request_details(rec, fresh_diff: str | None = None) -> str:
    lines = [
        "=" * 72,
        f"Request ID   : {rec.request_id}",
        f"Kind         : {rec.kind}",
        f"Status       : {rec.status}",
        f"Created At   : {rec.created_at}",
        f"Expires At   : {rec.expires_at}",
        f"Fingerprint  : {rec.fingerprint}",
        f"Reason       : {rec.reason}",
    ]
    if rec.rollback_note:
        lines.append(f"Rollback Note: {rec.rollback_note}")
    if rec.kind == "root_command":
        lines.append(f"Command argv : {rec.argv}")
        lines.append(f"Command str  : {' '.join(rec.argv or [])}")
        if rec.cwd:
            lines.append(f"Working Dir  : {rec.cwd}")
    elif rec.kind == "root_file_write":
        lines.append(f"Target Path  : {rec.target_path}")
        lines.append(f"Staged SHA256: {rec.staged_sha256}")
        lines.append("-" * 72)
        lines.append("Unified Diff:")
        lines.append(fresh_diff if fresh_diff is not None else (rec.diff_preview or "[no diff]"))
    if rec.decided_by:
        lines.append(f"Decided By   : {rec.decided_by} at {rec.decided_at}")
    if rec.decision_note:
        lines.append(f"Decision Note: {rec.decision_note}")
    if rec.exit_code is not None:
        lines.append(f"Exit Code    : {rec.exit_code}")
    lines.append("=" * 72)
    return "\n".join(lines) + "\n"


def run_cli(
    argv: list[str] | None = None,
    *,
    paths: RuntimePaths | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    input_fn: Callable[[str], str] = input,
    command_runner: CommandRunner = _default_command_runner,
    admin_user: str | None = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    rt = paths or RuntimePaths.from_env()
    actor = f"admin:{admin_user or _default_admin_user()}"

    parser = argparse.ArgumentParser(
        prog="server-agent-approve",
        description="Human-in-the-loop approver CLI for Ethical Server-Agent root requests.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_list = sub.add_parser("list", help="List approval requests.")
    p_list.add_argument("--status", default=None, help="Filter by status (e.g. PENDING).")
    p_list.add_argument("--limit", type=int, default=30)

    p_inspect = sub.add_parser("inspect", help="Inspect a specific approval request and diff.")
    p_inspect.add_argument("request_id")

    p_approve = sub.add_parser("approve", help="Verify, confirm, and execute a PENDING root request.")
    p_approve.add_argument("request_id")
    p_approve.add_argument(
        "--fingerprint",
        default=None,
        help="Optional SHA-256 fingerprint prefix observed during inspect.",
    )

    p_reject = sub.add_parser("reject", help="Reject a PENDING root request.")
    p_reject.add_argument("request_id")
    p_reject.add_argument("--note", default="", help="Reason for rejection.")

    sub.add_parser("verify-audit", help="Verify SHA-256 hash chains on agent and admin audit logs.")

    args = parser.parse_args(argv)

    if args.subcommand == "verify-audit":
        ok_agent, msg_agent, _ = verify_audit_log(rt.agent_audit_path)
        ok_admin, msg_admin, _ = verify_audit_log(rt.admin_audit_path)
        out.write(f"agent-audit.jsonl: {'PASS' if ok_agent else 'FAIL'} — {msg_agent}\n")
        out.write(f"admin-audit.jsonl: {'PASS' if ok_admin else 'FAIL'} — {msg_admin}\n")
        return 0 if (ok_agent and ok_admin) else 1

    try:
        policy = load_policy(rt.policy_path)
    except ValueError as exc:
        err.write(f"Policy load error: {exc}\n")
        return 2

    engine = PolicyEngine(policy)
    queue = ApprovalQueue(rt.state_dir)
    admin_audit = AuditLogger(rt.admin_audit_path, actor=actor, redact=policy.redact_secrets)

    if args.subcommand == "list":
        items = queue.list_requests(status=args.status, limit=args.limit)
        if not items:
            out.write("No approval requests found.\n")
            return 0
        for rec in items:
            summary = (
                " ".join(rec.argv or [])
                if rec.kind == "root_command"
                else f"WRITE {rec.target_path}"
            )
            out.write(
                f"{rec.request_id}  [{rec.status:10s}]  fp:{rec.fingerprint[:12]}  exp:{rec.expires_at}  {summary}\n"
            )
        return 0

    if args.subcommand == "inspect":
        rec = queue.get_request(args.request_id)
        if rec is None:
            err.write(f"Request '{args.request_id}' not found.\n")
            return 1
        fresh_diff = None
        if rec.kind == "root_file_write" and rec.staged_path and Path(rec.staged_path).exists():
            staged_text = Path(rec.staged_path).read_bytes().decode("utf-8", errors="replace")
            fresh_diff, _ = FileOps.build_unified_diff(rec.target_path or "", staged_text)
        out.write(_format_request_details(rec, fresh_diff=fresh_diff))
        return 0

    if args.subcommand == "reject":
        try:
            rejected = queue.reject_request(
                args.request_id,
                admin_user=admin_user or _default_admin_user(),
                note=args.note,
            )
        except ApprovalStateError as exc:
            err.write(f"Cannot reject: {exc}\n")
            return 1
        admin_audit.record(
            "reject_root_request",
            "REJECTED",
            rejected.request_id,
            {"kind": rejected.kind, "note": args.note, "fingerprint": rejected.fingerprint},
        )
        out.write(f"Rejected {rejected.request_id}.\n")
        return 0

    if args.subcommand == "approve":
        try:
            rec, payload_bytes = queue.load_and_verify_for_approval(
                args.request_id,
                expected_fingerprint_prefix=args.fingerprint,
            )
        except (ApprovalIntegrityError, ApprovalStateError) as exc:
            admin_audit.record(
                "approve_root_request",
                "DENIED",
                args.request_id,
                {"error": str(exc)},
            )
            err.write(f"Approval blocked: {exc}\n")
            return 1

        # Independent root-side policy re-validation (never trust unprivileged check)
        if rec.kind == "root_command":
            decision = engine.check_root_command(rec.argv or [], rec.cwd)
        elif rec.kind == "root_file_write":
            decision = engine.check_root_write_path(rec.target_path or "")
        else:
            err.write(f"Unsupported request kind '{rec.kind}'.\n")
            return 1

        if not decision.allowed:
            admin_audit.record(
                "approve_root_request",
                "DENIED",
                rec.request_id,
                {"tier": decision.tier, "reason": decision.reason},
            )
            err.write(f"Policy re-check FAILED ({decision.tier}): {decision.reason}\n")
            return 1

        fresh_diff = None
        if rec.kind == "root_file_write" and payload_bytes is not None:
            fresh_diff, _ = FileOps.build_unified_diff(
                rec.target_path or "", payload_bytes.decode("utf-8", errors="replace")
            )
        out.write(_format_request_details(rec, fresh_diff=fresh_diff))

        expected_confirm = f"APPROVE {rec.request_id[:12]}"
        answer = input_fn(f"Type '{expected_confirm}' to execute with root privileges: ").strip()
        if answer != expected_confirm:
            err.write("Confirmation did not match. Aborted; request remains PENDING.\n")
            return 1

        queue.mark_executing(rec.request_id, admin_user=admin_user or _default_admin_user())

        if rec.kind == "root_command":
            try:
                proc = command_runner(rec.argv or [], rec.cwd, policy.root_timeout_seconds)
                stdout_str = _truncate_bytes(proc.stdout, policy.max_output_bytes)
                stderr_str = _truncate_bytes(proc.stderr, policy.max_output_bytes)
                if policy.redact_secrets:
                    stdout_str = redact_text(stdout_str)
                    stderr_str = redact_text(stderr_str)
                failed = proc.returncode != 0
                queue.mark_completed(
                    rec.request_id,
                    exit_code=proc.returncode,
                    stdout=stdout_str,
                    stderr=stderr_str,
                    failed=failed,
                    redact=policy.redact_secrets,
                )
                admin_audit.record(
                    "execute_root_command",
                    "FAILED" if failed else "APPROVED",
                    " ".join(rec.argv or []),
                    {
                        "request_id": rec.request_id,
                        "fingerprint": rec.fingerprint,
                        "exit_code": proc.returncode,
                    },
                )
                out.write(f"Execution finished with exit_code={proc.returncode}\n")
                if stdout_str:
                    out.write(f"--- STDOUT ---\n{stdout_str}\n")
                if stderr_str:
                    out.write(f"--- STDERR ---\n{stderr_str}\n")
                return 0 if not failed else 1
            except Exception as exc:
                queue.mark_completed(
                    rec.request_id,
                    exit_code=-1,
                    stdout="",
                    stderr=str(exc),
                    failed=True,
                    redact=policy.redact_secrets,
                )
                admin_audit.record(
                    "execute_root_command",
                    "FAILED",
                    " ".join(rec.argv or []),
                    {"request_id": rec.request_id, "error": str(exc)},
                )
                err.write(f"Execution error: {exc}\n")
                return 1

        if rec.kind == "root_file_write":
            assert payload_bytes is not None and rec.target_path is not None
            try:
                backup = atomic_root_write_with_backup(rec.target_path, payload_bytes, rt.backup_dir)
                msg = f"Atomically wrote {len(payload_bytes)} bytes to {rec.target_path}."
                if backup:
                    msg += f" Backup saved to {backup}."
                queue.mark_completed(
                    rec.request_id,
                    exit_code=0,
                    stdout=msg,
                    stderr="",
                    failed=False,
                    redact=policy.redact_secrets,
                )
                admin_audit.record(
                    "execute_root_file_write",
                    "APPROVED",
                    rec.target_path,
                    {
                        "request_id": rec.request_id,
                        "fingerprint": rec.fingerprint,
                        "staged_sha256": rec.staged_sha256,
                        "backup": str(backup) if backup else None,
                    },
                )
                out.write(msg + "\n")
                return 0
            except Exception as exc:
                queue.mark_completed(
                    rec.request_id,
                    exit_code=-1,
                    stdout="",
                    stderr=str(exc),
                    failed=True,
                    redact=policy.redact_secrets,
                )
                admin_audit.record(
                    "execute_root_file_write",
                    "FAILED",
                    rec.target_path,
                    {"request_id": rec.request_id, "error": str(exc)},
                )
                err.write(f"Root file write failed: {exc}\n")
                return 1

    return 1


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
