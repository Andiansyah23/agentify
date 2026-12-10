"""Safe non-root subprocess executor (shell=False, env scrub, timeout, output caps)."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
from typing import Any

from ethical_server_agent.policy import PolicyEngine
from ethical_server_agent.redactor import redact_text


class CommandDeniedError(PermissionError):
    """Raised when a command violates policy or Tier 0 ethical guardrails."""


def build_sanitized_env() -> dict[str, str]:
    """Return a minimal, secret-free environment for child processes."""
    if os.name == "posix":
        return {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": os.environ.get("HOME", "/tmp"),
        }
    # Windows fallback for cross-platform local testing
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "PATHEXT": os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _truncate_bytes(raw: bytes, limit: int) -> tuple[str, bool]:
    if len(raw) <= limit:
        return raw.decode("utf-8", errors="replace"), False
    snippet = raw[:limit].decode("utf-8", errors="replace")
    return snippet + "\n...[OUTPUT TRUNCATED]", True


def _read_os_release() -> dict[str, str]:
    info: dict[str, str] = {}
    p = Path("/etc/os-release")
    if not p.exists():
        return info
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return info


def _read_linux_memory() -> dict[str, int] | None:
    p = Path("/proc/meminfo")
    if not p.exists():
        return None
    values: dict[str, int] = {}
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                num = parts[1].strip().split()[0]
                values[key + "_kB"] = int(num)
    except (OSError, ValueError):
        return None
    return values


def _read_linux_uptime_and_load() -> dict[str, Any]:
    data: dict[str, Any] = {}
    up = Path("/proc/uptime")
    if up.exists():
        try:
            data["uptime_seconds"] = int(float(up.read_text(encoding="utf-8").split()[0]))
        except (OSError, ValueError, IndexError):
            pass
    if hasattr(os, "getloadavg"):
        try:
            data["load_average"] = [round(x, 2) for x in os.getloadavg()]
        except OSError:
            pass
    return data


class NonRootExecutor:
    """Executes policy-approved non-root commands with strict sandboxing."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self.engine = policy_engine

    def server_health(self) -> dict[str, Any]:
        disk_target = "/" if os.name == "posix" else os.getcwd()
        usage = shutil.disk_usage(disk_target)
        os_rel = _read_os_release()
        health: dict[str, Any] = {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "os_release": {
                "id": os_rel.get("ID"),
                "name": os_rel.get("PRETTY_NAME"),
                "version": os_rel.get("VERSION_ID"),
            },
            "disk": {
                "path": disk_target,
                "total_gb": round(usage.total / (1024**3), 2),
                "used_gb": round(usage.used / (1024**3), 2),
                "free_gb": round(usage.free / (1024**3), 2),
            },
        }
        mem = _read_linux_memory()
        if mem is not None:
            health["memory"] = mem
        health.update(_read_linux_uptime_and_load())
        return health

    def run_command(
        self,
        argv: list[str],
        cwd: str | None = None,
        timeout_seconds: int | None = None,
    ) -> dict[str, Any]:
        effective_cwd = cwd if cwd is not None else self.engine.policy.default_cwd
        decision = self.engine.check_nonroot_command(argv, effective_cwd)
        if not decision.allowed:
            raise CommandDeniedError(decision.reason)

        max_timeout = self.engine.policy.nonroot_timeout_seconds
        timeout = max_timeout if timeout_seconds is None else min(int(timeout_seconds), max_timeout)
        if timeout <= 0:
            timeout = 1

        safe_env = build_sanitized_env()
        resolved_exe = shutil.which(argv[0], path=safe_env.get("PATH"))
        if not resolved_exe:
            raise FileNotFoundError(f"Executable '{argv[0]}' not found in sanitized PATH.")

        run_argv = [resolved_exe, *argv[1:]]
        cap = self.engine.policy.max_output_bytes

        try:
            proc = subprocess.run(
                run_argv,
                shell=False,
                cwd=effective_cwd,
                env=safe_env,
                capture_output=True,
                timeout=timeout,
            )
            stdout_str, trunc_out = _truncate_bytes(proc.stdout, cap)
            stderr_str, trunc_err = _truncate_bytes(proc.stderr, cap)
            if self.engine.policy.redact_secrets:
                stdout_str = redact_text(stdout_str)
                stderr_str = redact_text(stderr_str)
            return {
                "argv": argv,
                "cwd": effective_cwd,
                "exit_code": proc.returncode,
                "stdout": stdout_str,
                "stderr": stderr_str,
                "truncated": trunc_out or trunc_err,
                "timed_out": False,
            }
        except subprocess.TimeoutExpired as exc:
            out_bytes = exc.stdout if isinstance(exc.stdout, bytes) else b""
            err_bytes = exc.stderr if isinstance(exc.stderr, bytes) else b""
            stdout_str, trunc_out = _truncate_bytes(out_bytes, cap)
            stderr_str, trunc_err = _truncate_bytes(err_bytes, cap)
            if self.engine.policy.redact_secrets:
                stdout_str = redact_text(stdout_str)
                stderr_str = redact_text(stderr_str)
            return {
                "argv": argv,
                "cwd": effective_cwd,
                "exit_code": -1,
                "stdout": stdout_str,
                "stderr": (stderr_str + f"\nCommand timed out after {timeout}s.").strip(),
                "truncated": trunc_out or trunc_err,
                "timed_out": True,
            }
