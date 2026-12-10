"""Runtime path configuration and JSON policy loader."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any, Mapping


DEFAULT_POLICY_PATH = "/etc/ethical-server-agent/policy.json"
DEFAULT_STATE_DIR = "/var/lib/ethical-server-agent"
DEFAULT_LOG_DIR = "/var/log/ethical-server-agent"
DEFAULT_BACKUP_DIR = "/var/backups/ethical-server-agent"


@dataclass(frozen=True)
class RuntimePaths:
    policy_path: Path
    state_dir: Path
    log_dir: Path
    backup_dir: Path

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "RuntimePaths":
        source = os.environ if env is None else env
        return cls(
            policy_path=Path(source.get("ESA_POLICY_PATH", DEFAULT_POLICY_PATH)),
            state_dir=Path(source.get("ESA_STATE_DIR", DEFAULT_STATE_DIR)),
            log_dir=Path(source.get("ESA_LOG_DIR", DEFAULT_LOG_DIR)),
            backup_dir=Path(source.get("ESA_BACKUP_DIR", DEFAULT_BACKUP_DIR)),
        )

    @property
    def agent_audit_path(self) -> Path:
        return self.log_dir / "agent-audit.jsonl"

    @property
    def admin_audit_path(self) -> Path:
        return self.log_dir / "admin-audit.jsonl"


@dataclass(frozen=True)
class CommandRule:
    executable: str
    allowed_subcommands: tuple[str, ...] = ()
    denied_flags: tuple[str, ...] = ()
    max_args: int = 32
    restrict_paths_to_write_roots: bool = False


@dataclass(frozen=True)
class PolicyConfig:
    allowed_read_paths: tuple[str, ...]
    allowed_write_paths: tuple[str, ...]
    allowed_root_write_paths: tuple[str, ...]
    nonroot_allowlist: dict[str, CommandRule]
    root_allowlist: dict[str, CommandRule]
    default_cwd: str | None
    nonroot_timeout_seconds: int = 30
    root_timeout_seconds: int = 120
    approval_ttl_seconds: int = 600
    max_read_bytes: int = 131072
    max_write_bytes: int = 524288
    max_output_bytes: int = 65536
    redact_secrets: bool = True
    webhook_url: str | None = None


def _parse_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"Policy field '{field_name}' must be a list of non-empty strings.")
    return tuple(raw)


def _parse_allowlist(raw: Any, field_name: str) -> dict[str, CommandRule]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"Policy field '{field_name}' must be a JSON object.")

    rules: dict[str, CommandRule] = {}
    for exe, cfg in raw.items():
        if not isinstance(exe, str) or not exe or "/" in exe or "\\" in exe:
            raise ValueError(
                f"Invalid executable name '{exe}' in '{field_name}': must be a bare binary name."
            )
        if not isinstance(cfg, dict):
            raise ValueError(f"Rule for '{exe}' in '{field_name}' must be an object.")

        allowed_subcommands = _parse_str_tuple(
            cfg.get("allowed_subcommands", []), f"{field_name}.{exe}.allowed_subcommands"
        )
        denied_flags = _parse_str_tuple(
            cfg.get("denied_flags", []), f"{field_name}.{exe}.denied_flags"
        )
        max_args = cfg.get("max_args", 32)
        if not isinstance(max_args, int) or isinstance(max_args, bool) or max_args < 0:
            raise ValueError(f"'{field_name}.{exe}.max_args' must be a non-negative integer.")
        restrict_paths = bool(cfg.get("restrict_paths_to_write_roots", False))
        rules[exe] = CommandRule(
            executable=exe,
            allowed_subcommands=allowed_subcommands,
            denied_flags=denied_flags,
            max_args=max_args,
            restrict_paths_to_write_roots=restrict_paths,
        )
    return rules


def _parse_positive_int(limits: Mapping[str, Any], key: str, default: int) -> int:
    value = limits.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"Policy limit '{key}' must be a positive integer.")
    return value


def load_policy(path: Path | str) -> PolicyConfig:
    """Load and validate an ethical server-agent policy JSON file."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read policy file '{policy_path}': {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in policy file '{policy_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Policy root must be a JSON object.")

    allowed_read_paths = _parse_str_tuple(data.get("allowed_read_paths", []), "allowed_read_paths")
    allowed_write_paths = _parse_str_tuple(
        data.get("allowed_write_paths", []), "allowed_write_paths"
    )
    allowed_root_write_paths = _parse_str_tuple(
        data.get("allowed_root_write_paths", []), "allowed_root_write_paths"
    )
    nonroot_allowlist = _parse_allowlist(data.get("nonroot_allowlist", {}), "nonroot_allowlist")
    root_allowlist = _parse_allowlist(data.get("root_allowlist", {}), "root_allowlist")

    default_cwd = data.get("default_cwd")
    if default_cwd is None and allowed_write_paths:
        default_cwd = allowed_write_paths[0]
    elif default_cwd is not None and not isinstance(default_cwd, str):
        raise ValueError("Policy field 'default_cwd' must be a string or null.")

    limits = data.get("limits", {})
    if not isinstance(limits, dict):
        raise ValueError("Policy field 'limits' must be a JSON object.")

    notifications = data.get("notifications", {})
    if not isinstance(notifications, dict):
        raise ValueError("Policy field 'notifications' must be a JSON object.")

    webhook_url = notifications.get("webhook_url")
    if webhook_url is not None:
        if not isinstance(webhook_url, str):
            raise ValueError("notifications.webhook_url must be a string or null.")
        webhook_url = webhook_url.strip() or None
        if webhook_url is not None and not webhook_url.startswith("https://"):
            raise ValueError(
                "notifications.webhook_url must use https:// for transport security."
            )

    redact_secrets = data.get("redact_secrets", True)
    if not isinstance(redact_secrets, bool):
        raise ValueError("Policy field 'redact_secrets' must be a boolean.")

    return PolicyConfig(
        allowed_read_paths=allowed_read_paths,
        allowed_write_paths=allowed_write_paths,
        allowed_root_write_paths=allowed_root_write_paths,
        nonroot_allowlist=nonroot_allowlist,
        root_allowlist=root_allowlist,
        default_cwd=default_cwd,
        nonroot_timeout_seconds=_parse_positive_int(limits, "nonroot_timeout_seconds", 30),
        root_timeout_seconds=_parse_positive_int(limits, "root_timeout_seconds", 120),
        approval_ttl_seconds=_parse_positive_int(limits, "approval_ttl_seconds", 600),
        max_read_bytes=_parse_positive_int(limits, "max_read_bytes", 131072),
        max_write_bytes=_parse_positive_int(limits, "max_write_bytes", 524288),
        max_output_bytes=_parse_positive_int(limits, "max_output_bytes", 65536),
        redact_secrets=redact_secrets,
        webhook_url=webhook_url,
    )
