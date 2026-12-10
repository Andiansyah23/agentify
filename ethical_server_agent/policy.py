"""Three-tier ethical policy engine for the Linux MCP Server-Agent."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any

from ethical_server_agent.config import CommandRule, PolicyConfig


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    tier: str
    reason: str


# Tier 0 — Hard-coded protected paths that can NEVER be read or written by agent or root queue.
_PROTECTED_EXACT_PREFIXES: tuple[str, ...] = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ethical-server-agent",
    "/opt/ethical-server-agent",
    "/var/log/ethical-server-agent",
    "/var/backups/ethical-server-agent",
    "/etc/ssl/private",
)

_PROTECTED_DEV_PREFIXES: tuple[str, ...] = (
    "/dev/sd",
    "/dev/nvme",
    "/dev/vd",
    "/dev/hd",
    "/dev/xvd",
    "/dev/mmcblk",
    "/dev/loop",
    "/dev/disk/",
)

# Tier 0 — Hard-coded denied executables (never allowed in non-root OR root requests).
_HARD_DENIED_EXECUTABLES: frozenset[str] = frozenset(
    {
        "mkfs",
        "wipefs",
        "fdisk",
        "sfdisk",
        "parted",
        "shred",
        "visudo",
        "sudo",
        "su",
        "pkexec",
        "doas",
        "passwd",
        "chpasswd",
        "usermod",
        "useradd",
        "adduser",
        "deluser",
        "userdel",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "auditctl",
        "setenforce",
        "xmrig",
        "minerd",
        "cgminer",
        "eval",
    }
)

_SHELL_EXECUTABLES: frozenset[str] = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"}
)

_CRITICAL_SYSTEM_ROOTS: frozenset[str] = frozenset(
    {
        "/",
        "/*",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/var",
        "/boot",
        "/root",
        "/home",
        "/opt",
        "/proc",
        "/sys",
        "/dev",
    }
)

_DANGEROUS_ARG_SUBSTRINGS: tuple[str, ...] = (
    "/dev/tcp/",
    "/dev/udp/",
    "$(",
    "`",
    "&&",
    "||",
)

_SSH_PRIVATE_KEY_RE = re.compile(r"(?:^|/)\.ssh/(?:id_[^/]+|authorized_keys2?)$")


def _to_posix_normalized(raw_path: str) -> str:
    """Normalize a path string into forward-slash POSIX form for Tier 0 pattern checks."""
    text = raw_path.replace("\\", "/")
    # Strip Windows drive letter (e.g. D:/etc/shadow -> /etc/shadow) for cross-platform checks.
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        text = text[2:]
    if not text.startswith("/"):
        return text
    return str(PurePosixPath(text))


def _canonicalize_path(raw_path: str | Path) -> Path:
    """Resolve symlinks cleanly even if the target file does not yet exist."""
    p = Path(raw_path)
    if p.exists() or p.is_symlink():
        return Path(os.path.realpath(str(p)))
    # Walk upward until we find an existing ancestor so symlinks in parent dirs are resolved.
    missing_parts: list[str] = []
    cur = p
    while not cur.exists() and not cur.is_symlink():
        parent = cur.parent
        if parent == cur:
            break
        missing_parts.append(cur.name)
        cur = parent
    resolved_base = Path(os.path.realpath(str(cur)))
    for part in reversed(missing_parts):
        resolved_base = resolved_base / part
    return resolved_base


def _is_within_root(candidate: Path, allowed_root: str) -> bool:
    """Check whether canonical candidate path stays inside canonical allowed_root."""
    root_path = _canonicalize_path(allowed_root)
    try:
        common = os.path.commonpath([str(candidate), str(root_path)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(str(root_path))


def _check_tier0_protected_path(raw_path: str | Path, canonical_path: Path) -> PolicyDecision | None:
    """Return a denial PolicyDecision if the path hits any Tier 0 protected location."""
    candidates = {
        _to_posix_normalized(str(raw_path)),
        _to_posix_normalized(str(canonical_path)),
    }
    for norm in candidates:
        lowered = norm.lower()
        for prefix in _PROTECTED_EXACT_PREFIXES:
            if lowered == prefix or lowered.startswith(prefix + "/"):
                return PolicyDecision(
                    allowed=False,
                    tier="TIER0_DENY",
                    reason=f"Ethical guardrail: access to protected system/agent path '{prefix}' is permanently forbidden.",
                )
        for dev_prefix in _PROTECTED_DEV_PREFIXES:
            if lowered.startswith(dev_prefix):
                return PolicyDecision(
                    allowed=False,
                    tier="TIER0_DENY",
                    reason=f"Ethical guardrail: direct access to block device '{norm}' is forbidden.",
                )
        if _SSH_PRIVATE_KEY_RE.search(norm):
            return PolicyDecision(
                allowed=False,
                tier="TIER0_DENY",
                reason="Ethical guardrail: access to SSH private keys or authorized_keys is permanently forbidden.",
            )
    return None


class PolicyEngine:
    """Evaluates file and command requests against Tier 0, Tier 1, and Tier 2 rules."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy

    def check_read_path(self, path: str | Path) -> PolicyDecision:
        if not path or "\x00" in str(path):
            return PolicyDecision(False, "TIER0_DENY", "Path must be a non-empty string without NUL bytes.")
        canonical = _canonicalize_path(path)
        tier0 = _check_tier0_protected_path(path, canonical)
        if tier0 is not None:
            return tier0
        for root in self.policy.allowed_read_paths:
            if _is_within_root(canonical, root):
                return PolicyDecision(True, "TIER1_NONROOT", f"Read permitted under '{root}'.")
        return PolicyDecision(
            False,
            "POLICY_DENY",
            f"Path '{path}' is outside allowed_read_paths.",
        )

    def check_write_path(self, path: str | Path) -> PolicyDecision:
        if not path or "\x00" in str(path):
            return PolicyDecision(False, "TIER0_DENY", "Path must be a non-empty string without NUL bytes.")
        canonical = _canonicalize_path(path)
        tier0 = _check_tier0_protected_path(path, canonical)
        if tier0 is not None:
            return tier0
        for root in self.policy.allowed_write_paths:
            if _is_within_root(canonical, root):
                return PolicyDecision(True, "TIER1_NONROOT", f"Write permitted under '{root}'.")
        return PolicyDecision(
            False,
            "POLICY_DENY",
            f"Path '{path}' is outside allowed_write_paths.",
        )

    def check_root_write_path(self, path: str | Path) -> PolicyDecision:
        if not path or "\x00" in str(path):
            return PolicyDecision(False, "TIER0_DENY", "Path must be a non-empty string without NUL bytes.")
        canonical = _canonicalize_path(path)
        tier0 = _check_tier0_protected_path(path, canonical)
        if tier0 is not None:
            return tier0
        for root in self.policy.allowed_root_write_paths:
            if _is_within_root(canonical, root):
                return PolicyDecision(
                    True,
                    "TIER2_ROOT",
                    f"Root file write permitted for approval queue under '{root}'.",
                )
        return PolicyDecision(
            False,
            "POLICY_DENY",
            f"Path '{path}' is outside allowed_root_write_paths.",
        )

    def _check_tier0_command(self, argv: list[str]) -> PolicyDecision | None:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            return PolicyDecision(
                False,
                "TIER0_DENY",
                "Command 'argv' must be a non-empty list of non-empty strings.",
            )

        for arg in argv:
            if "\x00" in arg:
                return PolicyDecision(False, "TIER0_DENY", "NUL bytes in command arguments are forbidden.")

        exe = argv[0]
        args = argv[1:]
        if "/" in exe or "\\" in exe:
            return PolicyDecision(
                False,
                "TIER0_DENY",
                f"Executable '{exe}' must be a bare binary name without path separators.",
            )

        exe_lower = exe.lower()
        if exe_lower in _HARD_DENIED_EXECUTABLES or exe_lower.startswith("mkfs"):
            return PolicyDecision(
                False,
                "TIER0_DENY",
                f"Ethical guardrail: executable '{exe}' is permanently forbidden.",
            )

        if exe_lower in _SHELL_EXECUTABLES:
            return PolicyDecision(
                False,
                "TIER0_DENY",
                f"Ethical guardrail: invoking interactive or inline shell '{exe}' is forbidden.",
            )

        # Shell operator / injection patterns
        for arg in args:
            if arg in {"|", ";", "&&", "||"}:
                return PolicyDecision(
                    False,
                    "TIER0_DENY",
                    f"Ethical guardrail: shell operator '{arg}' is forbidden (shell=False execution only).",
                )
            if "; " in arg or arg.startswith(";"):
                return PolicyDecision(
                    False,
                    "TIER0_DENY",
                    "Ethical guardrail: chained shell command pattern ';' is forbidden.",
                )
            for bad_sub in _DANGEROUS_ARG_SUBSTRINGS:
                if bad_sub in arg:
                    return PolicyDecision(
                        False,
                        "TIER0_DENY",
                        f"Ethical guardrail: dangerous token '{bad_sub}' is forbidden in command arguments.",
                    )

        # Destructive rm check
        if exe_lower == "rm":
            for arg in args:
                if arg.startswith("-"):
                    continue
                norm = _to_posix_normalized(arg)
                if norm in _CRITICAL_SYSTEM_ROOTS:
                    return PolicyDecision(
                        False,
                        "TIER0_DENY",
                        f"Ethical guardrail: refusing destructive 'rm' targeting critical path '{arg}'.",
                    )

        # Destructive dd check
        if exe_lower == "dd":
            for arg in args:
                if arg.lower().startswith("of=/dev/"):
                    return PolicyDecision(
                        False,
                        "TIER0_DENY",
                        "Ethical guardrail: refusing 'dd' writing directly to a /dev/ device.",
                    )

        # Firewall / security bypass checks
        if exe_lower in {"iptables", "ip6tables", "nft"}:
            if any(a in {"-F", "--flush", "flush"} for a in args):
                return PolicyDecision(
                    False,
                    "TIER0_DENY",
                    "Ethical guardrail: flushing firewall rules is forbidden.",
                )
        if exe_lower == "ufw":
            if any(a.lower() in {"disable", "reset"} for a in args):
                return PolicyDecision(
                    False,
                    "TIER0_DENY",
                    "Ethical guardrail: disabling or resetting ufw firewall is forbidden.",
                )

        # Check if any path-like argument targets a Tier 0 protected path
        for arg in args:
            if arg.startswith("/") or ".ssh/" in arg.replace("\\", "/"):
                tier0_path = _check_tier0_protected_path(arg, _canonicalize_path(arg))
                if tier0_path is not None:
                    return tier0_path

        return None

    def _check_allowlist_rule(
        self,
        argv: list[str],
        allowlist: dict[str, CommandRule],
        tier_label: str,
    ) -> PolicyDecision:
        exe = argv[0]
        args = argv[1:]
        rule = allowlist.get(exe)
        if rule is None:
            return PolicyDecision(
                False,
                "POLICY_DENY",
                f"Executable '{exe}' is not permitted in {tier_label} allowlist.",
            )

        if len(args) > rule.max_args:
            return PolicyDecision(
                False,
                "POLICY_DENY",
                f"Command '{exe}' exceeds maximum allowed argument count ({rule.max_args}).",
            )

        for arg in args:
            for denied in rule.denied_flags:
                if arg == denied or arg.startswith(denied + "="):
                    return PolicyDecision(
                        False,
                        "POLICY_DENY",
                        f"Flag '{denied}' is denied for '{exe}'.",
                    )

        if rule.allowed_subcommands:
            flag_subcommands = any(sub.startswith("-") for sub in rule.allowed_subcommands)
            if flag_subcommands:
                subcmd = args[0] if args else None
            else:
                subcmd = next((a for a in args if not a.startswith("-")), None)
            if subcmd is None or subcmd not in rule.allowed_subcommands:
                return PolicyDecision(
                    False,
                    "POLICY_DENY",
                    f"Subcommand '{subcmd}' is not allowed for '{exe}'. Allowed: {list(rule.allowed_subcommands)}.",
                )

        if rule.restrict_paths_to_write_roots:
            positional = [a for a in args if not a.startswith("-")]
            # First positional for chown/chmod is owner/mode; remaining are target paths.
            target_paths = positional[1:]
            if not target_paths:
                return PolicyDecision(
                    False,
                    "POLICY_DENY",
                    f"Command '{exe}' requires at least one target path inside allowed_write_paths.",
                )
            for target in target_paths:
                path_decision = self.check_write_path(target)
                if not path_decision.allowed:
                    return PolicyDecision(
                        False,
                        "POLICY_DENY",
                        f"Command '{exe}' target '{target}' rejected: {path_decision.reason}",
                    )

        return PolicyDecision(True, tier_label, f"Command '{exe}' permitted by {tier_label} allowlist.")

    def check_nonroot_command(self, argv: list[str], cwd: str | None) -> PolicyDecision:
        tier0 = self._check_tier0_command(argv)
        if tier0 is not None:
            return tier0

        effective_cwd = cwd if cwd is not None else self.policy.default_cwd
        if effective_cwd is not None:
            cwd_canonical = _canonicalize_path(effective_cwd)
            tier0_cwd = _check_tier0_protected_path(effective_cwd, cwd_canonical)
            if tier0_cwd is not None:
                return tier0_cwd
            allowed_cwds = tuple(self.policy.allowed_write_paths) + tuple(self.policy.allowed_read_paths)
            if not any(_is_within_root(cwd_canonical, root) for root in allowed_cwds):
                return PolicyDecision(
                    False,
                    "POLICY_DENY",
                    f"Working directory '{effective_cwd}' is outside allowed paths.",
                )

        return self._check_allowlist_rule(argv, self.policy.nonroot_allowlist, "TIER1_NONROOT")

    def check_root_command(self, argv: list[str], cwd: str | None) -> PolicyDecision:
        tier0 = self._check_tier0_command(argv)
        if tier0 is not None:
            return tier0

        if cwd is not None:
            cwd_canonical = _canonicalize_path(cwd)
            tier0_cwd = _check_tier0_protected_path(cwd, cwd_canonical)
            if tier0_cwd is not None:
                return tier0_cwd

        return self._check_allowlist_rule(argv, self.policy.root_allowlist, "TIER2_ROOT")

    def summary(self) -> dict[str, Any]:
        return {
            "default_cwd": self.policy.default_cwd,
            "allowed_read_paths": list(self.policy.allowed_read_paths),
            "allowed_write_paths": list(self.policy.allowed_write_paths),
            "allowed_root_write_paths": list(self.policy.allowed_root_write_paths),
            "nonroot_commands": {
                exe: {
                    "allowed_subcommands": list(rule.allowed_subcommands),
                    "denied_flags": list(rule.denied_flags),
                    "max_args": rule.max_args,
                }
                for exe, rule in sorted(self.policy.nonroot_allowlist.items())
            },
            "root_commands": {
                exe: {
                    "allowed_subcommands": list(rule.allowed_subcommands),
                    "denied_flags": list(rule.denied_flags),
                    "max_args": rule.max_args,
                    "restrict_paths_to_write_roots": rule.restrict_paths_to_write_roots,
                }
                for exe, rule in sorted(self.policy.root_allowlist.items())
            },
            "limits": {
                "nonroot_timeout_seconds": self.policy.nonroot_timeout_seconds,
                "root_timeout_seconds": self.policy.root_timeout_seconds,
                "approval_ttl_seconds": self.policy.approval_ttl_seconds,
                "max_read_bytes": self.policy.max_read_bytes,
                "max_write_bytes": self.policy.max_write_bytes,
                "max_output_bytes": self.policy.max_output_bytes,
            },
            "redact_secrets": self.policy.redact_secrets,
        }
