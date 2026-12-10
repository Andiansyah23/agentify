"""Tamper-evident SHA-256 hash-chained JSONL audit logger."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from ethical_server_agent.redactor import redact_obj, redact_text

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]


GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    payload = _canonical_json(entry_without_hash).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AuditLogger:
    """Append-only hash-chained JSONL audit logger."""

    def __init__(self, log_path: Path | str, actor: str, redact: bool = True) -> None:
        self.log_path = Path(log_path)
        self.actor = actor
        self.redact = redact

    def record(
        self,
        action: str,
        decision: str,
        target: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a signed audit record and return the full written dictionary."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        clean_target = redact_text(target) if self.redact else target
        clean_details = redact_obj(details or {}) if self.redact else dict(details or {})

        # Open r+ or a+ so we can lock, read last hash, and append atomically.
        mode = "a+"
        with self.log_path.open(mode, encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                last_seq = 0
                prev_hash = GENESIS_HASH
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    prev_entry = json.loads(stripped)
                    last_seq = int(prev_entry["seq"])
                    prev_hash = str(prev_entry["entry_hash"])

                body: dict[str, Any] = {
                    "seq": last_seq + 1,
                    "timestamp": _utc_now_iso(),
                    "actor": self.actor,
                    "action": action,
                    "decision": decision,
                    "target": clean_target,
                    "details": clean_details,
                    "prev_hash": prev_hash,
                }
                entry_hash = _compute_entry_hash(body)
                full_entry = dict(body)
                full_entry["entry_hash"] = entry_hash

                fh.seek(0, os.SEEK_END)
                fh.write(_canonical_json(full_entry) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
                return full_entry
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        return read_audit_tail(self.log_path, limit=limit)


def read_audit_tail(log_path: Path | str, limit: int = 20) -> list[dict[str, Any]]:
    """Return up to the last `limit` parsed entries from a JSONL audit log."""
    path = Path(log_path)
    if limit <= 0 or not path.exists():
        return []
    buf: deque[str] = deque(maxlen=limit)
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                buf.append(stripped)
    results: list[dict[str, Any]] = []
    for raw in buf:
        try:
            results.append(json.loads(raw))
        except json.JSONDecodeError:
            results.append({"corrupted_line": raw})
    return results


def verify_audit_log(log_path: Path | str) -> tuple[bool, str, int]:
    """Verify sequence numbers, prev_hash links, and SHA-256 entry hashes.

    Returns (is_valid, status_message, count_or_failed_line).
    """
    path = Path(log_path)
    if not path.exists():
        return True, "EMPTY (log does not exist yet)", 0

    expected_seq = 1
    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, f"Line {line_no}: invalid JSON ({exc})", line_no

            if not isinstance(entry, dict):
                return False, f"Line {line_no}: entry is not a JSON object", line_no

            seq = entry.get("seq")
            if seq != expected_seq:
                return (
                    False,
                    f"Line {line_no}: sequence mismatch (expected {expected_seq}, got {seq})",
                    line_no,
                )

            prev_hash = entry.get("prev_hash")
            if prev_hash != expected_prev:
                return (
                    False,
                    f"Line {line_no}: prev_hash mismatch (chain broken)",
                    line_no,
                )

            recorded_hash = entry.get("entry_hash")
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            recomputed = _compute_entry_hash(body)
            if recorded_hash != recomputed:
                return (
                    False,
                    f"Line {line_no}: entry_hash mismatch (content tampered)",
                    line_no,
                )

            expected_prev = recomputed
            expected_seq += 1
            count += 1

    if count == 0:
        return True, "EMPTY", 0
    return True, f"OK ({count} entries verified)", count
