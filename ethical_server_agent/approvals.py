"""SQLite-backed approval queue with anti-TOCTOU SHA-256 fingerprints and TTL expiry."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any
import uuid

from ethical_server_agent.redactor import redact_text


class ApprovalIntegrityError(Exception):
    """Raised when a queued request or staged payload fails SHA-256 verification."""


class ApprovalStateError(Exception):
    """Raised when a request is not in a valid state (e.g. EXPIRED, REJECTED, COMPLETED)."""


@dataclass(frozen=True)
class ApprovalRecord:
    request_id: str
    kind: str  # "root_command" | "root_file_write"
    status: str  # "PENDING" | "APPROVED_EXECUTING" | "COMPLETED" | "FAILED" | "REJECTED" | "EXPIRED"
    argv: list[str] | None
    cwd: str | None
    target_path: str | None
    staged_path: str | None
    staged_sha256: str | None
    diff_preview: str | None
    reason: str
    rollback_note: str | None
    fingerprint: str
    created_at: str
    expires_at: str
    decided_by: str | None = None
    decided_at: str | None = None
    decision_note: str | None = None
    exit_code: int | None = None
    stdout: str | None = None
    stderr: str | None = None
    completed_at: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "kind": self.kind,
            "status": self.status,
            "argv": self.argv,
            "cwd": self.cwd,
            "target_path": self.target_path,
            "staged_sha256": self.staged_sha256,
            "reason": self.reason,
            "rollback_note": self.rollback_note,
            "fingerprint": self.fingerprint,
            "fingerprint_short": self.fingerprint[:12],
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_by": self.decided_by,
            "decided_at": self.decided_at,
            "decision_note": self.decision_note,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "completed_at": self.completed_at,
        }


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso_utc(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def compute_fingerprint(
    *,
    request_id: str,
    kind: str,
    argv: list[str] | None,
    cwd: str | None,
    target_path: str | None,
    staged_sha256: str | None,
    reason: str,
    created_at: str,
    expires_at: str,
) -> str:
    payload = {
        "request_id": request_id,
        "kind": kind,
        "argv": argv,
        "cwd": cwd,
        "target_path": target_path,
        "staged_sha256": staged_sha256,
        "reason": reason,
        "created_at": created_at,
        "expires_at": expires_at,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS approval_requests (
    request_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    argv_json TEXT,
    cwd TEXT,
    target_path TEXT,
    staged_path TEXT,
    staged_sha256 TEXT,
    diff_preview TEXT,
    reason TEXT NOT NULL,
    rollback_note TEXT,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    decision_note TEXT,
    exit_code INTEGER,
    stdout TEXT,
    stderr TEXT,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approval_status_created
ON approval_requests (status, created_at DESC);
"""


class ApprovalQueue:
    """Persistent approval queue stored in SQLite + staged payload directory."""

    def __init__(self, state_dir: Path | str) -> None:
        self.state_dir = Path(state_dir)
        self.db_path = self.state_dir / "approvals.db"
        self.staged_dir = self.state_dir / "staged"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.staged_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _preserve_posix_ownership(self) -> None:
        """If running as root on Linux, keep SQLite DB/WAL files owned by state_dir owner."""
        geteuid = getattr(os, "geteuid", None)
        chown = getattr(os, "chown", None)
        if geteuid is None or chown is None or geteuid() != 0:
            return
        try:
            st = self.state_dir.stat()
            for suffix in ("", "-wal", "-shm"):
                candidate = Path(str(self.db_path) + suffix)
                if candidate.exists():
                    chown(candidate, st.st_uid, st.st_gid)
        except OSError:
            pass

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()
        self._preserve_posix_ownership()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ApprovalRecord:
        argv = json.loads(row["argv_json"]) if row["argv_json"] is not None else None
        return ApprovalRecord(
            request_id=row["request_id"],
            kind=row["kind"],
            status=row["status"],
            argv=argv,
            cwd=row["cwd"],
            target_path=row["target_path"],
            staged_path=row["staged_path"],
            staged_sha256=row["staged_sha256"],
            diff_preview=row["diff_preview"],
            reason=row["reason"],
            rollback_note=row["rollback_note"],
            fingerprint=row["fingerprint"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_by=row["decided_by"],
            decided_at=row["decided_at"],
            decision_note=row["decision_note"],
            exit_code=row["exit_code"],
            stdout=row["stdout"],
            stderr=row["stderr"],
            completed_at=row["completed_at"],
        )

    def _expire_stale_locked(self, conn: sqlite3.Connection, now_iso: str) -> None:
        conn.execute(
            "UPDATE approval_requests SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at < ?",
            (now_iso,),
        )

    def create_command_request(
        self,
        *,
        argv: list[str],
        cwd: str | None,
        reason: str,
        rollback_note: str | None,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if not reason or not reason.strip():
            raise ValueError("A clear 'reason' is required for every root approval request.")
        current = now or datetime.now(timezone.utc)
        created_at = _iso_utc(current)
        expires_at = _iso_utc(current + timedelta(seconds=ttl_seconds))
        request_id = f"req_{uuid.uuid4().hex[:16]}"
        fingerprint = compute_fingerprint(
            request_id=request_id,
            kind="root_command",
            argv=argv,
            cwd=cwd,
            target_path=None,
            staged_sha256=None,
            reason=reason.strip(),
            created_at=created_at,
            expires_at=expires_at,
        )
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO approval_requests (
                    request_id, kind, status, argv_json, cwd, target_path,
                    staged_path, staged_sha256, diff_preview, reason, rollback_note,
                    fingerprint, created_at, expires_at
                ) VALUES (?, ?, 'PENDING', ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    "root_command",
                    json.dumps(argv),
                    cwd,
                    reason.strip(),
                    rollback_note.strip() if rollback_note else None,
                    fingerprint,
                    created_at,
                    expires_at,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            assert row is not None
            return self._row_to_record(row)
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def create_file_write_request(
        self,
        *,
        target_path: str,
        content_bytes: bytes,
        diff_preview: str,
        reason: str,
        rollback_note: str | None,
        ttl_seconds: int,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if not reason or not reason.strip():
            raise ValueError("A clear 'reason' is required for every root file write request.")
        current = now or datetime.now(timezone.utc)
        created_at = _iso_utc(current)
        expires_at = _iso_utc(current + timedelta(seconds=ttl_seconds))
        request_id = f"req_{uuid.uuid4().hex[:16]}"

        staged_file = self.staged_dir / f"{request_id}.payload"
        staged_file.write_bytes(content_bytes)
        staged_sha256 = hashlib.sha256(content_bytes).hexdigest()

        fingerprint = compute_fingerprint(
            request_id=request_id,
            kind="root_file_write",
            argv=None,
            cwd=None,
            target_path=target_path,
            staged_sha256=staged_sha256,
            reason=reason.strip(),
            created_at=created_at,
            expires_at=expires_at,
        )
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO approval_requests (
                    request_id, kind, status, argv_json, cwd, target_path,
                    staged_path, staged_sha256, diff_preview, reason, rollback_note,
                    fingerprint, created_at, expires_at
                ) VALUES (?, ?, 'PENDING', NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    "root_file_write",
                    target_path,
                    str(staged_file),
                    staged_sha256,
                    diff_preview,
                    reason.strip(),
                    rollback_note.strip() if rollback_note else None,
                    fingerprint,
                    created_at,
                    expires_at,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            assert row is not None
            return self._row_to_record(row)
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def get_request(self, request_id: str) -> ApprovalRecord | None:
        now_iso = _iso_utc(datetime.now(timezone.utc))
        conn = self._connect()
        try:
            self._expire_stale_locked(conn, now_iso)
            conn.commit()
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            return self._row_to_record(row) if row is not None else None
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def list_requests(self, status: str | None = None, limit: int = 50) -> list[ApprovalRecord]:
        now_iso = _iso_utc(datetime.now(timezone.utc))
        conn = self._connect()
        try:
            self._expire_stale_locked(conn, now_iso)
            conn.commit()
            if status:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def load_and_verify_for_approval(
        self,
        request_id: str,
        *,
        expected_fingerprint_prefix: str | None = None,
    ) -> tuple[ApprovalRecord, bytes | None]:
        """Read record & staged payload ONCE into memory and verify anti-TOCTOU hashes."""
        rec = self.get_request(request_id)
        if rec is None:
            raise ApprovalStateError(f"Approval request '{request_id}' not found.")

        if rec.status != "PENDING":
            raise ApprovalStateError(
                f"Approval request '{request_id}' cannot be approved (status is {rec.status})."
            )

        now = datetime.now(timezone.utc)
        if now > _parse_iso_utc(rec.expires_at):
            self._set_expired(request_id)
            raise ApprovalStateError(f"Approval request '{request_id}' has EXPIRED.")

        payload_bytes: bytes | None = None
        if rec.kind == "root_file_write":
            if not rec.staged_path or not rec.staged_sha256:
                raise ApprovalIntegrityError("Missing staged payload metadata for root_file_write.")
            staged = Path(rec.staged_path)
            if not staged.exists():
                raise ApprovalIntegrityError(f"Staged file '{staged}' is missing.")
            payload_bytes = staged.read_bytes()
            actual_staged_sha = hashlib.sha256(payload_bytes).hexdigest()
            if actual_staged_sha != rec.staged_sha256:
                raise ApprovalIntegrityError(
                    "Staged payload SHA-256 mismatch! File was modified after queueing."
                )

        recomputed_fp = compute_fingerprint(
            request_id=rec.request_id,
            kind=rec.kind,
            argv=rec.argv,
            cwd=rec.cwd,
            target_path=rec.target_path,
            staged_sha256=rec.staged_sha256,
            reason=rec.reason,
            created_at=rec.created_at,
            expires_at=rec.expires_at,
        )
        if recomputed_fp != rec.fingerprint:
            raise ApprovalIntegrityError(
                "Request fingerprint mismatch! Queue record was tampered with after creation."
            )

        if expected_fingerprint_prefix:
            if not rec.fingerprint.startswith(expected_fingerprint_prefix):
                raise ApprovalIntegrityError(
                    f"Provided fingerprint prefix '{expected_fingerprint_prefix}' does not match '{rec.fingerprint[:12]}'."
                )

        return rec, payload_bytes

    def _set_expired(self, request_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE approval_requests SET status = 'EXPIRED' WHERE request_id = ? AND status = 'PENDING'",
                (request_id,),
            )
            conn.commit()
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def mark_executing(self, request_id: str, admin_user: str) -> None:
        decided_at = _iso_utc(datetime.now(timezone.utc))
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                UPDATE approval_requests
                SET status = 'APPROVED_EXECUTING', decided_by = ?, decided_at = ?
                WHERE request_id = ? AND status = 'PENDING'
                """,
                (admin_user, decided_at, request_id),
            )
            conn.commit()
            if cur.rowcount != 1:
                raise ApprovalStateError(
                    f"Request '{request_id}' could not transition to APPROVED_EXECUTING."
                )
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def mark_completed(
        self,
        request_id: str,
        *,
        exit_code: int,
        stdout: str,
        stderr: str,
        failed: bool = False,
        redact: bool = True,
    ) -> None:
        completed_at = _iso_utc(datetime.now(timezone.utc))
        status = "FAILED" if failed else "COMPLETED"
        clean_out = redact_text(stdout) if redact else stdout
        clean_err = redact_text(stderr) if redact else stderr
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE approval_requests
                SET status = ?, exit_code = ?, stdout = ?, stderr = ?, completed_at = ?
                WHERE request_id = ?
                """,
                (status, exit_code, clean_out, clean_err, completed_at, request_id),
            )
            conn.commit()
        finally:
            conn.close()
            self._preserve_posix_ownership()

    def reject_request(self, request_id: str, admin_user: str, note: str = "") -> ApprovalRecord:
        decided_at = _iso_utc(datetime.now(timezone.utc))
        now_iso = decided_at
        conn = self._connect()
        try:
            self._expire_stale_locked(conn, now_iso)
            cur = conn.execute(
                """
                UPDATE approval_requests
                SET status = 'REJECTED', decided_by = ?, decided_at = ?, decision_note = ?
                WHERE request_id = ? AND status = 'PENDING'
                """,
                (admin_user, decided_at, note, request_id),
            )
            conn.commit()
            if cur.rowcount != 1:
                raise ApprovalStateError(
                    f"Request '{request_id}' is not PENDING and cannot be rejected."
                )
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
            assert row is not None
            return self._row_to_record(row)
        finally:
            conn.close()
            self._preserve_posix_ownership()
