"""Policy-enforced file operations, unified diff builder, and atomic root backup writer."""

from __future__ import annotations

from datetime import datetime, timezone
import difflib
import fnmatch
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from typing import Any

from ethical_server_agent.policy import PolicyEngine
from ethical_server_agent.redactor import redact_text


class FileOperationError(PermissionError):
    """Raised when a file operation is denied by policy."""


class FileValidationError(ValueError):
    """Raised when file operation arguments or limits fail validation."""


def _atomic_write_bytes(target: Path, content_bytes: bytes, mode: int | None = None) -> None:
    parent = target.parent
    fd, tmp_name = tempfile.mkstemp(prefix=".esa_tmp_", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and os.name == "posix":
            os.chmod(tmp_path, stat.S_IMODE(mode))
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_root_write_with_backup(
    target_path: Path | str,
    content_bytes: bytes,
    backup_dir: Path | str,
) -> Path | None:
    """Back up an existing root-owned file before atomically replacing it."""
    target = Path(target_path)
    backups = Path(backup_dir)
    backups.mkdir(parents=True, exist_ok=True)

    backup_created: Path | None = None
    existing_mode: int | None = None
    if target.exists():
        st = target.stat()
        existing_mode = st.st_mode
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = str(target).replace("\\", "_").replace("/", "_").replace(":", "_").lstrip("_")
        backup_created = backups / f"{stamp}_{safe_name}.bak"
        shutil.copy2(target, backup_created)
        if os.name == "posix":
            os.chmod(backup_created, 0o600)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_mode = 0o644

    _atomic_write_bytes(target, content_bytes, mode=existing_mode)
    return backup_created


class FileOps:
    """Safe file inspection and editing bound strictly to PolicyEngine."""

    def __init__(self, policy_engine: PolicyEngine) -> None:
        self.engine = policy_engine

    def list_directory(self, path: str, max_entries: int = 200) -> dict[str, Any]:
        decision = self.engine.check_read_path(path)
        if not decision.allowed:
            raise FileOperationError(decision.reason)
        if max_entries <= 0 or max_entries > 1000:
            raise FileValidationError("max_entries must be between 1 and 1000.")

        target = Path(os.path.realpath(path))
        if not target.exists():
            raise FileValidationError(f"Directory '{path}' does not exist.")
        if not target.is_dir():
            raise FileValidationError(f"Path '{path}' is not a directory.")

        entries: list[dict[str, Any]] = []
        truncated = False
        for item in sorted(target.iterdir(), key=lambda p: p.name):
            # Skip entries that fail read policy (e.g., symlinks escaping sandbox or .ssh keys)
            if not self.engine.check_read_path(str(item)).allowed:
                continue
            if len(entries) >= max_entries:
                truncated = True
                break
            try:
                st = item.stat()
                kind = "dir" if item.is_dir() else "file"
                entries.append(
                    {
                        "name": item.name,
                        "type": kind,
                        "size": st.st_size if kind == "file" else None,
                        "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                    }
                )
            except OSError:
                continue

        return {
            "path": str(target),
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
        }

    def search_files(
        self,
        root_path: str,
        query: str,
        glob_pattern: str | None = None,
        regex: bool = False,
        max_results: int = 100,
    ) -> dict[str, Any]:
        decision = self.engine.check_read_path(root_path)
        if not decision.allowed:
            raise FileOperationError(decision.reason)
        if not query:
            raise FileValidationError("Search query must be non-empty.")
        if max_results <= 0 or max_results > 500:
            raise FileValidationError("max_results must be between 1 and 500.")

        root = Path(os.path.realpath(root_path))
        if not root.exists() or not root.is_dir():
            raise FileValidationError(f"Search root '{root_path}' is not an existing directory.")

        compiled = re.compile(query) if regex else None
        matches: list[dict[str, Any]] = []
        truncated = False
        max_file_size = self.engine.policy.max_read_bytes

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Prune directories that violate read policy or are common heavy dirs
            kept_dirs = []
            for d in sorted(dirnames):
                if d in {".git", "node_modules", "__pycache__", ".venv"}:
                    continue
                full_d = Path(dirpath) / d
                if not full_d.is_symlink() and self.engine.check_read_path(str(full_d)).allowed:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if glob_pattern and not fnmatch.fnmatch(fname, glob_pattern):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not self.engine.check_read_path(str(fpath)).allowed:
                    continue
                try:
                    if fpath.stat().st_size > max_file_size:
                        continue
                    raw = fpath.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:1024]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                for line_no, line in enumerate(text.splitlines(), start=1):
                    hit = bool(compiled.search(line)) if compiled else (query in line)
                    if hit:
                        snippet = line[:300]
                        if self.engine.policy.redact_secrets:
                            snippet = redact_text(snippet)
                        matches.append(
                            {
                                "path": str(fpath),
                                "line": line_no,
                                "text": snippet,
                            }
                        )
                        if len(matches) >= max_results:
                            truncated = True
                            return {
                                "root": str(root),
                                "matches": matches,
                                "count": len(matches),
                                "truncated": truncated,
                            }

        return {
            "root": str(root),
            "matches": matches,
            "count": len(matches),
            "truncated": truncated,
        }

    def read_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
    ) -> dict[str, Any]:
        decision = self.engine.check_read_path(path)
        if not decision.allowed:
            raise FileOperationError(decision.reason)
        if start_line < 1:
            raise FileValidationError("start_line must be >= 1.")
        if end_line is not None and end_line < start_line:
            raise FileValidationError("end_line must be >= start_line.")

        target = Path(os.path.realpath(path))
        if not target.exists() or not target.is_file():
            raise FileValidationError(f"File '{path}' does not exist or is not a regular file.")

        max_bytes = self.engine.policy.max_read_bytes
        raw = target.read_bytes()
        truncated = False
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
            truncated = True
        if b"\x00" in raw[:1024]:
            raise FileValidationError(f"File '{path}' appears to be binary and cannot be read as text.")

        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        total_lines = len(lines)
        start_idx = start_line - 1
        end_idx = end_line if end_line is not None else total_lines
        selected = lines[start_idx:end_idx]
        content = "\n".join(selected)
        if self.engine.policy.redact_secrets:
            content = redact_text(content)

        return {
            "path": str(target),
            "start_line": start_line,
            "end_line": min(end_idx, total_lines),
            "total_lines": total_lines,
            "truncated": truncated,
            "content": content,
        }

    def write_file(
        self,
        path: str,
        content: str,
        create_dirs: bool = False,
    ) -> dict[str, Any]:
        decision = self.engine.check_write_path(path)
        if not decision.allowed:
            raise FileOperationError(decision.reason)

        data = content.encode("utf-8")
        if len(data) > self.engine.policy.max_write_bytes:
            raise FileValidationError(
                f"Content size ({len(data)} bytes) exceeds max_write_bytes ({self.engine.policy.max_write_bytes})."
            )

        target = Path(path)
        if target.is_symlink():
            raise FileOperationError("Refusing to write through a symlink.")

        if not target.parent.exists():
            if not create_dirs:
                raise FileValidationError(
                    f"Parent directory '{target.parent}' does not exist (set create_dirs=true to create)."
                )
            parent_decision = self.engine.check_write_path(str(target.parent))
            if not parent_decision.allowed:
                raise FileOperationError(parent_decision.reason)
            target.parent.mkdir(parents=True, exist_ok=True)

        # Re-check after creating parent dirs to prevent race/symlink tricks
        post_decision = self.engine.check_write_path(str(target))
        if not post_decision.allowed:
            raise FileOperationError(post_decision.reason)

        _atomic_write_bytes(target, data)
        return {
            "path": str(Path(os.path.realpath(str(target)))),
            "bytes_written": len(data),
            "written": True,
        }

    def edit_file(
        self,
        path: str,
        target: str,
        replacement: str,
        expected_occurrences: int = 1,
    ) -> dict[str, Any]:
        decision = self.engine.check_write_path(path)
        if not decision.allowed:
            raise FileOperationError(decision.reason)
        if not target:
            raise FileValidationError("Edit target text must be non-empty.")
        if expected_occurrences < 1:
            raise FileValidationError("expected_occurrences must be >= 1.")

        file_path = Path(path)
        if file_path.is_symlink():
            raise FileOperationError("Refusing to edit through a symlink.")
        if not file_path.exists() or not file_path.is_file():
            raise FileValidationError(f"File '{path}' does not exist.")

        original = file_path.read_text(encoding="utf-8")
        actual = original.count(target)
        if actual != expected_occurrences:
            raise FileValidationError(
                f"Expected {expected_occurrences} occurrence(s) of target text, found {actual}. File left unchanged."
            )

        updated = original.replace(target, replacement)
        data = updated.encode("utf-8")
        if len(data) > self.engine.policy.max_write_bytes:
            raise FileValidationError(
                f"Updated file size ({len(data)} bytes) exceeds max_write_bytes ({self.engine.policy.max_write_bytes})."
            )

        _atomic_write_bytes(file_path, data)
        return {
            "path": str(Path(os.path.realpath(str(file_path)))),
            "occurrences_replaced": actual,
            "bytes_written": len(data),
            "edited": True,
        }

    @staticmethod
    def build_unified_diff(target_path: str | Path, new_text: str) -> tuple[str, bool]:
        """Build a unified diff between an existing file (if readable) and new_text."""
        target = Path(target_path)
        new_lines = new_text.splitlines(keepends=True)
        if not target.exists():
            diff = "".join(
                difflib.unified_diff(
                    [],
                    new_lines,
                    fromfile="/dev/null",
                    tofile=str(target),
                )
            )
            return diff, False

        try:
            old_text = target.read_text(encoding="utf-8", errors="replace")
        except PermissionError:
            return (
                "[Existing root file is not readable by unprivileged agent; full diff will be rendered by admin CLI as root.]\n",
                True,
            )

        old_lines = old_text.splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"{target} (current)",
                tofile=f"{target} (proposed)",
            )
        )
        return diff or "[No textual changes]\n", True
