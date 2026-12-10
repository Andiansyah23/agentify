import tempfile
import unittest
from pathlib import Path

from ethical_server_agent.config import PolicyConfig
from ethical_server_agent.file_ops import (
    FileOperationError,
    FileOps,
    FileValidationError,
    atomic_root_write_with_backup,
)
from ethical_server_agent.policy import PolicyEngine


class TestFileOps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.workspace = self.base / "projects"
        self.outside = self.base / "outside"
        self.backups = self.base / "backups"
        self.workspace.mkdir()
        self.outside.mkdir()
        self.backups.mkdir()

        policy = PolicyConfig(
            allowed_read_paths=(str(self.workspace),),
            allowed_write_paths=(str(self.workspace),),
            allowed_root_write_paths=(str(self.outside),),
            nonroot_allowlist={},
            root_allowlist={},
            default_cwd=str(self.workspace),
            max_read_bytes=4096,
            max_write_bytes=256,
            redact_secrets=True,
        )
        self.ops = FileOps(PolicyEngine(policy))

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_read_edit_list_and_search(self):
        target = self.workspace / "app" / "hello.py"
        res = self.ops.write_file(str(target), "line1\nAPI_TOKEN=secret123\nline3\n", create_dirs=True)
        self.assertTrue(res["written"])

        read = self.ops.read_file(str(target), start_line=1, end_line=3)
        self.assertIn("line1", read["content"])
        self.assertNotIn("secret123", read["content"])

        edited = self.ops.edit_file(str(target), "line3", "line3_updated", expected_occurrences=1)
        self.assertEqual(edited["occurrences_replaced"], 1)
        self.assertIn("line3_updated", target.read_text(encoding="utf-8"))

        # Mismatched occurrence count must fail without modifying file
        with self.assertRaises(FileValidationError):
            self.ops.edit_file(str(target), "nonexistent", "x", expected_occurrences=1)

        listing = self.ops.list_directory(str(self.workspace / "app"))
        self.assertEqual([e["name"] for e in listing["entries"]], ["hello.py"])

        search = self.ops.search_files(str(self.workspace), "line3_updated")
        self.assertEqual(len(search["matches"]), 1)
        self.assertEqual(search["matches"][0]["line"], 3)

    def test_rejects_oversized_write_and_outside_paths(self):
        with self.assertRaises(FileValidationError):
            self.ops.write_file(str(self.workspace / "big.txt"), "A" * 1000)

        with self.assertRaises(FileOperationError):
            self.ops.write_file(str(self.outside / "nope.txt"), "hi")

        with self.assertRaises(FileOperationError):
            self.ops.read_file(str(self.outside / "nope.txt"))

    def test_unified_diff_and_atomic_root_write_with_backup(self):
        cfg = self.outside / "nginx.conf"
        cfg.write_text("listen 80;\n", encoding="utf-8")

        diff_text, existed = self.ops.build_unified_diff(str(cfg), "listen 443 ssl;\n")
        self.assertTrue(existed)
        self.assertIn("-listen 80;", diff_text)
        self.assertIn("+listen 443 ssl;", diff_text)

        backup_path = atomic_root_write_with_backup(cfg, b"listen 443 ssl;\n", self.backups)
        self.assertIsNotNone(backup_path)
        self.assertTrue(backup_path.exists())
        self.assertEqual(backup_path.read_text(encoding="utf-8"), "listen 80;\n")
        self.assertEqual(cfg.read_text(encoding="utf-8"), "listen 443 ssl;\n")


if __name__ == "__main__":
    unittest.main()
