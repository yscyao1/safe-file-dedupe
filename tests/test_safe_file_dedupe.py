import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import safe_file_dedupe as dedupe


class DedupeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def symlink(self, target, link, is_dir=False):
        try:
            link.symlink_to(target, target_is_directory=is_dir)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")

    def hardlink(self, original, alias):
        try:
            os.link(original, alias)
        except (OSError, NotImplementedError):
            self.skipTest("hardlinks not supported")

    def test_recursive_duplicate_groups_same_size_not_same_content(self):
        data = b"same"
        a = self.write("a", data)
        b = self.write("nested/b", data)
        self.write("other.txt", b"diff")
        self.write("unique", b"longer")
        with patch.object(dedupe, "hash_file", wraps=dedupe.hash_file) as hashed:
            report = dedupe.scan(self.root)
        self.assertEqual(hashed.call_count, 3)
        self.assertEqual(report["summary"]["duplicate_groups"], 1)
        group, = report["groups"]
        self.assertEqual(group["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual({f["path"] for f in group["files"]}, {str(a), str(b)})
        self.assertEqual(group["potential_duplicate_bytes"], len(data))

    def test_hardlink_without_another_physical_file(self):
        first = self.write("first", b"same")
        self.hardlink(first, self.root / "second")
        report = dedupe.scan(self.root)
        self.assertEqual(report["groups"], [])
        self.assertEqual(report["summary"]["physical_files"], 1)
        self.assertEqual(report["summary"]["hardlink_aliases"], 1)
        self.assertEqual(report["summary"]["files_hashed"], 0)

    def test_hardlink_counted_once_among_real_duplicates(self):
        first = self.write("first", b"same")
        self.write("copy", b"same")
        alias = self.root / "z-alias"
        self.hardlink(first, alias)
        group, = dedupe.scan(self.root)["groups"]
        self.assertEqual(group["physical_file_count"], 2)
        self.assertEqual(group["potential_duplicate_bytes"], 4)
        aliases = [a for file in group["files"] for a in file["hardlink_aliases"]]
        self.assertEqual(aliases, [str(alias)])

    def test_symlink_directory_cycle_file_and_dangling_link_skipped(self):
        first = self.write("a", b"data")
        self.write("b", b"data")
        self.symlink(self.root, self.root / "loop", True)
        self.symlink(first, self.root / "link")
        self.symlink(self.root / "missing", self.root / "dangling")
        report = dedupe.scan(self.root)
        self.assertEqual(report["summary"]["symlinks_skipped"], 3)
        self.assertEqual(report["summary"]["files_seen"], 2)
        self.assertEqual(len(report["groups"]), 1)

    def test_symlink_root_rejected(self):
        original = self.root / "a"
        original.mkdir()
        self.symlink(original, self.root / "linked", True)
        with self.assertRaises(ValueError):
            dedupe.scan(self.root / "linked")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO needed")
    def test_fifo_skipped(self):
        os.mkfifo(self.root / "fifo")
        self.assertEqual(dedupe.scan(self.root)["summary"]["special_files_skipped"], 1)

    def test_empty_duplicates_and_minimum(self):
        self.write("a", b"")
        self.write("b", b"")
        report = dedupe.scan(self.root)
        group, = report["groups"]
        self.assertEqual(group["potential_duplicate_bytes"], 0)
        self.assertEqual(group["sha256"], hashlib.sha256(b"").hexdigest())
        filtered = dedupe.scan(self.root, 1)
        self.assertEqual(filtered["groups"], [])
        self.assertEqual(filtered["summary"]["below_min_size"], 2)

    def test_changed_since_discovery(self):
        path = self.write("a", b"old")
        snap = dedupe.checked_snapshot(path)
        path.write_bytes(b"longer")
        with self.assertRaisesRegex(dedupe.ScanError, "changed"):
            dedupe.hash_file(path, snap)

    def test_modified_during_hash_excluded(self):
        path = self.write("a", b"same")
        self.write("b", b"same")
        real_read = os.read
        changed = False

        def changing_read(fd, size):
            nonlocal changed
            data = real_read(fd, size)
            if data and not changed:
                changed = True
                path.write_bytes(b"larger")
            return data

        with patch.object(dedupe.os, "read", side_effect=changing_read):
            report = dedupe.scan(self.root)
        self.assertEqual(report["groups"], [])
        self.assertEqual(len(report["warnings"]), 1)

    def test_removed_after_hash_excluded(self):
        path = self.write("a", b"same")
        second = self.write("b", b"same")
        real_hash = dedupe.hash_file

        def removing_hash(candidate, snap):
            result = real_hash(candidate, snap)
            if candidate == second:
                path.unlink()
            return result

        with patch.object(dedupe, "hash_file", side_effect=removing_hash):
            report = dedupe.scan(self.root)
        self.assertFalse(report["groups"])
        self.assertEqual(len(report["warnings"]), 1)

    def test_replaced_by_symlink_rejected(self):
        path = self.write("a", b"same")
        target = self.write("target", b"same")
        snap = dedupe.checked_snapshot(path)
        path.unlink()
        self.symlink(target, path)
        with self.assertRaisesRegex(dedupe.ScanError, "regular"):
            dedupe.hash_file(path, snap)

    def test_json_csv_and_text_cli_leave_bytes_intact(self):
        files = {self.write("逗号, a.txt", b"same"), self.write("b.txt", b"same")}
        script = Path(dedupe.__file__).absolute()

        def run(fmt):
            return subprocess.run(
                [sys.executable, str(script), str(self.root), "--format", fmt],
                check=True, capture_output=True, text=True, encoding="utf-8",
            ).stdout

        report = json.loads(run("json"))
        self.assertEqual(len(report["groups"]), 1)
        rows = list(csv.DictReader(io.StringIO(run("csv"))))
        self.assertEqual({r["path"] for r in rows}, {str(p) for p in files})
        self.assertEqual(len(rows), 2)
        self.assertIn("Read-only report", run("text"))
        self.assertEqual({p.read_bytes() for p in files}, {b"same"})
        self.assertEqual(set(self.root.iterdir()), files)

    def test_strict_status_and_no_warning_status(self):
        report = dedupe.scan(self.root)
        with patch.object(dedupe, "scan", return_value=report):
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(dedupe.main([str(self.root), "--strict"]), 0)
        report["warnings"] = [{"path": str(self.root), "reason": "changed"}]
        with patch.object(dedupe, "scan", return_value=report):
            with patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()):
                self.assertEqual(dedupe.main([str(self.root)]), 0)
                self.assertEqual(dedupe.main([str(self.root), "--strict"]), 2)

    def test_invalid_directory_and_negative_min_size(self):
        script = Path(dedupe.__file__).absolute()
        for args in [[str(self.root / "nonexistent")], [str(self.root), "--min-size", "-1"]]:
            result = subprocess.run([sys.executable, str(script), *args], capture_output=True)
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
