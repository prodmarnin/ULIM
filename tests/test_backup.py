"""Тесты бэкапа, атомарной записи и отката."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.backup import BackupManager, BackupSet


class BackupTest(unittest.TestCase):
    def test_write_and_restore_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "etc" / "app.conf"
            target.parent.mkdir(parents=True)
            target.write_text("old\n", encoding="utf-8")
            backup = BackupManager(root=Path(tmp) / "backups", stamp="test")
            changed = backup.write(target, "new\n", 0o600)
            self.assertTrue(changed)
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            backup.save()
            self.assertEqual(backup.restore_all(), [])
            self.assertEqual(target.read_text(encoding="utf-8"), "old\n")

    def test_new_file_removed_on_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "new.conf"
            backup = BackupManager(root=Path(tmp) / "backups", stamp="test")
            backup.write(target, "data\n")
            self.assertTrue(target.exists())
            backup.restore_all()
            self.assertFalse(target.exists())

    def test_identical_content_not_rewritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "same.conf"
            target.write_text("same\n", encoding="utf-8")
            backup = BackupManager(root=Path(tmp) / "backups", stamp="test")
            self.assertFalse(backup.write(target, "same\n"))
            self.assertEqual(backup.backup_set.entries, [])

    def test_directory_restored_on_rollback(self):
        # backup() умеет копировать каталог через copytree, значит откат
        # должен вернуть каталог к исходному состоянию, а не падать на copy2.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "confdir"
            target.mkdir()
            (target / "a.conf").write_text("old\n", encoding="utf-8")
            backup = BackupManager(root=Path(tmp) / "backups", stamp="test")
            backup.backup(target)
            (target / "a.conf").write_text("new\n", encoding="utf-8")
            (target / "b.conf").write_text("added\n", encoding="utf-8")
            self.assertEqual(backup.restore_all(), [])
            self.assertEqual((target / "a.conf").read_text(encoding="utf-8"), "old\n")
            self.assertFalse((target / "b.conf").exists())

    def test_manifest_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "f.conf"
            target.write_text("x\n", encoding="utf-8")
            backup = BackupManager(root=Path(tmp) / "backups", stamp="s1")
            backup.write(target, "y\n")
            directory = backup.save()
            loaded = BackupSet.load(directory)
            self.assertEqual(len(loaded.entries), 1)
            self.assertEqual(loaded.entries[0].original, str(target))


if __name__ == "__main__":
    unittest.main()
