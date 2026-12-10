"""Тесты транзакционного Deployment Engine: откат при провале."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.backup import BackupManager
from core.configuration_engine import ChangeSet
from core.deployment_engine import DeploymentEngine
from core.validation_engine import ValidationEngine
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan


class DeployModule(BaseModule):
    """Модуль-заглушка: без пакетов и служб, с управляемыми проверками."""

    def __init__(self, module_id: str, *, validate_fail: bool = False, health_fail: bool = False):
        self.id = module_id
        self.title = module_id
        self.validate_fail = validate_fail
        self.health_fail = health_fail

    def packages_for(self, pm=None):
        return []

    def analyze(self, view):
        raise NotImplementedError

    def render(self, plan):
        return plan.files

    def prepare_apply(self, plan):
        return plan.files

    def validate_static(self, files):
        return [CheckResult("статическая проверка", not self.validate_fail, "тест")]

    def health(self, plan=None):
        return [CheckResult("проверка после применения", not self.health_fail, "тест")]


def make_changeset(module: DeployModule, path: Path, content: str) -> ChangeSet:
    plan = ModulePlan(module_id=module.id, title=module.title)
    files = [FileChange(path=str(path), content=content)]
    plan.files = files
    return ChangeSet(module=module, plan=plan, files=files, commands=[])


class ServiceEnableFallbackTest(unittest.TestCase):
    """SysV-службы ALT не включаются через systemctl: запускаем через start."""

    def test_sysv_service_started_when_enable_fails(self):
        import subprocess

        from core.configuration_engine import ChangeSet
        from modules.base import ModulePlan

        module = DeployModule("svc")
        module.service = "keepalived"
        plan = ModulePlan(module_id="svc", title="svc")
        changeset = ChangeSet(module=module, plan=plan, files=[], commands=[])
        calls: list[list[str]] = []

        def fake_run(argv, timeout=None, **kw):  # noqa: ARG001
            calls.append(list(argv))
            if argv[:3] == ["systemctl", "enable", "--now"]:
                return subprocess.CompletedProcess(argv, 1, "", "Failed to enable unit: SysV")
            if argv[:2] == ["systemctl", "is-active"]:
                return subprocess.CompletedProcess(argv, 0, "active\n", "")
            if argv[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(argv, 1, "disabled\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, \
                patch("core.deployment_engine.run", side_effect=fake_run), \
                patch("core.deployment_engine.is_root", return_value=True):
            engine = DeploymentEngine(
                BackupManager(root=Path(tmp) / "backups", stamp="t"),
                ValidationEngine(), None, dry_run=False,
            )
            result = engine.apply([changeset], confirm=lambda text: True)
        self.assertTrue(result.ok, result.messages)
        self.assertTrue(any(argv[:2] == ["systemctl", "start"] for argv in calls))


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.file_a = self.root / "a.conf"
        self.file_b = self.root / "b.conf"
        self.file_a.write_text("old-a\n", encoding="utf-8")
        self.file_b.write_text("old-b\n", encoding="utf-8")
        self.backup = BackupManager(root=self.root / "backups", stamp="t")

    def tearDown(self):
        self.tmp.cleanup()

    def _apply(self, changesets, dry_run=False):
        engine = DeploymentEngine(
            self.backup, ValidationEngine(), None, dry_run=dry_run, auto_rollback=True
        )
        with patch("core.deployment_engine.is_root", return_value=True):
            return engine.apply(changesets, confirm=lambda text: True)

    def test_rollback_previous_changeset_on_later_failure(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        bad = make_changeset(DeployModule("bad", validate_fail=True), self.file_b, "new-b\n")
        result = self._apply([good, bad])
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")
        self.assertEqual(self.file_b.read_text(encoding="utf-8"), "old-b\n")

    def test_rollback_on_health_failure(self):
        bad = make_changeset(DeployModule("bad-health", health_fail=True), self.file_a, "new-a\n")
        result = self._apply([bad])
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")

    def test_success_writes_files(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        result = self._apply([good])
        self.assertTrue(result.ok, result.messages)
        self.assertFalse(result.rolled_back)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "new-a\n")

    def test_dry_run_changes_nothing(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        result = self._apply([good], dry_run=True)
        self.assertTrue(result.ok)
        self.assertTrue(result.dry_run)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")
        self.assertEqual(self.backup.backup_set.entries, [])

    def test_confirm_refusal_changes_nothing(self):
        good = make_changeset(DeployModule("good"), self.file_a, "new-a\n")
        engine = DeploymentEngine(self.backup, ValidationEngine(), None, dry_run=False)
        with patch("core.deployment_engine.is_root", return_value=True):
            result = engine.apply([good], confirm=lambda text: False)
        self.assertFalse(result.ok)
        self.assertEqual(self.file_a.read_text(encoding="utf-8"), "old-a\n")


if __name__ == "__main__":
    unittest.main()
