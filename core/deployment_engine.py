"""Deployment Engine: безопасное применение изменений.

Транзакция:
  1. показать план и спросить подтверждение (confirm);
  2. статическая проверка конфигов (до касания системы);
  3. установка пакетов (если нужно);
  4. prepare_apply: шаги, возможные только после установки (ключи и т.п.);
  5. бэкап + атомарная запись файлов;
  6. команды (например, правила ufw) с обратными командами;
  7. включение/перезапуск служб (с запоминанием прежнего состояния);
  8. проверки работоспособности.

Любой провал (validate/команда/служба/health) при auto_rollback откатывает
ВСЁ, что уже было сделано в этой транзакции: файлы из бэкапа, обратные
команды, прежнее состояние служб. Пакеты не удаляются (это отдельно
документировано: удаление пакетов может снести чужие зависимости).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable

from core.backup import BackupManager
from core.configuration_engine import ChangeSet
from core.state import StateStore
from core.system import detect_system, is_root, run
from core.validation_engine import ValidationEngine
from modules.base import CheckResult, FileChange

log = logging.getLogger("ulim.deploy")


@dataclass
class Step:
    """Одно выполненное действие транзакции."""

    module_id: str
    action: str  # validate|package|write|command|service|health
    target: str
    ok: bool
    detail: str = ""


@dataclass
class DeploymentResult:
    ok: bool
    dry_run: bool
    steps: list[Step] = field(default_factory=list)
    rolled_back: bool = False
    backup_dir: str = ""
    messages: list[str] = field(default_factory=list)

    def failures(self) -> list[Step]:
        return [s for s in self.steps if not s.ok]


def _check_to_step(module_id: str, action: str, check: CheckResult) -> Step:
    return Step(
        module_id=module_id,
        action=action,
        target=check.name,
        ok=check.ok is not False,
        detail=check.detail if check.ok is not None else f"пропуск: {check.detail}",
    )


class DeploymentEngine:
    def __init__(
        self,
        backup: BackupManager,
        validator: ValidationEngine,
        state: StateStore | None = None,
        *,
        dry_run: bool = True,
        auto_rollback: bool = True,
    ):
        self.backup = backup
        self.validator = validator
        self.state = state
        self.dry_run = dry_run
        self.auto_rollback = auto_rollback
        # журнал отката
        self._journal_commands: list[list[str]] = []
        self._journal_services: list[tuple[str, bool, bool]] = []  # unit, was_active, did_enable

    # ------------------------------------------------------------------
    def apply(
        self,
        changesets: list[ChangeSet],
        confirm: Callable[[str], bool] = lambda text: True,
    ) -> DeploymentResult:
        result = DeploymentResult(ok=True, dry_run=self.dry_run)
        if not changesets:
            result.messages.append("нечего применять")
            return result
        summary = "\n\n".join(cs.summary() for cs in changesets)
        if not self.dry_run and not confirm(summary):
            result.ok = False
            result.messages.append("отменено пользователем")
            return result
        if not self.dry_run and not is_root():
            result.ok = False
            result.messages.append("для применения изменений нужен root (sudo)")
            return result

        try:
            for cs in changesets:
                self._apply_one(cs, result)
        except _TransactionError as exc:
            result.ok = False
            result.messages.append(str(exc))
            if self.auto_rollback and not self.dry_run:
                self._rollback(result)
        if result.dry_run:
            result.messages.append("DRY-RUN: изменения не вносились")
        if self.backup.backup_set.entries:
            result.backup_dir = str(self.backup.save())
        return result

    # ------------------------------------------------------------------
    def _apply_one(self, cs: ChangeSet, result: DeploymentResult) -> None:
        module = cs.module
        mid = module.id

        # 1. статическая проверка конфигов
        checks = module.validate_static(cs.files)
        for check in checks:
            step = _check_to_step(mid, "validate", check)
            result.steps.append(step)
            if check.ok is False:
                raise _TransactionError(f"{mid}: проверка конфига провалена: {check.name} ({check.detail})")
        if self.dry_run:
            result.steps.append(Step(mid, "validate", "все проверки", True, "dry-run"))

        # 2. пакеты
        pm = detect_system().package_manager
        missing = [p for p in module.packages_for(pm) if not module._pkg_installed(p)]
        if missing:
            if self.dry_run:
                result.steps.append(Step(mid, "package", " ".join(missing), True, "dry-run: установка пропущена"))
            else:
                ok, detail = self._install_packages(missing)
                result.steps.append(Step(mid, "package", " ".join(missing), ok, detail))
                if not ok:
                    raise _TransactionError(f"{mid}: не удалось установить пакеты: {' '.join(missing)}")

        # 3. prepare_apply: то, что возможно только после установки
        files: list[FileChange] = module.prepare_apply(cs.plan)
        cs.plan.files = files

        # 4. запись файлов
        wrote_any = False
        for change in files:
            if self.dry_run:
                result.steps.append(Step(mid, "write", change.path, True, "dry-run"))
                continue
            try:
                changed = self.backup.write(change.path, change.content, change.mode)
                wrote_any = wrote_any or changed
                result.steps.append(Step(mid, "write", change.path, True,
                                         "записан" if changed else "без изменений"))
            except OSError as exc:
                result.steps.append(Step(mid, "write", change.path, False, str(exc)))
                raise _TransactionError(f"{mid}: не удалось записать {change.path}: {exc}") from exc

        # 5. команды
        commands_ran = False
        for command in cs.commands:
            commands_ran = True
            if self.dry_run:
                result.steps.append(Step(mid, "command", command.description, True, "dry-run"))
                continue
            out = run(command.argv, timeout=60)
            ok = out.returncode == 0
            result.steps.append(Step(mid, "command", command.description, ok,
                                     (out.stdout + out.stderr).strip()[:500]))
            if ok and command.rollback_argv:
                self._journal_commands.append(command.rollback_argv)
            if not ok:
                raise _TransactionError(f"{mid}: команда провалена: {command.description}")

        # 6. служба
        if module.service:
            unit = module.service
            if self.dry_run:
                result.steps.append(Step(mid, "service", unit, True, "dry-run: enable --now/restart"))
            else:
                was_active = run(["systemctl", "is-active", unit], timeout=5).returncode == 0
                enabled = run(["systemctl", "is-enabled", unit], timeout=5).returncode == 0
                # Пропуск оправдан, только если служба уже активна И включена,
                # и менять нечего. Активная, но не включённая служба (не
                # переживёт перезагрузку) раньше молча пропускалась.
                if was_active and enabled and not wrote_any and not commands_ran:
                    result.steps.append(Step(mid, "service", unit, True,
                                             "уже активна и включена, перезапуск не нужен"))
                else:
                    out = run(["systemctl", "enable", "--now", unit], timeout=120)
                    if out.returncode != 0:
                        # SysV-службы в части дистрибутивов (ALT) не включаются
                        # через systemctl: запускаем через start и честно
                        # сообщаем, что автозапуск не включён.
                        start = run(["systemctl", "start", unit], timeout=120)
                        if start.returncode == 0:
                            result.steps.append(Step(
                                mid, "service", unit, True,
                                "запущена; автозапуск не включён (SysV)"))
                            self._journal_services.append((unit, was_active, False))
                        else:
                            result.steps.append(Step(mid, "service", unit, False,
                                                     (start.stdout + start.stderr).strip()[:500]))
                            raise _TransactionError(f"{mid}: служба {unit} не запустилась")
                    else:
                        # перезапуск имеет смысл только когда конфиг/команды менялись
                        if was_active and (wrote_any or commands_ran):
                            run(["systemctl", "restart", unit], timeout=120)
                        self._journal_services.append((unit, was_active, not enabled))
                        result.steps.append(Step(mid, "service", unit, True, "active"))

        # 7. проверки после применения
        if not self.dry_run:
            for check in self.validator.module_health(module, cs.plan):
                step = _check_to_step(mid, "health", check)
                result.steps.append(step)
                if check.ok is False:
                    raise _TransactionError(f"{mid}: проверка не пройдена: {check.name} ({check.detail})")

        if self.state is not None and not self.dry_run:
            self.state.mark_configured(
                mid,
                cs.plan.topology_fingerprint,
                [f.path for f in files],
            )

    # ------------------------------------------------------------------
    @staticmethod
    def _install_packages(packages: list[str]) -> tuple[bool, str]:
        """Установка через универсальный слой (apt/dnf/yum/pacman/zypper/apk/...)."""
        from core.packaging import install

        return install(packages)

    # ------------------------------------------------------------------
    def _rollback(self, result: DeploymentResult) -> None:
        log.warning("откат транзакции")
        errors = self.backup.restore_all()
        for argv in reversed(self._journal_commands):
            out = run(argv, timeout=60)
            if out.returncode != 0:
                errors.append(f"обратная команда {' '.join(argv)}: {(out.stdout + out.stderr).strip()}")
        for unit, was_active, needs_disable in reversed(self._journal_services):
            if was_active:
                out = run(["systemctl", "restart", unit], timeout=120)
                action = "restart"
            else:
                out = run(["systemctl", "stop", unit], timeout=120)
                action = "stop"
            if out.returncode != 0:
                # иначе отчёт «откат выполнен» врёт: служба осталась как была
                errors.append(
                    f"systemctl {action} {unit}: {(out.stdout + out.stderr).strip()[:200]}"
                )
            if needs_disable:
                out = run(["systemctl", "disable", unit], timeout=60)
                if out.returncode != 0:
                    errors.append(
                        f"systemctl disable {unit}: {(out.stdout + out.stderr).strip()[:200]}"
                    )
        result.rolled_back = True
        result.steps.append(Step("system", "rollback", "все изменения", not errors,
                                 "; ".join(errors)[:800] if errors else "откат выполнен"))
        if errors:
            result.messages.append("ОТКАТ С ОШИБКАМИ: " + "; ".join(errors))


class _TransactionError(Exception):
    """Внутренний сигнал о провале шага транзакции."""
