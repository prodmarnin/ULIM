"""TUI ULIM на curses: главное меню и экраны.

Запуск:
    ulim          (или ulim tui)

Все данные берутся из реального обнаружения; действия, меняющие систему,
выполняются только после подтверждения и с бэкапом (DeploymentEngine).
"""
from __future__ import annotations

import curses
import os
from pathlib import Path

from core.backup import BackupManager
from core.configuration_engine import ConfigurationEngine
from core.context import load_context
from core.deployment_engine import DeploymentEngine
from core.logger import tail_log
from core.state import StateStore
from core.system import is_root, run
from core.validation_engine import ValidationEngine
from ui.configuration_view import draw_configure, draw_deployment_result
from ui.dashboard import draw_dashboard
from ui.module_menu import draw_module_menu
from ui.topology_view import draw_topology
from ui.widgets import ask, draw_footer, draw_frame, message, pager, safe_addstr

MENU_ITEMS = [
    "Обзор системы",
    "Сетевая топология",
    "Управление компонентами",
    "Установка компонентов",
    "Автоматическая настройка",
    "Управление службами",
    "Проверка инфраструктуры",
    "Логи и диагностика",
    "Настройки системы",
]


class App:
    def __init__(self, win):
        self.win = win
        self.dry_run = True
        self.log_file = self._find_log()
        self.refresh()

    # -- контекст -----------------------------------------------------
    def refresh(self) -> None:
        self.snapshot, self.topology, self.modules, self.view = load_context()

    @staticmethod
    def _find_log() -> Path | None:
        directory = Path(os.environ.get("ULIM_LOG_DIR", "/var/log/ulim"))
        files = sorted(directory.glob("*.log")) if directory.is_dir() else []
        return files[-1] if files else None

    # -- общие элементы ----------------------------------------------
    def choose(self, title: str, items: list[str], hint: str = "↑/↓ Enter q выход") -> int:
        index = 0
        while True:
            draw_frame(self.win, title)
            for i, item in enumerate(items):
                attr = curses.A_REVERSE if i == index else 0
                safe_addstr(self.win, 2 + i, 4, item, attr)
            draw_footer(self.win, hint)
            self.win.refresh()
            key = self.win.getch()
            if key in (curses.KEY_UP, ord("k")):
                index = max(0, index - 1)
            elif key in (curses.KEY_DOWN, ord("j")):
                index = min(len(items) - 1, index + 1)
            elif key in (10, 13, curses.KEY_ENTER):
                return index
            elif key in (ord("q"), 27):
                return -1

    # -- главный цикл ------------------------------------------------
    def run(self) -> int:
        while True:
            items = [f"{i + 1}. {title}" for i, title in enumerate(MENU_ITEMS)]
            choice = self.choose(
                f"ULIM — Universal Linux Infrastructure Manager   (dry-run: {'да' if self.dry_run else 'НЕТ'})",
                items,
                "↑/↓ Enter выбор   q выход",
            )
            if choice < 0:
                return 0
            try:
                self.dispatch(choice)
            except Exception as exc:  # TUI не должен падать от ошибки экрана
                message(self.win, f"Ошибка: {type(exc).__name__}: {exc}")
            self.refresh()

    def dispatch(self, choice: int) -> None:
        if choice == 0:
            draw_dashboard(self.win, self.snapshot, self.topology, self.modules.all())
        elif choice == 1:
            draw_topology(self.win, self.topology)
        elif choice in (2, 3, 4):
            self.modules_flow(MENU_ITEMS[choice])
        elif choice == 5:
            self.services_flow()
        elif choice == 6:
            self.validate_flow()
        elif choice == 7:
            self.logs_flow()
        elif choice == 8:
            self.settings_flow()

    # -- компоненты ---------------------------------------------------
    def modules_flow(self, title: str) -> None:
        selected = draw_module_menu(self.win, self.modules.all(), title)
        if not selected:
            return
        engine = ConfigurationEngine(self.modules, self.view)
        changesets = engine.build(selected)
        if not draw_configure(self.win, changesets, self.dry_run):
            return
        blockers = [
            f"{cs.module_id}: {c.message}"
            for cs in changesets for c in cs.plan.conflicts if c.severity == "critical"
        ]
        if blockers:
            message(self.win, "Критические конфликты, применение отменено:\n\n" + "\n".join(blockers))
            return
        self.apply_changesets(changesets)

    def apply_changesets(self, changesets) -> None:
        curses.def_prog_mode()
        curses.endwin()
        try:
            engine = DeploymentEngine(
                BackupManager(),
                ValidationEngine(),
                StateStore().load(),
                dry_run=self.dry_run,
            )
            result = engine.apply(changesets, confirm=lambda text: True)
        finally:
            curses.reset_prog_mode()
            self.win.refresh()
        draw_deployment_result(self.win, result)

    # -- службы --------------------------------------------------------
    def services_flow(self) -> None:
        modules = [m for m in self.modules.all() if m.service]
        index = 0
        while True:
            height, _width = draw_frame(self.win, "Управление службами")
            for i, module in enumerate(modules):
                status = module.status()
                attr = curses.A_REVERSE if i == index else 0
                safe_addstr(
                    self.win, 2 + i, 2,
                    f"{module.id:14} {module.service:22} {status.service:14} installed={'да' if status.installed else 'нет'}",
                    attr,
                )
            draw_footer(self.win, "↑/↓ выбор  s старт  x стоп  r перезапуск  e автозапуск  q выход")
            self.win.refresh()
            key = self.win.getch()
            if key in (curses.KEY_UP, ord("k")):
                index = max(0, index - 1)
                continue
            if key in (curses.KEY_DOWN, ord("j")):
                index = min(len(modules) - 1, index + 1)
                continue
            if key in (ord("q"), 27):
                return
            actions = {ord("s"): "start", ord("x"): "stop", ord("r"): "restart", ord("e"): "enable"}
            if key in actions and modules:
                module = modules[index]
                action = actions[key]
                if not is_root():
                    message(self.win, "Для управления службами нужен root: запустите ulim через sudo")
                    continue
                if not ask(self.win, f"systemctl {action} {module.service}?"):
                    continue
                curses.def_prog_mode()
                curses.endwin()
                out = run(["systemctl", action, module.service], timeout=120)
                curses.reset_prog_mode()
                self.win.refresh()
                message(
                    self.win,
                    f"systemctl {action} {module.service}\nкод: {out.returncode}\n{(out.stdout + out.stderr).strip()[:500]}",
                )

    # -- проверки ------------------------------------------------------
    def validate_flow(self) -> None:
        validator = ValidationEngine()
        lines = []
        for module in self.modules.all():
            status = module.status()
            if not status.installed and status.config_state == "absent":
                continue
            lines.append(f"== {module.id} ==")
            checks = validator.module_health(module)
            if not checks:
                lines.append("  нет проверок")
            for check in checks:
                mark = {"ok": "ok  ", "fail": "FAIL", "skip": "skip"}[check.status]
                lines.append(f"  [{mark}] {check.name}  {check.detail}")
            lines.append("")
        pager(self.win, "Проверка инфраструктуры", lines or ["Нет установленных компонентов для проверки."])

    # -- логи ----------------------------------------------------------
    def logs_flow(self) -> None:
        if self.log_file is None:
            message(self.win, "Лог не найден. Запустите ulim с правами или проверьте ULIM_LOG_DIR.")
            return
        pager(self.win, f"Логи: {self.log_file}", tail_log(self.log_file, 500))

    # -- настройки -----------------------------------------------------
    def settings_flow(self) -> None:
        while True:
            draw_frame(self.win, "Настройки системы")
            lines = [
                f"dry-run: {'ВКЛ — изменения только показываются' if self.dry_run else 'ВЫКЛ — изменения применяются'}",
                f"бэкапы:  {os.environ.get('ULIM_BACKUP_DIR', '/var/backups/ulim')}",
                f"состояние: {os.environ.get('ULIM_STATE_FILE', '/var/lib/ulim/state.json')}",
                f"лог:     {self.log_file or 'нет'}",
                f"root:    {'да' if is_root() else 'нет (применение изменений недоступно)'}",
                "",
                "d — переключить dry-run, q — выход",
            ]
            for i, line in enumerate(lines):
                safe_addstr(self.win, 2 + i, 2, line)
            self.win.refresh()
            key = self.win.getch()
            if key == ord("d"):
                self.dry_run = not self.dry_run
            elif key in (ord("q"), 27):
                return


def run_app() -> int:
    return curses.wrapper(lambda win: App(win).run())
