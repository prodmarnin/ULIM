"""TUI ULIM на curses: главное меню и экраны.

Запуск:
    ulim          (или ulim tui)

Все данные берутся из реального обнаружения; действия, меняющие систему,
выполняются только после подтверждения и с бэкапом (DeploymentEngine).
Оформление: цветовая тема в ui/widgets.py (256 цветов, если терминал умеет).
"""
from __future__ import annotations

import curses
import os
from pathlib import Path

from core import __version__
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
from ui.fleet_view import draw_fleet_menu
from ui.module_menu import draw_module_menu
from ui.topology_view import draw_topology
from ui.widgets import (
    attr,
    banner,
    draw_footer,
    draw_frame,
    init_theme,
    message,
    ask,
    pager,
    safe_addstr,
)

MENU_ITEMS = [
    ("▣", "Обзор системы"),
    ("◈", "Сетевая топология"),
    ("⇄", "Узлы стенда (SSH)"),
    ("⚙", "Управление компонентами"),
    ("⇩", "Установка компонентов"),
    ("✦", "Автоматическая настройка"),
    ("⚑", "Управление службами"),
    ("✓", "Проверка инфраструктуры"),
    ("≣", "Логи и диагностика"),
    ("☰", "Настройки системы"),
]


class App:
    def __init__(self, win):
        self.win = win
        self.dry_run = True
        self.project_root = Path(__file__).resolve().parent.parent
        self.inventory = Path(os.environ.get("ULIM_INVENTORY", self.project_root / "conf" / "inventory.conf"))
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
            height, width = draw_frame(self.win, title)
            top = 2
            if height >= 22:
                used = banner(self.win, 2, 4, width)
                if used:
                    top = 2 + used + 1
            for i, item in enumerate(items):
                y = top + i
                if y >= height - 3:
                    break
                if i == index:
                    safe_addstr(self.win, y, 4, f" ▸ {item} ", attr("sel", curses.A_BOLD))
                else:
                    safe_addstr(self.win, y, 4, f"   {item}")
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
            items = [f"{icon}  {title}" for icon, title in MENU_ITEMS]
            choice = self.choose(
                f"ULIM {__version__}   dry-run: {'да' if self.dry_run else 'НЕТ'}",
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
        elif choice == 2:
            draw_fleet_menu(
                self.win, self.modules.all(), self.dry_run,
                self.inventory, self.project_root,
            )
        elif choice in (3, 4, 5):
            self.modules_flow(MENU_ITEMS[choice][1])
        elif choice == 6:
            self.services_flow()
        elif choice == 7:
            self.validate_flow()
        elif choice == 8:
            self.logs_flow()
        elif choice == 9:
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
        result = None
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
        # При исключении внутри apply() result не определён: раньше это давало
        # UnboundLocalError, который прятал настоящую ошибку.
        if result is not None:
            draw_deployment_result(self.win, result)

    # -- службы --------------------------------------------------------
    def services_flow(self) -> None:
        modules = [m for m in self.modules.all() if m.service]
        index = 0
        while True:
            height, _width = draw_frame(self.win, "Управление службами")
            win = self.win
            safe_addstr(win, 1, 2,
                        f"{'ID':14} {'СЛУЖБА':22} {'СОСТОЯНИЕ':14} ПАКЕТ",
                        attr("accent", curses.A_BOLD))
            for i, module in enumerate(modules):
                status = module.status()
                y = 2 + i
                if y >= height - 3:
                    break
                if i == index:
                    safe_addstr(win, y, 2,
                                f"{module.id:14} {module.service:22} {status.service:14} "
                                f"{'да' if status.installed else 'нет'}",
                                attr("sel", curses.A_BOLD))
                    continue
                service_style = {"active": "ok", "failed": "err", "inactive": "warn"}.get(
                    status.service, "dim"
                )
                x = 2
                for text, style in [
                    (f"{module.id:14} ", "accent"),
                    (f"{module.service:22} ", ""),
                    (f"{status.service:14} ", service_style),
                    (("да" if status.installed else "нет"), "ok" if status.installed else "dim"),
                ]:
                    safe_addstr(win, y, x, text, attr(style))
                    x += len(text)
            draw_footer(win, "↑/↓ выбор  s старт  x стоп  r перезапуск  e автозапуск  q выход")
            win.refresh()
            key = win.getch()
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
                    f"systemctl {action} {module.service}\nкод: {out.returncode}\n"
                    f"{(out.stdout + out.stderr).strip()[:500]}",
                )

    # -- проверки ------------------------------------------------------
    def validate_flow(self) -> None:
        validator = ValidationEngine()
        lines: list = []
        for module in self.modules.all():
            status = module.status()
            if not status.installed and status.config_state == "absent":
                continue
            lines.append((f"▌ {module.id}", "accent"))
            checks = validator.module_health(module)
            if not checks:
                lines.append(("  нет проверок", "dim"))
            for check in checks:
                style = {"ok": "ok", "fail": "err", "skip": "warn"}[check.status]
                mark = {"ok": "ok  ", "fail": "FAIL", "skip": "skip"}[check.status]
                lines.append((f"  [{mark}] {check.name}  {check.detail}", style))
            lines.append("")
        pager(self.win, "Проверка инфраструктуры", lines or
              [("Нет установленных компонентов для проверки.", "dim")])

    # -- логи ----------------------------------------------------------
    def logs_flow(self) -> None:
        if self.log_file is None:
            message(self.win, "Лог не найден. Запустите ulim с правами или проверьте ULIM_LOG_DIR.")
            return
        lines = [(line, "err" if "ERROR" in line else ("warn" if "WARNING" in line else ""))
                 for line in tail_log(self.log_file, 500)]
        pager(self.win, f"Логи: {self.log_file}", lines)

    # -- настройки -----------------------------------------------------
    def settings_flow(self) -> None:
        while True:
            draw_frame(self.win, "Настройки системы")
            rows = [
                ("dry-run", "ВКЛ — изменения только показываются" if self.dry_run
                 else "ВЫКЛ — изменения применяются", "ok" if self.dry_run else "warn"),
                ("бэкапы", os.environ.get("ULIM_BACKUP_DIR", "/var/backups/ulim"), ""),
                ("состояние", os.environ.get("ULIM_STATE_FILE", "/var/lib/ulim/state.json"), ""),
                ("лог", str(self.log_file or "нет"), ""),
                ("root", "да" if is_root() else "нет (применение изменений недоступно)",
                 "ok" if is_root() else "warn"),
            ]
            for i, (key, value, style) in enumerate(rows):
                safe_addstr(self.win, 2 + i, 2, f"{key + ':':12}", attr("accent", curses.A_BOLD))
                safe_addstr(self.win, 2 + i, 14, value, attr(style))
            safe_addstr(self.win, 2 + len(rows) + 1, 2,
                        "d — переключить dry-run, q — выход", attr("dim"))
            self.win.refresh()
            key = self.win.getch()
            if key == ord("d"):
                self.dry_run = not self.dry_run
            elif key in (ord("q"), 27):
                return


def _main(win) -> int:
    init_theme()
    return App(win).run()


def run_app() -> int:
    return curses.wrapper(_main)
