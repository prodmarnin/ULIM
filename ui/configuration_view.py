"""Экран «Автоматическая настройка»: план, diff и подтверждение."""
from __future__ import annotations

import curses

from core.configuration_engine import ChangeSet
from core.deployment_engine import DeploymentResult
from ui.widgets import draw_footer, draw_frame, pager, safe_addstr


def configure_lines(changesets: list[ChangeSet]) -> list[str]:
    lines: list[str] = []
    for cs in changesets:
        lines.append(cs.summary())
        for change in cs.files:
            diff = change.diff()
            if diff:
                lines.extend(diff.rstrip().splitlines())
        for conflict in cs.plan.conflicts:
            lines.append(f"  ! [{conflict.severity}] {conflict.message}")
        lines.append("")
    return lines


def draw_configure(win, changesets: list[ChangeSet], dry_run: bool) -> bool:
    """Показать план; True = пользователь подтвердил применение."""
    lines = configure_lines(changesets)
    offset = 0
    title = "Автоматическая настройка" + (" (DRY-RUN: ничего не изменится)" if dry_run else "")
    while True:
        height, _width = draw_frame(win, title)
        body = height - 3
        for i in range(body):
            index = offset + i
            safe_addstr(win, 1 + i, 2, lines[index] if index < len(lines) else "")
        draw_footer(win, "↑/↓ прокрутка   y применить   n отмена")
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_DOWN, ord("j")):
            offset = min(max(0, len(lines) - body), offset + 1)
        elif key in (curses.KEY_UP, ord("k")):
            offset = max(0, offset - 1)
        elif key == curses.KEY_NPAGE:
            offset = min(max(0, len(lines) - body), offset + body)
        elif key == curses.KEY_PPAGE:
            offset = max(0, offset - body)
        elif key in (ord("y"), ord("Y"), ord("д"), ord("Д")):
            return True
        elif key in (ord("n"), ord("N"), ord("q"), 27):
            return False


def deployment_lines(result: DeploymentResult) -> list[str]:
    lines = []
    for step in result.steps:
        mark = "ok  " if step.ok else "FAIL"
        lines.append(f"[{mark}] {step.module_id:12} {step.action:9} {step.target}  {step.detail[:120]}")
    lines += result.messages
    if result.rolled_back:
        lines.append("ВНИМАНИЕ: изменения откачены (см. шаг rollback).")
    if result.backup_dir:
        lines.append(f"Бэкап: {result.backup_dir}")
    lines.append("")
    lines.append("Итог: " + ("OK" if result.ok else "FAIL"))
    return lines


def draw_deployment_result(win, result: DeploymentResult) -> None:
    pager(win, "Результат применения", deployment_lines(result), "↑/↓ прокрутка, q выход")
