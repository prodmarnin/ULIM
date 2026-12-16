"""Экран «Узлы стенда (SSH)»: список машин, обнаружение и удалённое применение.

Оформление то же, что у остальных экранов (цвета из ui/widgets.py).
Ничего не выполняется без выбора пользователя; применение на узле идёт
через deploy_module (копия проекта в /tmp узла + локальный apply с бэкапом).
"""
from __future__ import annotations

import curses
from pathlib import Path

from core.fleet import collect_remote, deploy_module, fleet_lines
from core.inventory import load_inventory
from ui.module_menu import draw_module_menu
from ui.widgets import (
    ask,
    attr,
    draw_footer,
    draw_frame,
    message,
    pager,
    progress_text,
    safe_addstr,
    suspended_curses,
    window_offset,
)


def _login_kind(node) -> str:
    if node.key:
        return "ключ"
    if node.password:
        return "пароль"
    return "ssh"


def draw_fleet_menu(
    win,
    modules: list,
    dry_run: bool,
    inventory_path: Path,
    project_root: Path,
) -> None:
    nodes = load_inventory(inventory_path)
    if not nodes:
        message(
            win,
            "Узлы не найдены.\n\n"
            f"Создайте {inventory_path}\n"
            "Пример: conf/inventory.example",
        )
        return
    index = 0
    while True:
        height, _width = draw_frame(win, f"Узлы стенда (SSH)  ·  {inventory_path}")
        safe_addstr(
            win, 1, 2,
            f"{'ИМЯ':14} {'АДРЕС':30} {'ПОЛЬЗОВАТЕЛЬ':12} ВХОД",
            attr("accent", curses.A_BOLD),
        )
        body = max(1, height - 4)
        offset = window_offset(index, body, len(nodes))
        for row in range(body):
            i = offset + row
            if i >= len(nodes):
                break
            node = nodes[i]
            y = 2 + row
            line = f"{node.name:14} {node.host:30} {node.user:12} {_login_kind(node)}"
            if i == index:
                safe_addstr(win, y, 2, f"▸ {line}", attr("sel", curses.A_BOLD))
            else:
                safe_addstr(win, y, 2, f"  {line}", attr("accent"))
        draw_footer(win, "↑/↓ выбор  s обнаружение всех  d применить модуль  q выход",
                    progress_text(offset, body, len(nodes)))
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_UP, ord("k")):
            index = max(0, index - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            index = min(len(nodes) - 1, index + 1)
        elif key in (ord("q"), 27):
            return
        elif key in (ord("s"), ord("S")):
            with suspended_curses():
                scans = [collect_remote(node) for node in nodes]
            win.refresh()
            pager(win, "Стенд: обнаружение", fleet_lines(scans))
        elif key in (ord("d"), ord("D")):
            node = nodes[index]
            selected = draw_module_menu(win, modules, f"Модуль для {node.name}")
            if not selected:
                continue
            if not dry_run and not ask(win, f"Применить {', '.join(selected)} на {node.name}?"):
                continue
            results = []
            for module_id in selected:
                with suspended_curses():
                    result = deploy_module(node, project_root, module_id, dry_run=dry_run)
                win.refresh()
                results.append((module_id, result))
                if result.returncode != 0:
                    break
            lines = [
                (f"deploy → {node.name}", "title"),
                "",
            ]
            for module_id, result in results:
                lines.append((f"{module_id}: код {result.returncode}",
                              "ok" if result.returncode == 0 else "err"))
                lines += [(line, "") for line in (result.stdout or "").splitlines()]
                lines += [(line, "err") for line in (result.stderr or "").splitlines()]
            if len(selected) > len(results):
                lines.append((f"не применены после ошибки: {', '.join(selected[len(results):])}", "warn"))
            pager(win, "Результат deploy", lines)
