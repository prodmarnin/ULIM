"""Экран «Управление компонентами»: список модулей с многоселектом."""
from __future__ import annotations

import curses

from ui.widgets import draw_footer, draw_frame, safe_addstr

HEADER = (
    f"{'':2} {'ID':15} {'НАЗВАНИЕ':30} {'ПАКЕТ':4} {'СЛУЖБА':12} {'ВЕРСИЯ':10} КОНФИГ"
)


def module_row(module) -> str:
    status = module.status()
    return (
        f"{module.id:15} {module.title[:29]:30} "
        f"{('да' if status.installed else 'нет'):4} {status.service:12} "
        f"{(status.version or '-')[:9]:10} {status.config_state}"
    )


def draw_module_menu(win, modules: list, title: str = "Управление компонентами") -> list[str] | None:
    """Выбрать модули: Space отметить, Enter подтвердить, q отмена."""
    if not modules:
        return None
    index = 0
    marked: set[str] = set()
    while True:
        height, width = draw_frame(win, title)
        safe_addstr(win, 1, 2, HEADER, curses.A_BOLD)
        body = height - 4
        offset = max(0, index - body + 1) if index >= body else 0
        for row in range(body):
            i = offset + row
            if i >= len(modules):
                break
            module = modules[i]
            mark = "[x]" if module.id in marked else "[ ]"
            attr = curses.A_REVERSE if i == index else 0
            safe_addstr(win, 2 + row, 2, f"{mark} {module_row(module)}", attr)
        safe_addstr(
            win, height - 3, 2,
            f"Отмечено: {len(marked)} из {len(modules)}",
            curses.A_DIM,
        )
        draw_footer(
            win,
            "↑/↓ выбор  Space отметить  a все  n ненастроенные  Enter продолжить  q отмена",
        )
        win.refresh()
        key = win.getch()
        if key in (curses.KEY_UP, ord("k")):
            index = max(0, index - 1)
        elif key in (curses.KEY_DOWN, ord("j")):
            index = min(len(modules) - 1, index + 1)
        elif key == curses.KEY_NPAGE:
            index = min(len(modules) - 1, index + 10)
        elif key == curses.KEY_PPAGE:
            index = max(0, index - 10)
        elif key == ord(" "):
            module_id = modules[index].id
            marked.symmetric_difference_update({module_id})
        elif key in (ord("a"), ord("A")):
            marked = {m.id for m in modules}
        elif key in (ord("n"), ord("N")):
            marked = {m.id for m in modules if not m.status().installed}
        elif key in (10, 13, curses.KEY_ENTER):
            if marked:
                return [m.id for m in modules if m.id in marked]
            return [modules[index].id]
        elif key in (ord("q"), 27):
            return None
