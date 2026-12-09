"""Общие виджеты curses для экранов ULIM."""
from __future__ import annotations

import curses


def safe_addstr(win, y: int, x: int, text: str, attr: int = 0) -> None:
    """addstr без падений на границах окна и на не-ASCII."""
    height, width = win.getmaxyx()
    if y < 0 or y >= height or x >= width:
        return
    limit = max(0, width - x - 1)
    if limit <= 0:
        return
    try:
        win.addnstr(y, x, text, limit, attr)
    except curses.error:
        pass


def draw_frame(win, title: str) -> tuple[int, int]:
    height, width = win.getmaxyx()
    win.erase()
    try:
        win.border()
    except curses.error:
        pass
    safe_addstr(win, 0, 2, f" {title} ", curses.A_BOLD)
    return height, width


def draw_footer(win, hint: str) -> None:
    height, width = win.getmaxyx()
    safe_addstr(win, height - 2, 2, hint, curses.A_DIM)


def pager(win, title: str, lines: list[str], hint: str = "↑/↓ прокрутка, q выход") -> None:
    """Постраничный просмотр списка строк."""
    offset = 0
    while True:
        height, _width = draw_frame(win, title)
        body = height - 3
        for i in range(body):
            index = offset + i
            safe_addstr(win, 1 + i, 2, lines[index] if index < len(lines) else "")
        draw_footer(win, hint)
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
        elif key in (ord("q"), 27):
            return


def ask(win, question: str) -> bool:
    """Да/нет в нижней строке экрана."""
    height, _width = win.getmaxyx()
    safe_addstr(win, height - 2, 2, f"{question} [y/N] ", curses.A_BOLD)
    win.refresh()
    while True:
        key = win.getch()
        if key in (ord("y"), ord("Y"), ord("д"), ord("Д")):
            return True
        if key in (27, ord("n"), ord("N"), 10, 13, curses.KEY_ENTER):
            return False


def message(win, text: str, wait: bool = True) -> None:
    """Сообщение в рамке; при wait=True ждёт любую клавишу."""
    height, _width = win.getmaxyx()
    win.erase()
    try:
        win.border()
    except curses.error:
        pass
    for i, line in enumerate(text.splitlines()[: height - 4]):
        safe_addstr(win, 2 + i, 2, line)
    if wait:
        safe_addstr(win, height - 2, 2, "любая клавиша…", curses.A_DIM)
        win.refresh()
        win.getch()
