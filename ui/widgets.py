"""Общие виджеты и цветовая тема curses для экранов ULIM.

Тема строится на цветовых парах curses:
  * 256 цветов, если терминал их поддерживает (Konsole, xterm-256color);
  * иначе базовые 8 цветов;
  * без поддержки цвета всё работает монохромно (attr() вернёт A_NORMAL).

Стиль: тёмный фон терминала, голубые рамки, синие заголовки, зелёный успех,
жёлтое внимание, красные ошибки. Эмодзи не используем: только узкие символы
(▸ ▌ ▣ ◈ ⚙ ✓ ✗ ⚠ •), чтобы не ломать сетку.
"""
from __future__ import annotations

import curses

# имя стиля → номер цветовой пары (заполняется в init_theme)
THEME: dict[str, int] = {}
_THEME_READY = False
_COLOR_256 = False
_NEXT_PAIR = 1


def _add(name: str, fg: int, bg: int = -1) -> None:
    """Зарегистрировать цветовую пару под именем стиля."""
    global _NEXT_PAIR
    try:
        curses.init_pair(_NEXT_PAIR, fg, bg)
    except curses.error:
        return
    THEME[name] = _NEXT_PAIR
    _NEXT_PAIR += 1


def init_theme() -> None:
    """Инициализировать цвета один раз за запуск curses."""
    global _THEME_READY, _COLOR_256
    if _THEME_READY:
        return
    _THEME_READY = True
    if not curses.has_colors():
        return
    try:
        curses.start_color()
        curses.use_default_colors()
    except curses.error:
        return
    _COLOR_256 = curses.COLORS >= 256
    if _COLOR_256:
        palette = {
            "title": 81,     # ярко-голубой
            "accent": 75,    # синий
            "ok": 114,       # зелёный
            "warn": 179,     # жёлтый
            "err": 203,      # красный
            "dim": 245,      # серый
            "border": 67,    # приглушённый синий
            "mark": 141,     # фиолетовый
            "sel": 24,       # фон выделения (тёмно-синий)
        }
        bg_sel = palette["sel"]
        _add("title", palette["title"])
        _add("accent", palette["accent"])
        _add("ok", palette["ok"])
        _add("warn", palette["warn"])
        _add("err", palette["err"])
        _add("dim", palette["dim"])
        _add("border", palette["border"])
        _add("mark", palette["mark"])
        _add("sel", 255, bg_sel)
        _add("sel_accent", palette["title"], bg_sel)
    else:
        _add("title", curses.COLOR_CYAN)
        _add("accent", curses.COLOR_BLUE)
        _add("ok", curses.COLOR_GREEN)
        _add("warn", curses.COLOR_YELLOW)
        _add("err", curses.COLOR_RED)
        _add("dim", curses.COLOR_WHITE)
        _add("border", curses.COLOR_CYAN)
        _add("mark", curses.COLOR_MAGENTA)
        _add("sel", curses.COLOR_BLACK, curses.COLOR_CYAN)
        _add("sel_accent", curses.COLOR_BLUE, curses.COLOR_CYAN)


def attr(style: str = "", extra: int = 0) -> int:
    """Атрибут curses для имени стиля (пустой стиль = обычный текст)."""
    pair = THEME.get(style, 0)
    base = curses.color_pair(pair) if pair else 0
    return base | extra


# ------------------------------------------------------------------ виджеты
Line = str | tuple[str, str]  # текст или (текст, стиль)


def _line_attr(line: Line) -> tuple[str, int]:
    if isinstance(line, tuple):
        return line[0], attr(line[1])
    return line, 0


def put_line(win, y: int, x: int, line: Line) -> None:
    """Вывести строку Line (текст или (текст, стиль))."""
    text, style = _line_attr(line)
    safe_addstr(win, y, x, text, style)


def safe_addstr(win, y: int, x: int, text: str, extra: int = 0) -> None:
    """addstr без падений на границах окна и на не-ASCII."""
    height, width = win.getmaxyx()
    if y < 0 or y >= height or x >= width:
        return
    limit = max(0, width - x - 1)
    if limit <= 0:
        return
    try:
        win.addnstr(y, x, text, limit, extra)
    except curses.error:
        pass


def draw_frame(win, title: str) -> tuple[int, int]:
    """Рамка с заголовком; возвращает размеры окна."""
    height, width = win.getmaxyx()
    win.erase()
    border_attr = attr("border")
    if border_attr:
        win.attron(border_attr)
    try:
        win.border()
    except curses.error:
        pass
    if border_attr:
        win.attroff(border_attr)
    safe_addstr(win, 0, 2, f" ▌ {title} ", attr("title", curses.A_BOLD))
    return height, width


def draw_footer(win, hint: str) -> None:
    height, _width = win.getmaxyx()
    safe_addstr(win, height - 2, 2, f" {hint}", attr("dim"))


def pager(win, title: str, lines: list[Line], hint: str = "↑/↓ прокрутка, q выход") -> None:
    """Постраничный просмотр списка строк (можно цветных)."""
    offset = 0
    while True:
        height, _width = draw_frame(win, title)
        body = height - 3
        for i in range(body):
            index = offset + i
            if index >= len(lines):
                break
            put_line(win, 1 + i, 2, lines[index])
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
    safe_addstr(win, height - 2, 2, f" {question} [y/N] ", attr("warn", curses.A_BOLD))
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
    border_attr = attr("border")
    if border_attr:
        win.attron(border_attr)
    try:
        win.border()
    except curses.error:
        pass
    if border_attr:
        win.attroff(border_attr)
    for i, line in enumerate(text.splitlines()[: height - 4]):
        style = attr("err") if line.startswith(("Ошибка", "ВНИМАНИЕ")) else 0
        safe_addstr(win, 2 + i, 2, line, style)
    if wait:
        safe_addstr(win, height - 2, 2, " любая клавиша…", attr("dim"))
        win.refresh()
        win.getch()


def banner(win, y: int, x: int, width: int) -> int:
    """ASCII-логотип ULIM; возвращает число занятых строк (0, если мало места)."""
    art = [
        r"██╗   ██╗██╗     ██╗███╗   ███╗",
        r"██║   ██║██║     ██║████╗ ████║",
        r"██║   ██║██║     ██║██╔████╔██║",
        r"╚██╗ ██╔╝██║     ██║██║╚██╔╝██║",
        r" ╚████╔╝ ███████╗██║██║ ╚═╝ ██║",
        r"  ╚═══╝  ╚══════╝╚═╝╚═╝     ╚═╝",
    ]
    if width < len(art[0]) + 4:
        return 0
    for i, line in enumerate(art):
        safe_addstr(win, y + i, x, line, attr("accent", curses.A_BOLD))
    return len(art)
