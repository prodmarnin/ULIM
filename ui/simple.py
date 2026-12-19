"""Линейный интерфейс ULIM без curses.

Используется, когда модуль curses недоступен (на ALT он в отдельном пакете)
или терминал не поддерживает полноэкранный режим. Ничего не докачивает:
только стандартная библиотека. Действия те же, что в TUI: обзор, топология,
заданная сеть, модули, план, применение, проверка.
"""
from __future__ import annotations

MENU = """
ULIM {version} - текстовый интерфейс (без curses)
 1. Обзор системы
 2. Сетевая топология
 3. Задать сеть
 4. Модули и состояние
 5. План модуля
 6. Применить модуль
 7. Проверка инфраструктуры
 8. Веб-версия (открыть в браузере)
 0. Выход
"""


def _ask(prompt: str) -> str:
    """Строка ввода; EOF (конец потока) считается выходом."""
    try:
        return input(prompt).strip()
    except EOFError:
        return "0"


def _overview(snapshot) -> None:
    system = snapshot.system
    print(f"\nХост: {system.hostname}\nОС: {system.label} ({system.arch}), ядро {system.kernel}")
    for iface in sorted(snapshot.interfaces.values(), key=lambda item: item.name):
        v4 = ", ".join(a.cidr for a in iface.ipv4() if a.scope == "global")
        if v4:
            print(f"  {iface.name:12} {iface.state:6} {v4}")
    gateways = snapshot.gateways()
    if gateways:
        print(f"Шлюз: {gateways[0]}")


def _topology(topology) -> None:
    print(f"\nОбъектов: {len(topology.nodes)}, конфликтов: {len(topology.conflicts)}")
    for conflict in topology.conflicts[:10]:
        print(f"  [{getattr(conflict, 'severity', '?')}] {conflict.message}")


def _network(project_root) -> None:
    from core.network_override import (
        load_overrides, normalize_cidr, override_path, save_overrides,
    )

    path = override_path(project_root)
    overrides = load_overrides(path)
    print("\nЗаданная сеть (" + str(path) + "):")
    for iface, cidr in sorted(overrides.items()):
        print(f"  {iface:12} {cidr}")
    if not overrides:
        print("  (не задана: используется обнаруженная)")
    text = _ask("Интерфейс=адрес/маска (Enter - оставить, '-' - сбросить всё): ")
    if text == "-":
        save_overrides(path, {})
        print("Сброшено.")
    elif "=" in text:
        iface, _, cidr = text.partition("=")
        try:
            overrides[iface.strip()] = normalize_cidr(cidr)
        except ValueError as exc:
            print(exc)
            return
        save_overrides(path, overrides)
        print("Сохранено.")


def _modules(modules) -> None:
    print(f"\n{'ID':16} {'СЛУЖБА':22} {'СОСТОЯНИЕ':14} УСТАНОВЛЕН")
    for module in modules.all():
        status = module.status()
        print(f"{module.id:16} {module.service or '-':22} {status.service:14} "
              f"{'да' if status.installed else 'нет'}")


def _build(module_id):
    from core.configuration_engine import ConfigurationEngine
    from core.context import load_context

    _snapshot, _topology, modules, view = load_context()
    if modules.get(module_id) is None:
        print(f"модуль {module_id!r} не найден")
        return None
    return ConfigurationEngine(modules, view).build([module_id])


def _plan(module_id) -> None:
    changesets = _build(module_id)
    if changesets is None:
        return
    for cs in changesets:
        print(f"\n{cs.plan.title}")
        for note in cs.plan.notes:
            print(f"  • {note}")
        for warning in cs.plan.warnings:
            print(f"  ! {warning}")
        for conflict in cs.plan.conflicts:
            print(f"  [{getattr(conflict, 'severity', '?')}] {conflict.message}")
        for change in cs.files:
            print(f"  файл: {change.path}")
        for command in cs.commands:
            print(f"  команда: {command.description}")


def _apply(module_id) -> None:
    from core.backup import BackupManager
    from core.deployment_engine import DeploymentEngine
    from core.state import StateStore
    from core.system import is_root
    from core.validation_engine import ValidationEngine

    changesets = _build(module_id)
    if changesets is None:
        return
    if not is_root():
        print("нужен root: sudo ./bin/ulim")
        return
    if _ask(f"Применить {module_id}? [y/N] ").lower() not in ("y", "д", "yes"):
        print("Отменено.")
        return
    engine = DeploymentEngine(BackupManager(), ValidationEngine(), StateStore().load(), dry_run=False)
    result = engine.apply(changesets, confirm=lambda _text: True)
    print(f"\nИтог: {'OK' if result.ok else 'FAIL'}"
          + (" (откат выполнен)" if result.rolled_back else ""))
    for step in result.steps:
        if not step.ok:
            print(f"  FAIL {step.action} {step.target}: {step.detail}")


def _health() -> None:
    from core.context import load_context
    from core.validation_engine import ValidationEngine

    _snapshot, _topology, modules, _view = load_context()
    validator = ValidationEngine()
    for module in modules.all():
        if not module.status().installed:
            continue
        results = validator.module_health(module)
        failed = [r for r in results if r.ok is False]
        print(f"{module.id:16} {'OK' if not failed else 'FAIL ' + failed[0].name}")


_WEB_SERVER = None


def _web() -> None:
    """Поднять веб-панель (один раз) и открыть её в браузере."""
    global _WEB_SERVER
    import webbrowser

    from web.server import PASSWORD_FILE, load_password, start_background

    if _WEB_SERVER is None:
        try:
            _WEB_SERVER = start_background("127.0.0.1", 9090)
        except OSError as exc:
            print(f"Не удалось запустить веб-версию: {exc}")
            return
    url = "http://127.0.0.1:9090/"
    print(f"Веб-версия: {url} (admin, пароль: {load_password()}; файл: {PASSWORD_FILE})")
    if not webbrowser.open(url):
        print("Браузер открыть не удалось: откройте адрес вручную.")


def run_simple(project_root=None) -> int:
    from core import __version__
    from core.context import load_context

    root = project_root
    while True:
        print(MENU.format(version=__version__))
        choice = _ask("> ")
        if choice in ("", "0", "q", "в"):
            return 0
        snapshot, topology, modules, _view = load_context()
        if choice == "1":
            _overview(snapshot)
        elif choice == "2":
            _topology(topology)
        elif choice == "3":
            _network(root)
        elif choice == "4":
            _modules(modules)
        elif choice in ("5", "6"):
            module_id = _ask("ID модуля: ")
            if module_id:
                (_plan if choice == "5" else _apply)(module_id)
        elif choice == "7":
            _health()
        elif choice == "8":
            _web()
        else:
            print("Нет такого пункта.")
