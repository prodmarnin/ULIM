"""Командная строка ULIM.

Режимы:
    ulim                      полноэкранный TUI (curses)
    ulim discover [--json]    обнаруженное окружение
    ulim network-scan        активное обнаружение узлов сети
    ulim topology [--json]    модель топологии и конфликты
    ulim modules              модули и их состояние
    ulim plan ID [ID...]      план изменений без применения
    ulim apply ID [ID...]     применение (спрашивает подтверждение)
    ulim verify ID            проверка работоспособности после настройки
    ulim services             службы модулей
    ulim logs [-n N]          последний лог
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from core import __version__
from core.backup import BackupManager
from core.configuration_engine import ChangeSet, ConfigurationEngine, prepare_changeset
from core.context import load_context
from core.dependency_manager import DependencyError
from core.deployment_engine import DeploymentEngine
from core.fleet import collect_remote, deploy_module, fleet_issues, fleet_lines, shared_subnets
from core.host_discovery import discover_network
from core.inventory import load_inventory
from core.logger import DEFAULT_LOG_DIR, setup_logging, tail_log
from core.module_manager import ModuleManager
from core.network_discovery import Snapshot
from core.remote import RemoteHost
from core.state import StateStore
from core.system import is_root
from core.topology import Conflict, Topology
from core.validation_engine import ValidationEngine


# ------------------------------------------------------------------ вывод
def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидается целое число") from exc
    if not 1 <= parsed <= 262144:
        raise argparse.ArgumentTypeError("значение должно быть от 1 до 262144")
    return parsed


def _positive_timeout(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ожидается число секунд") from exc
    if not math.isfinite(parsed) or not 0 < parsed <= 3600:
        raise argparse.ArgumentTypeError("таймаут должен быть от 0 до 3600 секунд")
    return parsed


def _print_snapshot(snapshot: Snapshot) -> None:
    system = snapshot.system
    print(f"Система:      {system.label} ({system.arch}, ядро {system.kernel})")
    print(f"Семейство:    {system.distro_family or 'неизвестно'}")
    print(f"Хост:         {system.hostname}")
    print(f"Пакеты:       {system.package_manager or 'неизвестно'}")
    print(f"Снято:        {snapshot.captured_at}")
    print()
    print("Интерфейсы:")
    for iface in snapshot.interfaces.values():
        state = f"{iface.kind}, {iface.state}"
        if iface.speed:
            state += f", {iface.speed}"
        print(f"  {iface.name:16} {state}")
        if iface.mac:
            print(f"  {'':16} MAC {iface.mac}")
        for ip in iface.ips:
            extra = []
            if ip.dynamic:
                extra.append("DHCP/SLAAC")
            if ip.scope != "global":
                extra.append(ip.scope)
            suffix = f"  [{', '.join(extra)}]" if extra else ""
            print(f"  {'':16} {ip.cidr}{suffix}")
        if iface.master:
            print(f"  {'':16} master: {iface.master}")
    print()
    print(f"Шлюзы:        {', '.join(snapshot.gateways()) or 'нет'}")
    print(f"DNS:          {', '.join(snapshot.dns_servers) or 'нет'} ({snapshot.dns_source})")
    print("Маршруты:")
    for route in snapshot.default_routes():
        print(f"  default via {route.gateway} dev {route.dev} ({route.protocol or '?'})")
    print("Слушающие порты:")
    for listener in snapshot.listeners:
        proc = f" {listener.process}" if listener.process else ""
        print(f"  {listener.proto}/{listener.port:<6} {listener.address}{proc}")
    if snapshot.warnings:
        print()
        for warning in snapshot.warnings:
            print(f"! {warning}")


def _print_topology(topology: Topology) -> None:
    print(f"Топология на {topology.generated_at}, отпечаток {topology.fingerprint[:16]}…")
    print()
    kinds = [
        ("interface", "Интерфейсы"),
        ("address", "Адреса"),
        ("subnet", "Подсети"),
        ("gateway", "Шлюзы"),
        ("route", "Маршруты"),
        ("dns", "DNS"),
        ("vlan", "VLAN"),
        ("bridge", "Мосты"),
        ("vpn", "VPN"),
        ("service", "Службы"),
        ("listener", "Слушатели"),
    ]
    for kind, title in kinds:
        nodes = topology.by_kind(kind)
        if not nodes:
            continue
        print(f"{title}:")
        for node in nodes:
            mark = "?" if node.confidence == "assumed" else " "
            print(f" {mark} {node.label}  [{node.source}]")
        print()
    if topology.conflicts:
        print("Конфликты и риски:")
        for conflict in topology.conflicts:
            print(f"  [{conflict.severity}] {conflict.kind}: {conflict.message}")
    else:
        print("Конфликтов не обнаружено.")


def _print_changeset(cs: ChangeSet, show_diff: bool = True) -> None:
    print(cs.summary())
    if show_diff and cs.files:
        for change in cs.files:
            diff = change.diff()
            if diff:
                print()
                print(diff.rstrip())


SECRET_SETTING_MARKS = ("password", "passwd", "secret", "private", "token", "accounts")


def _is_secret_setting(key: str) -> bool:
    low = str(key).lower()
    return any(mark in low for mark in SECRET_SETTING_MARKS)


def _redacted_settings(settings: dict) -> dict:
    """Настройки плана без секретов.

    `ulim plan --json` печатает plan.settings целиком, поэтому пароль
    samba-dc:admin_password и users:accounts с паролями уходили в вывод
    и в логи терминала.
    """
    result: dict = {}
    for key, value in settings.items():
        if _is_secret_setting(key):
            result[key] = "***" if value else ""
        else:
            result[key] = value
    return result


def _changeset_json(cs: ChangeSet) -> dict:
    return {
        "module": cs.module_id,
        "title": cs.module.title,
        "settings": _redacted_settings(cs.plan.settings),
        "notes": cs.plan.notes,
        "warnings": cs.plan.warnings,
        "assumptions": cs.plan.assumptions,
        "conflicts": [c.to_dict() for c in cs.plan.conflicts],
        "files": [{"path": f.path, "mode": oct(f.mode), "reason": f.reason} for f in cs.files],
        "commands": [c.description for c in cs.commands],
        "service": cs.module.service,
        "topology_fingerprint": cs.plan.topology_fingerprint,
    }


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INVENTORY = PROJECT_ROOT / "conf" / "inventory.conf"


def _get_module(modules: ModuleManager, module_id: str):
    module = modules.get(module_id)
    if module is None:
        raise SystemExit(f"модуль {module_id!r} не найден (см. ulim modules)")
    return module


def _coerce(value: str, key: str = ""):
    # Секретные и многосоставные значения (пароли, accounts) не трогаем:
    # иначе пароль "true" превращался в "True", а "00123" — в 123.
    if _is_secret_setting(key):
        return value
    low = value.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    # Целые без ведущих нулей (uid/port/stratum); "00123" оставляем строкой.
    if value.isascii() and value.isdigit() and (value == "0" or not value.startswith("0")):
        return int(value)
    return value


def _parse_set_pairs(module_ids: list[str], pairs: list[str] | None) -> dict[str, dict]:
    """Разобрать --set module:key=value в {module_id: {key: значение}}."""
    overrides: dict[str, dict] = {}
    for pair in pairs or []:
        module_id, _, kv = pair.partition(":")
        key, _, value = kv.partition("=")
        if not module_id or not key:
            raise SystemExit(f"неверный --set: {pair} (нужно module:key=value)")
        if module_id not in module_ids:
            raise SystemExit(f"--set: модуль {module_id!r} не выбран")
        overrides.setdefault(module_id, {})[key] = _coerce(value, key)
    return overrides


def _apply_settings_plain(changesets: list[ChangeSet], overrides: dict[str, dict]) -> None:
    """Точечная правка планов без доступа к движку (совместимый путь)."""
    for cs in changesets:
        module_overrides = overrides.get(cs.module_id)
        if not module_overrides:
            continue
        cs.plan.settings.update(module_overrides)
        cs.files = cs.module.reconfigure(cs.plan)
        # reconfigure у части модулей не обновляет plan.files, а
        # prepare_apply отдаёт именно plan.files: синхронизируем здесь.
        cs.plan.files = cs.files
        cs.commands = cs.plan.commands


# Ключи настроек с портом и протокол по умолчанию. Используются для
# пересчёта planned_ports и проверки --set-портов после анализа.
_PORT_SETTING_PROTO = (
    ("port", "tcp"),
    ("frontend_port", "tcp"),
    ("listen_port", "udp"),
)


def _int_port(value) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if 1 <= port <= 65535:
        return port
    return None


def _sync_planned_ports_setting(plan, old_settings: dict, module_overrides: dict) -> None:
    """Обновить plan.settings['planned_ports'] после --set порта.

    analyze() заполняет planned_ports для исходного порта (haproxy, sshd);
    после --set значение в настройках меняется, и старый порт не должен
    оставаться в плане и в правилах firewall-модулей.
    """
    planned = plan.settings.get("planned_ports")
    if not isinstance(planned, list):
        return
    replacements = {}
    for key, _proto in _PORT_SETTING_PROTO:
        if key in module_overrides:
            replacements[old_settings.get(key)] = module_overrides[key]
    if not replacements:
        return
    updated = []
    for item in planned:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            proto, port = item
            if port in replacements:
                port = replacements[port]
            updated.append([proto, port])
        else:
            updated.append(item)
    plan.settings["planned_ports"] = updated


def _effective_ports(cs: ChangeSet) -> set[tuple[str, int]]:
    """Порты модуля с учётом настроек плана (включая изменённые --set)."""
    from core.configuration_engine import effective_ports

    return effective_ports(cs.module, cs.plan)


def _validate_overridden_ports(
    cs: ChangeSet,
    changesets: list[ChangeSet],
    view,
    module_overrides: dict,
) -> None:
    """Проверить порты, изменённые через --set, на занятость и пересечения.

    analyze() проверяет только выбранные им значения, поэтому --set
    haproxy:frontend_port=... или nginx:port=... иначе обходил проверку
    занятости и межмодульные конфликты.
    """
    if not module_overrides:
        return
    module = cs.module
    own_names = {module.id.lower()}
    service = (module.service or "").split("@")[0].lower()
    if service:
        own_names.add(service)
    for key, proto in _PORT_SETTING_PROTO:
        if key not in module_overrides:
            continue
        port = _int_port(module_overrides[key])
        if port is None:
            continue
        known = " ".join(getattr(c, "message", "") for c in cs.plan.conflicts)
        import re
        token_re = re.compile(rf"(?<![A-Za-z0-9]){re.escape(proto)}/{int(port)}(?![0-9])")
        if token_re.search(known):
            continue
        owner = view.port_owner(port, proto)
        if owner:
            low_owner = str(owner).lower()
            own = any(name and name in low_owner for name in own_names)
            if not own:
                cs.plan.conflicts.append(Conflict(
                    kind="port-conflict",
                    severity="critical",
                    message=f"{proto}/{port} занят ({owner}): конфликт с --set {key}",
                    nodes=[module.id],
                ))
                continue
        for other in changesets:
            if other.module_id == cs.module_id:
                continue
            if (proto, port) in _effective_ports(other):
                cs.plan.conflicts.append(Conflict(
                    kind="port-conflict",
                    severity="critical",
                    message=(
                        f"Порт {proto}/{port} нужен и {other.module_id}, и {cs.module_id}: "
                        "выберите один из модулей"
                    ),
                    nodes=[other.module_id, cs.module_id],
                ))
                break


def _rebuild_changesets(
    engine, changesets: list[ChangeSet], overrides: dict[str, dict],
) -> list[ChangeSet]:
    """Заново построить план с учётом --set.

    Повторяет порядок ConfigurationEngine.build (analyze → render →
    planned_ports → второй проход consumes_planned_ports → межмодульные
    конфликты), но после analyze применяет --set и вызывает reconfigure:
    так пересчитываются производные настройки, конфликты и предупреждения.
    """
    view = engine.view
    ordered = [cs.module_id for cs in changesets]
    modules = {cs.module_id: cs.module for cs in changesets}
    planned_ports: dict[tuple[str, int], str] = {}

    def plan_module(module_id: str) -> ChangeSet:
        module = modules[module_id]
        view.planned_ports = dict(planned_ports)
        plan = module.analyze(view)
        plan.topology_fingerprint = view.topology.fingerprint
        module_overrides = overrides.get(module_id)
        if module_overrides:
            old_settings = dict(plan.settings)
            plan.settings.update(module_overrides)
            _sync_planned_ports_setting(plan, old_settings, module_overrides)
            files = module.reconfigure(plan)
            plan.files = files
        else:
            files = module.render(plan)
            plan.files = files
        plan.packages = module.packages_for()
        from core.configuration_engine import effective_ports

        for proto, port in effective_ports(module, plan):
            planned_ports[(proto, port)] = module_id
        cs = ChangeSet(module=module, plan=plan, files=files, commands=plan.commands)
        return cs

    built = {}
    for module_id in ordered:
        built[module_id] = plan_module(module_id)
    for module_id in ordered:
        if built[module_id].module.consumes_planned_ports:
            built[module_id] = plan_module(module_id)
    result = [built[module_id] for module_id in ordered]
    cross = getattr(engine, "_cross_conflicts", None)
    if cross is not None:
        cross(result)
    for cs in result:
        _validate_overridden_ports(cs, result, view, overrides.get(cs.module_id) or {})
    for cs in result:
        prepare_changeset(cs)
    return result


def _apply_settings(
    changesets: list[ChangeSet],
    pairs: list[str] | None,
    engine=None,
) -> None:
    """--set module:key=value: правка плана и пересборка анализа."""
    if not pairs:
        return
    overrides = _parse_set_pairs([cs.module_id for cs in changesets], pairs)
    if not overrides:
        return
    if engine is None:
        _apply_settings_plain(changesets, overrides)
        return
    changesets[:] = _rebuild_changesets(engine, changesets, overrides)


# ------------------------------------------------------------------ команды
def cmd_discover(args) -> int:
    snapshot, _topology, _modules, _view = load_context()
    if args.json:
        data = {
            "system": snapshot.system.__dict__,
            "interfaces": {
                name: {
                    "kind": iface.kind, "state": iface.state, "mac": iface.mac,
                    "ips": [a.cidr for a in iface.ips], "dhcp": iface.dhcp,
                    "master": iface.master, "vlan_id": iface.vlan_id,
                }
                for name, iface in snapshot.interfaces.items()
            },
            "routes": [r.__dict__ for r in snapshot.routes],
            "dns": snapshot.dns_servers,
            "dns_source": snapshot.dns_source,
            "listeners": [l.__dict__ for l in snapshot.listeners],
            "services": {k: v.__dict__ for k, v in snapshot.services.items()},
            "warnings": snapshot.warnings,
            "captured_at": snapshot.captured_at,
        }
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        _print_snapshot(snapshot)
    return 0


def cmd_network_scan(args) -> int:
    snapshot, _topology, _modules, _view = load_context()
    scan = discover_network(
        snapshot, max_hosts=args.max_hosts, timeout=args.timeout,
        extra_networks=args.network or (),
    )
    if args.json:
        print(json.dumps({
            "method": scan.method,
            "networks": scan.networks,
            "hosts": [host.__dict__ for host in scan.hosts],
            "warnings": scan.warnings,
        }, ensure_ascii=False, indent=2))
    else:
        print(f"Метод: {scan.method or 'ARP/NDP'}")
        print(f"Подсети: {', '.join(scan.networks) or 'не найдены'}")
        print(f"Обнаружено узлов: {len(scan.hosts)}")
        for host in scan.hosts:
            status = "доступен" if host.state == "up" else "в ARP/NDP"
            details = ", ".join(part for part in (host.mac, host.method) if part)
            print(f"  {host.address:16} {status:12} {details}")
        for warning in scan.warnings:
            print(f"! {warning}")
    return 0


def cmd_topology(args) -> int:
    _snapshot, topology, _modules, _view = load_context()
    if args.json:
        print(json.dumps(topology.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_topology(topology)
    return 0


def cmd_hosts(args) -> int:
    nodes = load_inventory(args.inventory)
    if not nodes:
        print(f"Нет узлов: создайте {args.inventory} (пример: conf/inventory.example)")
        return 1
    bad = 0
    for node in nodes:
        ok, detail = RemoteHost(node).probe()
        if not ok:
            bad += 1
        print(f"[{'ok' if ok else '! '}] {node.describe()}  {detail}")
    return 0 if bad == 0 else 1


def cmd_scan(args) -> int:
    nodes = load_inventory(args.inventory)
    if not nodes:
        print(f"Нет узлов: создайте {args.inventory} (пример: conf/inventory.example)")
        return 1
    scans = [collect_remote(node) for node in nodes]
    if args.json:
        data = {
            "hosts": [
                {
                    "node": scan.node.name,
                    "host": scan.node.host,
                    "ok": scan.ok,
                    "error": scan.error,
                    "system": scan.snapshot.system.__dict__ if scan.snapshot else None,
                    "interfaces": {
                        name: {
                            "kind": iface.kind,
                            "state": iface.state,
                            "ips": [a.cidr for a in iface.ips],
                        }
                        for name, iface in (scan.snapshot.interfaces.items() if scan.snapshot else [])
                    },
                    "gateways": scan.snapshot.gateways() if scan.snapshot else [],
                    "dns": scan.snapshot.dns_servers if scan.snapshot else [],
                }
                for scan in scans
            ],
            "shared_subnets": shared_subnets(scans),
            "issues": [issue.__dict__ for issue in fleet_issues(scans)],
        }
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        print("\n".join(fleet_lines(scans)))
    return 0 if all(scan.ok for scan in scans) else 1


def cmd_deploy(args) -> int:
    nodes = load_inventory(args.inventory)
    node = next((n for n in nodes if n.name == args.node), None)
    if node is None:
        raise SystemExit(f"узел {args.node!r} не найден в {args.inventory} (см. ulim hosts)")
    target = f"{args.module} на {node.name} ({node.target})"
    if not args.dry_run and not _cli_confirm(f"Применить {target}?", args.yes):
        return 1
    result = deploy_module(node, PROJECT_ROOT, args.module, dry_run=args.dry_run)
    if result.stdout:
        print(result.stdout.rstrip())
    if result.stderr:
        print(result.stderr.rstrip(), file=sys.stderr)
    print(f"код: {result.returncode}")
    return 0 if result.returncode == 0 else 1


def cmd_modules(args) -> int:
    _snapshot, _topology, modules, _view = load_context()
    print(f"{'ID':16} {'УСТАНОВЛЕН':12} {'СЛУЖБА':14} {'ВЕРСИЯ':12} {'КОНФИГ':10} ОПИСАНИЕ")
    for module in modules.all():
        status = module.status()
        print(
            f"{module.id:16} {('да' if status.installed else 'нет'):12} "
            f"{status.service:14} {(status.version or '-'):12} {status.config_state:10} {module.title}"
        )
    for error in modules.errors:
        print(f"! модуль не загружен: {error}")
    return 0


def _build(args) -> list[ChangeSet]:
    _snapshot, _topology, modules, view = load_context()
    engine = ConfigurationEngine(modules, view)
    changesets = engine.build(args.modules)
    _apply_settings(changesets, getattr(args, "set", None), engine=engine)
    return changesets


def cmd_plan(args) -> int:
    changesets = _build(args)
    if args.json:
        print(json.dumps([_changeset_json(cs) for cs in changesets], ensure_ascii=False, indent=2))
        return 0
    for cs in changesets:
        _print_changeset(cs, show_diff=not args.no_diff)
        print()
        if cs.plan.has_blockers():
            print("! План содержит критические конфликты: применение будет отменено.\n")
    return 0


def _cli_confirm(text: str, yes: bool) -> bool:
    if yes:
        return True
    print()
    print(text)
    print()
    if not sys.stdin.isatty():
        print("Нет терминала для подтверждения: используйте --yes")
        return False
    answer = input("Применить эти изменения? [y/N] ").strip().lower()
    return answer in ("y", "yes", "д", "да")


def cmd_apply(args) -> int:
    changesets = _build(args)
    if any(cs.plan.has_blockers() for cs in changesets):
        for cs in changesets:
            if cs.plan.has_blockers():
                print(f"[x] {cs.module_id}: критические конфликты")
                for conflict in cs.plan.conflicts:
                    if conflict.severity == "critical":
                        print(f"    {conflict.message}")
        return 1
    if not args.dry_run:
        for cs in changesets:
            _print_changeset(cs, show_diff=False)
    backup = BackupManager()
    engine = DeploymentEngine(
        backup,
        ValidationEngine(),
        StateStore().load(),
        dry_run=args.dry_run,
    )
    result = engine.apply(changesets, confirm=lambda text: _cli_confirm(text, args.yes))
    print()
    for step in result.steps:
        mark = "ok " if step.ok else "FAIL"
        print(f"[{mark}] {step.module_id:12} {step.action:9} {step.target}  {step.detail[:160]}")
    for message in result.messages:
        print(f"  {message}")
    if result.backup_dir:
        print(f"  бэкап: {result.backup_dir}")
    if result.rolled_back:
        print("  ВНИМАНИЕ: изменения откачены.")
    print(f"\nИтог: {'OK' if result.ok else 'FAIL'}")
    return 0 if result.ok else 1


def cmd_verify(args) -> int:
    _snapshot, _topology, modules, _view = load_context()
    module = _get_module(modules, args.module)
    checks = ValidationEngine().module_health(module)
    if not checks:
        print(f"{module.id}: нет проверок работоспособности")
        return 0
    bad = 0
    for check in checks:
        mark = {"ok": "ok  ", "fail": "FAIL", "skip": "skip"}[check.status]
        if check.status == "fail":
            bad += 1
        print(f"[{mark}] {check.name}  {check.detail}")
    return 0 if bad == 0 else 1


def cmd_pkg(args) -> int:
    """Пакеты: показать менеджеры, установить по имени или из файла."""
    from core import packaging

    action = getattr(args, "pkg_cmd", None)
    if action in (None, "managers"):
        for line in packaging.describe_managers():
            print(line)
        return 0
    if action == "install":
        if not args.dry_run and not is_root():
            print("нужен root: sudo ./bin/ulim pkg install ...")
            return 1
        ok, detail = packaging.install(args.names, dry_run=args.dry_run)
        print(detail)
        return 0 if ok else 1
    if action == "file":
        if not args.dry_run and not is_root():
            print("нужен root: sudo ./bin/ulim pkg file ...")
            return 1
        ok, detail = packaging.install_file(args.path, dry_run=args.dry_run)
        print(detail)
        return 0 if ok else 1
    if action == "query":
        if not packaging.valid_package_name(args.name):
            print(f"недопустимое имя пакета: {args.name!r}")
            return 2
        manager = packaging.detect_manager()
        installed = packaging.is_installed(args.name, manager)
        version = packaging.installed_version(args.name, manager) if installed else ""
        print(f"{args.name}: {'установлен' if installed else 'не установлен'}"
              + (f", версия {version}" if version else ""))
        return 0 if installed else 1
    print("неизвестное действие pkg")
    return 1


def cmd_services(args) -> int:
    _snapshot, _topology, modules, _view = load_context()
    for module in modules.all():
        status = module.status()
        unit = module.service or "-"
        print(f"{module.id:16} {unit:20} {status.service:14} installed={'да' if status.installed else 'нет'}")
    return 0


def _log_nonempty(path: Path) -> bool:
    """Есть ли в логе хоть что-то: файл, созданный этим запуском, пуст."""
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def cmd_logs(args) -> int:
    log_dir = DEFAULT_LOG_DIR
    files = sorted(log_dir.glob("*.log")) if log_dir.is_dir() else []
    # setup_logging() при каждом запуске создаёт новый пустой
    # YYYYMMDD-HHMMSS-ulim.log: он новее предыдущего, но показывать в нём
    # нечего. Берём последний непустой лог.
    files = [path for path in files if _log_nonempty(path)]
    if not files:
        print(f"логов нет в {log_dir} (запускали ли ulim с правами?)")
        return 1
    for line in tail_log(files[-1], args.lines):
        print(line)
    return 0


def cmd_network(args) -> int:
    from core.network_override import (
        load_overrides, normalize_cidr, override_path, save_overrides, valid_iface,
    )

    path = override_path()
    overrides = load_overrides(path)
    action = getattr(args, "network_cmd", None)
    if action == "set":
        for pair in args.pairs:
            iface, _, cidr = pair.partition("=")
            if not iface or not cidr:
                print(f"неверный формат {pair!r}: нужно ИНТЕРФЕЙС=АДРЕС/МАСКА")
                return 2
            if not valid_iface(iface.strip()):
                print(f"{pair!r}: недопустимое имя интерфейса")
                return 2
            iface = iface.strip()
            try:
                overrides[iface] = normalize_cidr(cidr)
            except ValueError as exc:
                print(f"{pair}: {exc}")
                return 2
        save_overrides(path, overrides)
    elif action == "clear":
        if args.iface:
            overrides.pop(args.iface, None)
        else:
            overrides.clear()
        save_overrides(path, overrides)

    snapshot, _topology, _modules, _view = load_context()
    print(f"Заданная сеть: {path}")
    if not overrides:
        print("  (не задана: используется обнаруженная)")
    for iface_name, cidr in sorted(overrides.items()):
        print(f"  {iface_name:12} {cidr}  [задано]")
    print("Действующие IPv4-адреса после наложения:")
    for iface in sorted(snapshot.interfaces.values(), key=lambda item: item.name):
        for addr in iface.ipv4():
            if addr.scope != "global":
                continue
            mark = " [задано]" if iface.name in overrides else ""
            print(f"  {iface.name:12} {addr.cidr}{mark}")
    return 0


# ------------------------------------------------------------------ разбор
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ulim",
        description="ULIM — Universal Linux Infrastructure Manager",
    )
    parser.add_argument("--version", action="version", version=f"ulim {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="подробный лог")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("discover", help="обнаруженное окружение")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("network-scan", help="активно найти узлы подключённых подсетей")
    p.add_argument("--json", action="store_true")
    p.add_argument("--max-hosts", type=_positive_int, default=4096,
                   help="максимальное число адресов для сканирования (по умолчанию: 4096)")
    p.add_argument("--timeout", type=_positive_timeout, default=180,
                   help="таймаут сканирования в секундах")
    p.add_argument("--network", action="append", metavar="CIDR",
                   help="дополнительная IPv4-подсеть; можно указать несколько раз")
    p.set_defaults(func=cmd_network_scan)

    p = sub.add_parser("topology", help="модель топологии и конфликты")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_topology)

    p = sub.add_parser("hosts", help="узлы стенда и доступность по SSH")
    p.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p.set_defaults(func=cmd_hosts)

    p = sub.add_parser("scan", help="обнаружение всех узлов стенда по SSH")
    p.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("deploy", help="применить модуль на узле стенда")
    p.add_argument("node", metavar="УЗЕЛ")
    p.add_argument("module", metavar="ID")
    p.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("-y", "--yes", action="store_true")
    p.set_defaults(func=cmd_deploy)

    p = sub.add_parser("modules", help="модули и их состояние")
    p.set_defaults(func=cmd_modules)

    p = sub.add_parser("plan", help="план изменений без применения")
    p.add_argument("modules", nargs="+", metavar="ID")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-diff", action="store_true")
    p.add_argument("--set", action="append", metavar="MODULE:KEY=VALUE")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("apply", help="применить изменения")
    p.add_argument("modules", nargs="+", metavar="ID")
    p.add_argument("-y", "--yes", action="store_true", help="без подтверждения")
    p.add_argument("--dry-run", action="store_true", help="только показать")
    p.add_argument("--set", action="append", metavar="MODULE:KEY=VALUE")
    p.set_defaults(func=cmd_apply)

    p = sub.add_parser("verify", help="проверить работоспособность модуля")
    p.add_argument("module", metavar="ID")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("pkg", help="пакеты: менеджеры, установка, локальные файлы")
    pkg_sub = p.add_subparsers(dest="pkg_cmd")
    pkg_sub.add_parser("managers", help="доступные пакетные менеджеры")
    pp = pkg_sub.add_parser("install", help="установить пакеты по имени")
    pp.add_argument("names", nargs="+", metavar="ИМЯ")
    pp.add_argument("--dry-run", action="store_true")
    pp = pkg_sub.add_parser("file", help="установить локальный .rpm/.deb/...")
    pp.add_argument("path", metavar="ФАЙЛ")
    pp.add_argument("--dry-run", action="store_true")
    pp = pkg_sub.add_parser("query", help="установлен ли пакет")
    pp.add_argument("name", metavar="ИМЯ")
    p.set_defaults(func=cmd_pkg)

    p = sub.add_parser("services", help="службы модулей")
    p.set_defaults(func=cmd_services)

    p = sub.add_parser("logs", help="последний лог")
    p.add_argument("-n", "--lines", type=_positive_int, default=30)
    p.set_defaults(func=cmd_logs)

    p = sub.add_parser("network", help="задать сеть: топология поверх обнаруженной")
    net_sub = p.add_subparsers(dest="network_cmd")
    net_sub.add_parser("show", help="текущая и заданная сеть")
    np_ = net_sub.add_parser("set", help="задать адрес интерфейса: ИНТЕРФЕЙС=АДРЕС/МАСКА")
    np_.add_argument("pairs", nargs="+", metavar="IFACE=CIDR")
    np_ = net_sub.add_parser("clear", help="сбросить заданную сеть (всю или интерфейс)")
    np_.add_argument("iface", nargs="?", help="только этот интерфейс")
    p.set_defaults(func=cmd_network)

    p = sub.add_parser("web", help="веб-интерфейс (экспериментальный, в духе cockpit)")
    p.add_argument("--port", type=int, default=9090, help="порт (по умолчанию 9090)")
    p.add_argument("--listen", default="127.0.0.1",
                   help="адрес (по умолчанию только localhost)")
    p.add_argument("--password", default="", help="пароль (по умолчанию из web.pass)")
    p.add_argument("--tls-cert", default="", help="TLS-сертификат (PEM) для HTTPS")
    p.add_argument("--tls-key", default="", help="TLS-ключ (PEM) для HTTPS")
    p.add_argument("--allow-apply", action="store_true",
                   help="разрешить терминал из веба (shell от имени пользователя)")
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("tui", help="полноэкранный интерфейс")
    p.set_defaults(func=cmd_tui)
    return parser


def cmd_web(args) -> int:
    from web.server import serve

    return serve(args.listen, args.port,
                 allow_apply=args.allow_apply, password=args.password,
                 tls_cert=args.tls_cert, tls_key=args.tls_key)


def cmd_tui(args) -> int:
    # Полноэкранный TUI требует curses и терминал; иначе - встроенный
    # текстовый интерфейс (ui/simple.py), ничего докачивать не нужно.
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            from ui.app import run_app
        except ImportError:
            run_app = None
        if run_app is not None:
            return run_app()
    from ui.simple import run_simple

    return run_simple(Path(__file__).resolve().parent.parent)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = getattr(args, "command", None)
    # Команда logs читает уже существующие логи: не создаём для неё новый
    # пустой файл лога (иначе последний лог всегда оказывался этим файлом).
    if command != "logs":
        setup_logging(verbose=getattr(args, "verbose", False))
    if not command:
        return cmd_tui(args)
    try:
        return args.func(args)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\nпрервано", file=sys.stderr)
        return 130
    except DependencyError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
