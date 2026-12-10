"""Экран «Обзор системы»."""
from __future__ import annotations

from core.network_discovery import Snapshot
from core.topology import Topology
from ui.widgets import Line, pager


def _section(title: str) -> Line:
    return (f"▌ {title}", "accent")


def _kv(key: str, value: str, style: str = "") -> Line:
    return (f"  {key:<12}{value}", style)


def dashboard_lines(snapshot: Snapshot, topology: Topology, modules: list) -> list[Line]:
    system = snapshot.system
    statuses = [(module, module.status()) for module in modules]
    installed = sum(1 for _module, status in statuses if status.installed)
    up_interfaces = sum(1 for iface in snapshot.interfaces.values() if iface.up)
    lines: list[Line] = [
        _section("Сводка"),
        _kv("интерфейсы", f"{up_interfaces} UP из {len(snapshot.interfaces)}",
            "ok" if up_interfaces else "warn"),
        _kv("модули", f"{installed} установлено из {len(modules)}"),
        _kv("конфликты", str(len(topology.conflicts)),
            "err" if topology.conflicts else "ok"),
        "",
        _section("Система"),
        _kv("ОС", f"{system.label} ({system.arch})", "title"),
        _kv("Хост", system.hostname),
        _kv("Ядро", system.kernel),
        _kv("Пакеты", system.package_manager or "неизвестно"),
        _kv("Снято", snapshot.captured_at, "dim"),
        "",
        _section("Интерфейсы"),
    ]
    for iface in snapshot.interfaces.values():
        ips = ", ".join(a.cidr for a in iface.ips) or "без адреса"
        dhcp = " (DHCP)" if iface.dhcp else ""
        speed = f", {iface.speed}" if iface.speed else ""
        style = "ok" if iface.up else "dim"
        lines.append((f"  {iface.name:14} {iface.kind:10} {iface.state:8}{speed}", style))
        lines.append((f"  {'':14} {ips}{dhcp}", "warn" if iface.dhcp else "dim"))
    lines += [
        "",
        _section("Маршрутизация"),
        ("  Шлюзы  " + (", ".join(snapshot.gateways()) or "нет"), "title"),
        ("  DNS    " + (", ".join(snapshot.dns_servers) or "нет") + f"  ({snapshot.dns_source})", "title"),
        "",
        _section("Топология"),
        (f"  объектов: {len(topology.nodes)}   отпечаток: {topology.fingerprint[:16]}…", "dim"),
    ]
    if topology.conflicts:
        for conflict in topology.conflicts:
            style = {"critical": "err", "warning": "warn"}.get(conflict.severity, "dim")
            lines.append((f"  ⚠ {conflict.message}", style))
    else:
        lines.append(("  ✓ конфликтов не обнаружено", "ok"))
    lines += ["", _section("Модули")]
    for module, status in statuses:
        installed = "установлен" if status.installed else "нет"
        style = "ok" if status.installed else "dim"
        service_style = {
            "active": "ok", "failed": "err", "inactive": "warn",
        }.get(status.service, "dim")
        lines.append((f"  {module.id:14} {installed:12} конфиг: {status.config_state}", style))
        lines.append((f"  {'':14} служба: {status.service}", service_style))
    return lines


def draw_dashboard(win, snapshot: Snapshot, topology: Topology, modules: list) -> None:
    pager(win, "Обзор системы", dashboard_lines(snapshot, topology, modules), "q выход")
