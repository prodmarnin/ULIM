"""Экран «Обзор системы»."""
from __future__ import annotations

from core.network_discovery import Snapshot
from core.topology import Topology
from ui.widgets import pager


def dashboard_lines(snapshot: Snapshot, topology: Topology, modules: list) -> list[str]:
    system = snapshot.system
    lines = [
        f"Система:  {system.label} ({system.arch})",
        f"Хост:     {system.hostname}",
        f"Ядро:     {system.kernel}",
        f"Пакеты:   {system.package_manager or 'неизвестно'}",
        f"Снято:    {snapshot.captured_at}",
        "",
        "Интерфейсы:",
    ]
    for iface in snapshot.interfaces.values():
        ips = ", ".join(a.cidr for a in iface.ips) or "без адреса"
        dhcp = " (DHCP)" if iface.dhcp else ""
        speed = f", {iface.speed}" if iface.speed else ""
        lines.append(f"  {iface.name:14} {iface.kind:10} {iface.state:8}{speed}  {ips}{dhcp}")
    lines += [
        "",
        f"Шлюзы:  {', '.join(snapshot.gateways()) or 'нет'}",
        f"DNS:    {', '.join(snapshot.dns_servers) or 'нет'} ({snapshot.dns_source})",
        "",
        "Топология:",
        f"  объектов: {len(topology.nodes)}, отпечаток {topology.fingerprint[:16]}…",
    ]
    if topology.conflicts:
        lines.append("  конфликты:")
        for conflict in topology.conflicts:
            lines.append(f"    [{conflict.severity}] {conflict.message}")
    else:
        lines.append("  конфликтов не обнаружено")
    lines += ["", "Модули:"]
    for module in modules:
        status = module.status()
        installed = "установлен" if status.installed else "нет"
        lines.append(
            f"  {module.id:14} {installed:12} служба: {status.service:12} конфиг: {status.config_state}"
        )
    return lines


def draw_dashboard(win, snapshot: Snapshot, topology: Topology, modules: list) -> None:
    pager(win, "Обзор системы", dashboard_lines(snapshot, topology, modules), "q выход")
