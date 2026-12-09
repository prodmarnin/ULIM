"""Экран «Сетевая топология» с легендой достоверности.

Показываются только объекты, которые действительно обнаружены.
Предположения помечаются «~», неизвестные параметры не рисуются как
обнаруженные устройства (никаких выдуманных узлов).
"""
from __future__ import annotations

from core.topology import Topology
from ui.widgets import pager

LEGEND = (
    "Легенда: [D] обнаружено (confirmed)  [P] предполагается (assumed)  "
    "[C] конфликт  [!] требует внимания"
)


def topology_lines(topology: Topology) -> list[str]:
    lines = [
        f"Модель на {topology.generated_at}",
        f"Отпечаток: {topology.fingerprint}",
        LEGEND,
        "",
    ]
    sections = [
        ("interface", "Интерфейсы"),
        ("vpn", "VPN"),
        ("address", "Адреса"),
        ("subnet", "Подсети"),
        ("gateway", "Шлюзы"),
        ("route", "Маршруты"),
        ("dns", "DNS"),
        ("service", "Службы"),
        ("listener", "Слушатели портов"),
    ]
    for kind, title in sections:
        nodes = topology.by_kind(kind)
        if not nodes:
            continue
        lines.append(f"{title} ({len(nodes)}):")
        for node in nodes:
            mark = "[D]" if node.confidence == "confirmed" else "[P]"
            lines.append(f"  {mark} {node.label}")
            if node.edges:
                targets = ", ".join(edge.split(":", 1)[1] for edge in node.edges[:4])
                lines.append(f"        связи: {targets}")
        lines.append("")
    if topology.conflicts:
        lines.append(f"Конфликты ({len(topology.conflicts)}):")
        for conflict in topology.conflicts:
            mark = "[C]" if conflict.severity in ("critical", "warning") else "[!]"
            lines.append(f"  {mark} {conflict.message}")
    else:
        lines.append("Конфликтов не обнаружено.")
    return lines


def draw_topology(win, topology: Topology) -> None:
    pager(win, "Сетевая топология", topology_lines(topology), "↑/↓ прокрутка, q выход")
