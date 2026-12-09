"""Инвентарь узлов стенда.

Формат conf/inventory.conf (INI):

    [node:DE-ISP]
    host = 192.168.100.254
    user = sshuser
    port = 22
    # ключ (предпочтительно) или пароль для sshpass:
    # key = ~/.ssh/id_ed25519
    # password = учебный-пароль
    become = true

Файл с паролями в git не попадает (.gitignore); в репозитории только
inventory.example. Пароль используется через переменную окружения SSHPASS,
а не аргумент командной строки.
"""
from __future__ import annotations

import configparser
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Node:
    """Одна удалённая машина стенда."""

    name: str
    host: str
    user: str = "root"
    port: int = 22
    key: str = ""
    password: str = ""
    become: bool = False

    @property
    def target(self) -> str:
        return f"{self.user}@{self.host}"

    def describe(self) -> str:
        return f"{self.name:12} {self.target:28} порт {self.port}"


def load_inventory(path: str | Path) -> list[Node]:
    """Прочитать узлы из INI-файла (пустой список, если файла нет)."""
    path = Path(path)
    if not path.is_file():
        return []
    parser = configparser.ConfigParser()
    parser.read(path, encoding="utf-8")
    nodes: list[Node] = []
    for section in parser.sections():
        if not section.startswith("node:"):
            continue
        data = parser[section]
        host = data.get("host", "").strip()
        if not host:
            continue
        try:
            port = int(data.get("port", "22") or 22)
        except ValueError:
            port = 22
        nodes.append(Node(
            name=section.split(":", 1)[1].strip(),
            host=host,
            user=data.get("user", "root").strip() or "root",
            port=port,
            key=data.get("key", "").strip(),
            password=data.get("password", "").strip(),
            become=data.getboolean("become", fallback=False),
        ))
    return nodes
