"""Системные сведения и запуск внешних команд.

Правила:
  * команды запускаются без shell (список аргументов), с таймаутом;
  * отсутствие инструмента — не исключение, а пустой результат;
  * каждая выполненная команда попадает в лог (logging.getLogger("ulim.cmd")).
"""
from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("ulim.cmd")


@dataclass(frozen=True)
class SystemInfo:
    """Что известно о текущей системе."""

    hostname: str
    distro_id: str
    distro_name: str
    version: str
    kernel: str
    arch: str
    package_manager: str
    initialized_systemd: bool = False

    @property
    def label(self) -> str:
        name = self.distro_name or self.distro_id or "Linux"
        return f"{name} {self.version}".strip()


def _os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            data[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return data


def detect_package_manager() -> str:
    """Основной менеджер пакетов (см. core/packaging.py): apt, dnf, ..."""
    from core.packaging import detect_manager  # без цикла импорта

    manager = detect_manager()
    return manager.id if manager else ""


def detect_system() -> SystemInfo:
    rel = _os_release()
    return SystemInfo(
        hostname=platform.node(),
        distro_id=rel.get("ID", ""),
        distro_name=rel.get("NAME", ""),
        version=rel.get("VERSION_ID", ""),
        kernel=platform.release(),
        arch=platform.machine(),
        package_manager=detect_package_manager(),
        initialized_systemd=Path("/run/systemd/system").is_dir(),
    )


def is_root() -> bool:
    return os.geteuid() == 0


def which(name: str) -> str | None:
    return shutil.which(name)


def run(
    args: list[str] | tuple[str, ...],
    *,
    timeout: float = 30.0,
    check: bool = False,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Выполнить команду и вернуть результат (текстом).

    FileNotFoundError превращается в код 127: так «инструмента нет»
    обрабатывается как обычный неуспех, а не как падение.
    """
    log.debug("run: %s", " ".join(args))
    try:
        return subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=check,
            input=input_text,
            env={**os.environ, **(env or {})},
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(list(args), 127, "", f"не найдено: {args[0]}")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode(errors="replace")
        if isinstance(err, bytes):
            err = err.decode(errors="replace")
        return subprocess.CompletedProcess(list(args), 124, out, f"таймаут {timeout}с")


def run_ok(*args: str, **kwargs) -> bool:
    """Успешно ли выполнилась команда (без вывода)."""
    return run(list(args), **kwargs).returncode == 0
