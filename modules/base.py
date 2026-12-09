"""Единый интерфейс модуля ULIM.

Новый компонент = каталог modules/<id>/ с классом-наследником BaseModule.
Ядро и TUI не знают о конкретных модулях: они работают через этот контракт.

Цикл жизни:
    status()              что сейчас в системе (пакет/служба/конфиг);
    analyze(view)         план на основе топологии: настройки, конфликты;
    render(plan)          содержимое файлов и команды из плана;
    validate_static(...)  проверка конфигов ДО применения (бинарник -t);
    prepare_apply(plan)   шаги, возможные только после установки пакетов
                          (например, генерация ключей WireGuard);
    health(plan)          реальные проверки ПОСЛЕ применения.

Модуль не меняет систему сам: изменения выполняет DeploymentEngine
через BackupManager после подтверждения пользователя.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from core.system import detect_system, run, which


@dataclass
class CheckResult:
    """Результат проверки: ok=True успех, ok=False провал, ok=None пропуск."""

    name: str
    ok: bool | None
    detail: str = ""

    @property
    def status(self) -> str:
        if self.ok is None:
            return "skip"
        return "ok" if self.ok else "fail"


@dataclass
class FileChange:
    """Предлагаемое изменение файла."""

    path: str
    content: str
    mode: int = 0o644
    reason: str = ""

    def diff(self, old: str | None = None) -> str:
        import difflib

        before = (old if old is not None else self._read_old()).splitlines(keepends=True)
        after = self.content.splitlines(keepends=True)
        return "".join(
            difflib.unified_diff(before, after, fromfile=f"{self.path} (сейчас)",
                                 tofile=f"{self.path} (будет)", n=2)
        )

    def _read_old(self) -> str:
        try:
            return Path(self.path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


@dataclass
class CommandAction:
    """Команда, которую нужно выполнить (например, правила ufw)."""

    description: str
    argv: list[str]
    rollback_argv: list[str] = field(default_factory=list)
    check_argv: list[str] = field(default_factory=list)


@dataclass
class ModulePlan:
    """Результат анализа модуля на текущей топологии."""

    module_id: str
    title: str
    settings: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    conflicts: list = field(default_factory=list)  # list[core.topology.Conflict]
    files: list[FileChange] = field(default_factory=list)
    commands: list[CommandAction] = field(default_factory=list)
    service_actions: list[str] = field(default_factory=list)  # enable/restart
    packages: list[str] = field(default_factory=list)
    # заполняется ядром при применении
    topology_fingerprint: str = ""

    def has_blockers(self) -> bool:
        return any(getattr(c, "severity", "") == "critical" for c in self.conflicts)


@dataclass
class ModuleStatus:
    """Текущее состояние компонента в системе."""

    installed: bool
    service: str  # active|inactive|failed|not-installed
    version: str
    config_state: str  # managed|present|absent
    package: str = ""


class BaseModule:
    """Базовый класс компонента. Наследники задают метаданные и методы."""

    id: str = "base"
    title: str = "Базовый модуль"
    description: str = ""
    # пакеты по менеджеру: {"dnf": [...], "apt": [...], "default": [...]}
    packages: dict[str, list[str]] = {}
    service: str | None = None
    config_paths: list[str] = []
    provides: list[str] = []
    requires: list[str] = []
    conflicts: list[str] = []
    # (порт, протокол) → зачем
    ports: list[tuple[int, str]] = []
    # какие аспекты топологии важны для конфигурации
    topology_keys: list[str] = ["subnets", "ports", "gateways", "dhcp"]
    # модуль должен анализироваться повторно, когда известны порты всех планов
    # (например, ufw: правила открываются под службы)
    consumes_planned_ports: bool = False

    def packages_for(self, pm: str | None = None) -> list[str]:
        pm = pm or detect_system().package_manager
        return list(self.packages.get(pm) or self.packages.get("default") or [])

    # -- состояние ---------------------------------------------------
    def status(self) -> ModuleStatus:
        pm = detect_system().package_manager
        pkgs = self.packages_for(pm)
        installed = all(self._pkg_installed(p) for p in pkgs) if pkgs else True
        service = "not-configured"
        if self.service:
            out = run(["systemctl", "is-active", self.service], timeout=5)
            service = out.stdout.strip() or ("inactive" if out.returncode else "inactive")
            if service not in ("active", "inactive", "failed", "activating", "deactivating"):
                service = "inactive"
        config_state = "absent"
        existing = [p for p in self.config_paths if Path(p).exists()]
        if existing:
            managed = all(
                "Управляется ULIM" in Path(p).read_text(encoding="utf-8", errors="replace")[:400]
                for p in existing
            )
            config_state = "managed" if managed else "present"
        return ModuleStatus(
            installed=installed,
            service=service if installed else "not-installed",
            version=self._version(),
            config_state=config_state,
            package=pkgs[0] if pkgs else "",
        )

    @staticmethod
    def _pkg_installed(name: str) -> bool:
        if which("rpm"):
            return run(["rpm", "-q", name], timeout=10).returncode == 0
        if which("dpkg"):
            return run(["dpkg", "-s", name], timeout=10).returncode == 0
        return False

    def _version(self) -> str:
        """Версия пакета, если удалось узнать (без выдумок)."""
        if self.service:
            pass
        for pkg in self.packages_for():
            if which("rpm"):
                out = run(["rpm", "-q", "--qf", "%{VERSION}", pkg], timeout=10)
                if out.returncode == 0 and out.stdout.strip():
                    return out.stdout.strip()
            elif which("dpkg-query"):
                out = run(["dpkg-query", "-W", "-f=${Version}", pkg], timeout=10)
                if out.returncode == 0 and out.stdout.strip():
                    return out.stdout.strip()
        return ""

    # -- планирование ------------------------------------------------
    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        raise NotImplementedError

    def render(self, plan: ModulePlan) -> list[FileChange]:
        raise NotImplementedError

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        """Проверить конфиги до применения. По умолчанию нечего проверять."""
        return []

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """Файлы, которые можно получить только после установки пакетов."""
        return plan.files

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """Пересобрать изменения после правки plan.settings (--set key=value)."""
        files = self.render(plan)
        plan.files = files
        return files

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        return []

    # -- утилиты для наследников -------------------------------------
    @staticmethod
    def tool(name: str) -> str | None:
        return shutil.which(name)

    @staticmethod
    def run(args: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
        return run(args, timeout=timeout)
