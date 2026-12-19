"""Яндекс Браузер (rpm из официального репозитория Яндекса).

--set yandex-browser:rpm=<URL или локальный путь .rpm>

Без параметра план только показывает официальный репозиторий и ничего
не меняет. URL скачивается curl'ом, затем ставится пакетным слоем
(apt-get install локального .rpm работает на ALT).
"""
from __future__ import annotations

import secrets
from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan

REPO_URL = "https://repo.yandex.ru/yandex-browser/rpm/stable/x86_64/"
TMP_PREFIX = "/tmp/ulim-yandex-"


def runtime_tmp_path() -> str:
    """Непредсказуемый путь в /tmp (защита от symlink-атаки при root)."""
    return f"{TMP_PREFIX}{secrets.token_hex(8)}.rpm"


class YandexBrowserModule(BaseModule):
    id = "yandex-browser"
    title = "Яндекс Браузер"
    description = "Браузер из официального rpm-репозитория"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings["rpm"] = ""
        plan.notes.append(f"Официальный репозиторий: {REPO_URL}")
        plan.warnings.append(
            "Без параметра ничего не ставится: --set yandex-browser:rpm=<URL или путь .rpm>"
        )
        return plan

    def render(self, plan: ModulePlan) -> list:
        """Конфигов нет: всё выполняется командами в prepare_apply."""
        return []

    def prepare_apply(self, plan: ModulePlan) -> list:
        from core.packaging import detect_manager

        source = str(plan.settings.get("rpm") or "").strip()
        plan.commands.clear()
        if not source:
            return []
        if source.startswith(("http://", "https://")):
            if source.startswith("http://"):
                plan.warnings.append("HTTP-источник RPM небезопасен: используйте https://")
                return []
            tmp = runtime_tmp_path()
            plan.commands.append(CommandAction(
                f"скачать {source}", ["curl", "-fL", "--proto", "=https", "--tlsv1.2",
                                      source, "-o", tmp],
            ))
            install_path = tmp
        else:
            local = Path(source).expanduser()
            if not local.is_file():
                plan.warnings.append(f"файл не найден: {source}")
                return []
            install_path = str(local.resolve())
        manager = detect_manager()
        if manager and manager.file_install:
            argv = [*manager.file_install, install_path]
        else:
            argv = ["rpm", "-Uvh", install_path]
        plan.commands.append(CommandAction(
            f"установить {install_path}", argv,
            check_argv=["rpm", "-q", "yandex-browser-stable"],
        ))
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        if not plan or not plan.settings.get("rpm"):
            return [CheckResult("Яндекс Браузер", None, "rpm не задан")]
        out = self.run(["rpm", "-q", "yandex-browser-stable"], timeout=10)
        return [CheckResult("пакет yandex-browser-stable", out.returncode == 0,
                            out.stdout.strip() or out.stderr.strip())]
