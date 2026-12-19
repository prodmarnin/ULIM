"""NFS-сервер: экспорт каталога для локальных сетей.

План:
  * каталог /srv/nfs/ulim и экспорт для всех обнаруженных IPv4-подсетей;
  * если есть /etc/exports.d (Fedora) — отдельный файл, иначе блок с маркерами
    в /etc/exports;
  * exportfs переприменяется после записи (и откатывается обратно при ошибке).
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, merge_managed_block, read_text

SHARE_DIR = "/srv/nfs/ulim"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def exports_path() -> tuple[str, bool]:
    if Path("/etc/exports.d").is_dir():
        return "/etc/exports.d/ulim.exports", True
    return "/etc/exports", False


class NfsServerModule(BaseModule):
    id = "nfs-server"
    title = "NFS-сервер"
    description = "Экспорт каталога по NFS"
    packages = {"dnf": ["nfs-utils"], "apt": ["nfs-kernel-server"],
                "alt": ["nfs-server", "nfs-utils"], "default": ["nfs-utils"]}
    service = "nfs-server"
    provides = ["files"]
    ports = [(2049, "tcp"), (2049, "udp"), (111, "tcp"), (111, "udp")]
    topology_keys = ["subnets"]

    def __init__(self):
        self.config_paths = [exports_path()[0]]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        networks = view.lan_networks()
        path, standalone = exports_path()
        plan.settings.update({
            "path": path,
            "standalone": standalone,
            "share": SHARE_DIR,
            "networks": networks,
        })
        plan.notes.append(f"Экспорт: {SHARE_DIR}")
        plan.notes.append("Клиенты: " + (", ".join(networks) if networks else "нет подсетей"))
        plan.notes.append(f"Конфигурация: {path}")
        plan.commands.clear()
        plan.commands += [
            CommandAction(f"создать каталог {SHARE_DIR}", ["mkdir", "-p", SHARE_DIR]),
            CommandAction("применить экспорт", ["exportfs", "-ra"], rollback_argv=["exportfs", "-ra"]),
        ]
        plan.service_actions = ["enable", "restart"]
        return plan

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """--set nfs-server:share=/raid/nfs: команды должны следовать каталогу."""
        share = str(plan.settings.get("share") or SHARE_DIR).strip()
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", share) or ".." in share or share == "/":
            warning = f"Недопустимый путь экспорта {share!r}: используется {SHARE_DIR}"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            share = SHARE_DIR
        plan.settings["share"] = share
        plan.commands[:] = [
            CommandAction(f"создать каталог {share}", ["mkdir", "-p", share]),
            CommandAction("применить экспорт", ["exportfs", "-ra"], rollback_argv=["exportfs", "-ra"]),
        ]
        files = self.render(plan)
        plan.files = files
        return files

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "share" not in s:
            return []
        # Пути конфига и список сетей не переопределяются через --set.
        path, standalone = exports_path()
        s["path"] = path
        s["standalone"] = standalone
        share = str(s.get("share") or SHARE_DIR).strip()
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", share) or ".." in share or share == "/":
            warning = f"Недопустимый путь экспорта {share!r}: конфиг NFS не формируется"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return []
        networks = s.get("networks") or []
        if not isinstance(networks, list):
            networks = []
        valid_networks = []
        for network in networks:
            try:
                value = ipaddress.ip_network(str(network), strict=False)
                if value.version == 4:
                    valid_networks.append(str(value))
            except ValueError:
                continue
        networks = valid_networks
        lines = [
            f"{share} {network}(rw,sync,no_subtree_check)"
            for network in networks
        ] or [f"# {share}: нет клиентских подсетей"]
        block = "\n".join(lines) + "\n"
        if standalone:
            content = HEADER + block
        else:
            content = merge_managed_block(read_text(path), self.id, block)
        return [FileChange(path=path, content=content, reason="экспорт NFS")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("exports", None, "проверка после применения: exportfs -s")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("nfs-server")]
        share = (plan.settings.get("share") if plan else None) or SHARE_DIR
        if self.tool("exportfs"):
            out = self.run(["exportfs", "-s"])
            lines = [line.split()[0] for line in (out.stdout or "").splitlines() if line.split()]
            results.append(CheckResult(
                "экспорт активен",
                share in lines,
                out.stdout.strip()[:300] or out.stderr.strip()[:300],
            ))
        results.append(validator.tcp_port(2049))
        return results
