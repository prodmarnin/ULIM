"""vsftpd: FTP-сервер.

План:
  * корень FTP /srv/ftp/ulim (создаётся), chroot для локальных пользователей;
  * пассивный диапазон 30000-30100 проверяется на занятость первого порта;
  * параметры вставляются блоком ULIM в конец vsftpd.conf (наши значения
    ниже существующих и перекрывают их), остальной файл сохраняется.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.system import detect_system
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, merge_managed_block, read_text

FTP_ROOT = "/srv/ftp/ulim"
ROOT_RE = re.compile(r"^/srv/ftp/[A-Za-z0-9._/-]+$")


def config_path() -> str:
    system = detect_system()
    if system.distro_family == "debian" or system.distro_id.lower() in ("debian", "ubuntu"):
        return "/etc/vsftpd.conf"
    return "/etc/vsftpd/vsftpd.conf"


class VsftpdModule(BaseModule):
    id = "vsftpd"
    title = "vsftpd"
    description = "FTP-сервер"
    packages = {"dnf": ["vsftpd"], "apt": ["vsftpd"], "default": ["vsftpd"]}
    service = "vsftpd"
    provides = ["ftp"]
    ports = [(21, "tcp")]
    topology_keys = ["ports"]

    def __init__(self):
        self.config_paths = [config_path()]

    def _valid_root(self, plan: ModulePlan) -> str:
        root = str(plan.settings.get("root") or FTP_ROOT).strip()
        if (not ROOT_RE.match(root) or ".." in root or root == "/srv/ftp/"):
            warning = f"Недопустимый корень FTP {root!r}: разрешён только /srv/ftp/..."
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return ""
        return root

    def _sync_commands(self, plan: ModulePlan) -> None:
        root = self._valid_root(plan)
        plan.commands[:] = ([CommandAction(f"создать каталог {root}", ["mkdir", "-p", root])]
                            if root else [])

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(21, "tcp")
        if owner and owner != "vsftpd":
            plan.warnings.append(f"tcp/21 уже слушает {owner}")
        pasv_min, pasv_max = 30000, 30100
        if not view.port_free(pasv_min, "tcp"):
            plan.warnings.append(f"tcp/{pasv_min} занят: измените pasv_min_port")
        plan.settings.update({
            "pasv_min": pasv_min,
            "pasv_max": pasv_max,
            "root": FTP_ROOT,
            "config": config_path(),
        })
        plan.notes.append(f"Корень FTP: {FTP_ROOT} (chroot для локальных пользователей)")
        plan.notes.append(f"Пассивный режим: {pasv_min}-{pasv_max}")
        plan.notes.append("FTP-пользователи — системные: создайте вручную (useradd + passwd)")
        plan.service_actions = ["enable", "restart"]
        self._sync_commands(plan)
        return plan

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        self._sync_commands(plan)
        files = self.render(plan)
        plan.files = files
        return files

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "config" not in s:
            return []
        try:
            pasv_min = int(s.get("pasv_min"))
            pasv_max = int(s.get("pasv_max"))
        except (TypeError, ValueError):
            pasv_min = pasv_max = 0
        root = self._valid_root(plan)
        if not root or not (1 <= pasv_min <= 65535 and 1 <= pasv_max <= 65535 and pasv_min <= pasv_max):
            return []
        config = config_path()
        s["config"] = config
        block = f"""listen=YES
listen_ipv6=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=077
chroot_local_user=YES
allow_writeable_chroot=YES
pasv_enable=YES
pasv_min_port={pasv_min}
pasv_max_port={pasv_max}
local_root={root}
ftpd_banner=ULIM FTP
"""
        content = merge_managed_block(read_text(config), self.id, block)
        return [FileChange(path=config, content=content, reason="параметры FTP-сервера")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("vsftpd", None, "у vsftpd нет проверки конфига: проверка в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("vsftpd"), validator.tcp_port(21)]
        if plan:
            results.append(CheckResult(
                "каталог FTP", Path(plan.settings.get("root", FTP_ROOT)).is_dir(),
                plan.settings.get("root", FTP_ROOT),
            ))
        return results
