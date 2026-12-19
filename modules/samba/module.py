"""Samba: файловый сервер (SMB).

План:
  * общий каталог /srv/samba/ulim и секция [ulim] в smb.conf;
  * секция вставляется между маркерами ULIM, остальной smb.conf сохраняется;
  * доступ группе users (пользователей создаёт админ: smbpasswd -a);
  * занятый tcp/445 чужим процессом → предупреждение.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from core.system import is_debian_family
from modules.base import (
    BaseModule,
    CheckResult,
    CommandAction,
    FileChange,
    ModulePlan,
    merge_managed_block,
    read_text,
)

CONFIG = "/etc/samba/smb.conf"
SHARE_DIR = "/srv/samba/ulim"
SHARE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ALLOWED_PATH_PREFIX = "/srv/samba/"


class SambaModule(BaseModule):
    id = "samba"
    title = "Samba"
    description = "Файловый сервер SMB"
    packages = {"dnf": ["samba"], "apt": ["samba"], "default": ["samba"]}
    provides = ["smb"]
    ports = [(445, "tcp"), (139, "tcp")]
    topology_keys = ["subnets", "ports"]

    def __init__(self):
        self.config_paths = [CONFIG]
        # в Debian/Ubuntu служба называется smbd, на Fedora/ALT — smb.
        # Судить по менеджеру пакетов нельзя: в ALT Linux тоже apt-get.
        if is_debian_family():
            self.service = self.detect_service("smbd", "smb")
        else:
            self.service = self.detect_service("smb", "smbd")

    def _sync_commands(self, plan: ModulePlan) -> None:
        path = str(plan.settings.get("path") or SHARE_DIR).strip()
        plan.commands[:] = [CommandAction(
            f"создать каталог {path}", ["mkdir", "-p", path],
        )]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        owner = view.port_owner(445, "tcp")
        if owner and owner not in ("smbd", "smb"):
            plan.warnings.append(f"tcp/445 уже слушает {owner}")
        plan.settings["share"] = "ulim"
        plan.settings["path"] = SHARE_DIR
        plan.notes.append(f"Общий каталог: {SHARE_DIR} (доступ группе users)")
        plan.notes.append("Пользователь SMB: создайте вручную: smbpasswd -a <пользователь>")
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
        if "path" not in s:
            return []
        share = str(s.get("share") or "").strip()
        path = str(s.get("path") or "").strip()
        if not SHARE_RE.match(share):
            plan.warnings.append(f"Недопустимое имя шары Samba {share!r}: секция не формируется")
            return []
        if (not path.startswith(ALLOWED_PATH_PREFIX) or "\n" in path or "\r" in path
                or ".." in path or " " in path):
            plan.warnings.append(
                f"Недопустимый путь шары {path!r}: разрешён только {ALLOWED_PATH_PREFIX}..."
            )
            return []
        block = f"""[{share}]
   comment = ULIM share
   path = {path}
   browseable = yes
   read only = no
   valid users = @users
   create mask = 0660
   directory mask = 2770
"""
        original = read_text(CONFIG)
        return [FileChange(
            path=CONFIG,
            content=merge_managed_block(original, self.id, block),
            reason="секция общего каталога Samba",
        )]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("testparm")
        if not binary:
            return [CheckResult("testparm", None, "Samba не установлена (проверка после установки)")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "-s", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("testparm", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(self.service or "smb"), validator.tcp_port(445)]
        results.append(CheckResult(
            "каталог общего доступа",
            Path(plan.settings.get("path", SHARE_DIR)).is_dir() if plan else Path(SHARE_DIR).is_dir(),
            plan.settings.get("path", SHARE_DIR) if plan else SHARE_DIR,
        ))
        return results
