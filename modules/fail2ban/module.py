"""fail2ban: защита SSH от перебора.

План строится на фактах:
  * порт SSH берётся из реального слушателя sshd (не хардкод 22);
  * если sshd не запущен, jail всё равно можно поставить, но будет предупреждение;
  * backend systemd используется, если journald доступен.
"""
from __future__ import annotations

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

CONFIG = "/etc/fail2ban/jail.d/ulim-sshd.local"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class Fail2banModule(BaseModule):
    id = "fail2ban"
    title = "fail2ban"
    description = "Защита от перебора паролей (SSH)"
    packages = {"dnf": ["fail2ban"], "apt": ["fail2ban"], "default": ["fail2ban"]}
    service = "fail2ban"
    config_paths = [CONFIG]
    provides = ["ids"]
    topology_keys = ["ports", "services"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        ssh_port = view.ssh_port()
        plan.settings["ssh_port"] = ssh_port
        plan.settings["backend"] = "systemd"
        plan.notes.append(f"SSH-порт для jail: {ssh_port} (из реального слушателя)")
        if not view.service_active("sshd"):
            plan.warnings.append("sshd не запущен: jail sshd будет ждать появления службы")
        plan.notes.append("3 попытки за 10 минут → бан на 10 минут")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "ssh_port" not in s:
            return []
        content = HEADER + f"""[DEFAULT]
bantime  = 600
findtime = 600
maxretry = 3
backend  = {s['backend']}

[sshd]
enabled = true
port    = {s['ssh_port']}
"""
        return [FileChange(path=CONFIG, content=content, reason="jail sshd для fail2ban")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("fail2ban-client")
        if not binary:
            return [CheckResult("fail2ban-client -t", None, "fail2ban не установлен (проверка после установки)")]
        out = self.run([binary, "-t"])
        return [CheckResult("fail2ban-client -t", out.returncode == 0, (out.stdout + out.stderr).strip()[-400:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("fail2ban")]
        binary = self.tool("fail2ban-client")
        if binary:
            out = self.run([binary, "status", "sshd"])
            results.append(CheckResult(
                "jail sshd", out.returncode == 0,
                (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else "",
            ))
        return results
