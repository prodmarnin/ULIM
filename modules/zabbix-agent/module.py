"""Zabbix agent: мониторинг машины.

Сервер мониторинга не угадывается: Server задаётся
--set zabbix-agent:server=<ip> (по умолчанию 127.0.0.1 с предупреждением).
Hostname берётся из FQDN машины. Конфиг меняется блоком ULIM.
"""
from __future__ import annotations

import re

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, merge_managed_block, read_text

CONFIG = "/etc/zabbix/zabbix_agentd.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def valid_server(value: str) -> bool:
    """IP (можно список через запятую) или FQDN без переводов строк."""
    if not value or not value.isascii() or ".." in value:
        return False
    for chunk in value.split(","):
        item = chunk.strip()
        if not item:
            return False
        try:
            import ipaddress

            ipaddress.ip_address(item)
        except ValueError:
            if not HOST_RE.match(item):
                return False
    return True


def valid_hostname(value: str) -> bool:
    return bool(value) and bool(HOST_RE.match(value)) and ".." not in value


class ZabbixAgentModule(BaseModule):
    id = "zabbix-agent"
    title = "Zabbix agent"
    description = "Агент мониторинга Zabbix"
    packages = {
        "dnf": ["zabbix-agent"],
        "apt": ["zabbix-agent"],
        "default": ["zabbix-agent"],
    }
    service = "zabbix-agent"

    def __init__(self):
        # ALT: zabbix_agentd, Debian: zabbix-agent, часть пакетов: zabbix-agent2
        self.service = self.detect_service("zabbix-agent", "zabbix_agentd", "zabbix-agent2")

    config_paths = [CONFIG]
    ports = [(10050, "tcp")]
    topology_keys = ["ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        hostname = view.snapshot.system.hostname or "zabbix-client"
        if not valid_hostname(hostname):
            plan.warnings.append(f"Некорректное имя узла {hostname!r}: используется zabbix-client")
            hostname = "zabbix-client"
        plan.settings["server"] = "127.0.0.1"
        plan.settings["hostname"] = hostname
        plan.warnings.append("Сервер Zabbix не задан: --set zabbix-agent:server=<ip>")
        owner = view.port_owner(10050, "tcp")
        if owner and owner != "zabbix_agentd":
            plan.warnings.append(f"tcp/10050 уже слушает {owner}")
        plan.notes.append(f"Hostname: {plan.settings['hostname']}, порт 10050")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "server" not in s:
            return []
        server = str(s.get("server") or "").strip()
        hostname = str(s.get("hostname") or "").strip()
        if not valid_server(server):
            warning = f"Недопустимый адрес сервера Zabbix {server!r}: конфиг не формируется"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return []
        if not valid_hostname(hostname):
            warning = f"Недопустимое имя узла Zabbix {hostname!r}: конфиг не формируется"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return []
        block = f"""Server={server}
ServerActive={server}
Hostname={hostname}
"""
        return [FileChange(path=CONFIG, content=merge_managed_block(read_text(CONFIG), self.id, block),
                           reason="параметры Zabbix agent")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("zabbix_agentd", None, "проверка конфига в health (служба и порт)")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # юнит появляется только после установки пакета: выбираем его заново
        self.service = self.detect_service("zabbix-agent", "zabbix_agentd", "zabbix-agent2")
        return super().prepare_apply(plan)

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        return [validator.service(self.service), validator.tcp_port(10050)]
