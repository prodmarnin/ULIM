"""Postfix: почтовый сервер (SMTP).

План:
  * myhostname/myorigin/mydomain берутся из реального FQDN машины;
  * mynetworks включает локальные подсети (клиенты стенда могут отправлять почту);
  * существующие значения сохраняются в обратных командах (откат возможен);
  * проверка: postfix check; служба проверяется в health.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.system import run
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan, read_text


class PostfixModule(BaseModule):
    id = "postfix"
    title = "Postfix"
    description = "Почтовый сервер (SMTP)"
    packages = {"dnf": ["postfix"], "apt": ["postfix"], "default": ["postfix"]}
    service = "postfix"
    provides = ["mail"]
    ports = [(25, "tcp")]
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        hostname = view.snapshot.system.hostname
        domain = hostname.split(".", 1)[1] if "." in hostname else "lan"
        # mynetworks — только локальные сети. used_networks() отдаёт и подсеть
        # внешнего интерфейса: postfix по умолчанию содержит permit_mynetworks,
        # и такой mynetworks делал из сервера открытый релей для сети провайдера.
        primary = view.primary_interface()
        primary_name = primary.name if primary else ""
        networks = []
        for iface in view.interfaces():
            if iface.kind == "loopback" or iface.name == primary_name:
                continue
            for net in iface.subnets():
                text = str(net)
                if net.version == 4 and text not in networks:
                    networks.append(text)
        mynetworks = " ".join(["127.0.0.0/8", *networks]).strip()
        if not networks:
            plan.warnings.append(
                "Локальных подсетей не найдено: mynetworks только 127.0.0.0/8 — "
                "клиенты стенда не смогут отправлять почту"
            )
        desired = {
            "myhostname": hostname,
            "mydomain": domain,
            "myorigin": "$myhostname",
            "inet_interfaces": "all",
            "mynetworks": mynetworks.strip(),
        }
        plan.commands[:] = []
        plan.settings.update(desired)
        plan.notes.append(f"Имя сервера: {hostname}, домен {domain}")
        plan.notes.append(f"mynetworks: {mynetworks.strip()}")
        plan.warnings.append("inet_interfaces=all открывает SMTP на всех интерфейсах")
        plan.commands[:] = self._build_commands(plan)
        plan.service_actions = ["enable", "restart"]
        return plan

    def _build_commands(self, plan: ModulePlan) -> list[CommandAction]:
        desired = {
            "myhostname": plan.settings.get("myhostname", ""),
            "mydomain": plan.settings.get("mydomain", ""),
            "myorigin": plan.settings.get("myorigin", "$myhostname"),
            "inet_interfaces": plan.settings.get("inet_interfaces", "all"),
            "mynetworks": plan.settings.get("mynetworks", "127.0.0.0/8"),
        }
        commands: list[CommandAction] = []
        have_postconf = self.tool("postconf") is not None
        for key, value in desired.items():
            if any(ch in str(value) for ch in ("\n", "\r", "\x00")):
                plan.warnings.append(f"Недопустимое значение postfix {key}: перевод строки")
                continue
            old = ""
            if have_postconf:
                old = run(["postconf", "-h", key], timeout=10).stdout.strip()
                if old == value:
                    continue
            rollback = (
                ["postconf", "-e", f"{key} = {old}"] if old
                else ["postconf", "-X", key]
            )
            commands.append(CommandAction(
                f"postconf -e {key}={value}", ["postconf", "-e", f"{key} = {value}"],
                rollback_argv=rollback,
            ))
        return commands

    def prepare_apply(self, plan: ModulePlan) -> list:
        # после установки пакета postconf уже доступен: пересобираем команды,
        # чтобы сохранить старые значения для отката
        plan.commands[:] = self._build_commands(plan)
        plan.service_actions = ["enable", "restart"]
        return super().prepare_apply(plan)

    def render(self, plan: ModulePlan) -> list:
        # main.cf правится postconf (команды с откатом). Но master.cf в ALT
        # содержит закомментированный «smtp inet»: master не слушает tcp/25,
        # пока строку не включить. Пишем файл через транзакцию (бэкап/откат).
        master = Path("/etc/postfix/master.cf")
        if not master.is_file():
            return []
        text = read_text(master)
        if re.search(r"^smtp\s+inet\b", text, re.MULTILINE):
            return []
        fixed = re.sub(r"^#smtp(\s+)inet\b", r"smtp\1inet", text, flags=re.MULTILINE)
        if fixed == text:
            return []
        return [FileChange(path=str(master), content=fixed,
                           reason="включить сетевой приём smtp (master.cf)")]

    def validate_static(self, files: list) -> list[CheckResult]:
        binary = self.tool("postfix")
        if not binary:
            return [CheckResult("postfix check", None, "Postfix не установлен")]
        out = self.run([binary, "check"])
        return [CheckResult("postfix check", out.returncode == 0, (out.stdout + out.stderr).strip()[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("postfix"), validator.tcp_port(25)]
        if self.tool("postfix"):
            out = self.run(["postfix", "check"], timeout=15)
            detail = (out.stdout or out.stderr).strip()
            results.append(CheckResult("postfix check", out.returncode == 0, detail[-300:]))
        return results
