"""firewalld: межсетевой экран Fedora/ALT (альтернатива ufw).

План:
  * порты берутся из реальных служб: SSH из sshd, плюс порты всех модулей плана
    (consumes_planned_ports);
  * уже открытые порты повторно не добавляются (firewall-cmd --query-port);
  * правила добавляются permanent + reload; у каждой команды есть обратная;
  * ufw и firewalld несовместимы (конфликт в каталоге).
"""
from __future__ import annotations

from core.system import run
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan


class FirewalldModule(BaseModule):
    id = "firewalld"
    title = "firewalld"
    description = "Межсетевой экран firewalld"
    packages = {"dnf": ["firewalld"], "apt": ["firewalld"], "default": ["firewalld"]}
    service = "firewalld"
    provides = ["firewall"]
    conflicts = ["ufw"]
    topology_keys = ["ports", "services"]
    consumes_planned_ports = True

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        zone = "public"
        out = run(["firewall-cmd", "--get-default-zone"], timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            zone = out.stdout.strip()
        plan.settings["zone"] = zone
        ports = {(view.ssh_port(), "tcp", "ssh")}
        for (proto, port), owner in sorted(view.planned_ports.items()):
            ports.add((port, proto, owner))
        plan.settings["ports"] = [
            {"port": port, "proto": proto, "owner": owner}
            for port, proto, owner in sorted(ports)
        ]
        plan.notes.append(f"Зона: {zone}")
        plan.notes.append(
            "Открыть: " + ", ".join(f"{p['port']}/{p['proto']} ({p['owner']})" for p in plan.settings["ports"])
        )
        for item in plan.settings["ports"]:
            spec = f"{item['port']}/{item['proto']}"
            if run(["firewall-cmd", "--zone", zone, "--query-port", spec], timeout=10).returncode == 0:
                continue
            plan.commands.append(CommandAction(
                f"открыть {spec} ({item['owner']})",
                ["firewall-cmd", "--zone", zone, "--add-port", spec, "--permanent"],
                rollback_argv=["firewall-cmd", "--zone", zone, "--remove-port", spec, "--permanent"],
            ))
        plan.commands.append(CommandAction("применить правила", ["firewall-cmd", "--reload"]))
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        return []  # firewalld настраивается командами

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("firewalld")]
        out = run(["firewall-cmd", "--state"], timeout=10)
        results.append(CheckResult("firewall-cmd --state", out.returncode == 0,
                                   (out.stdout or out.stderr).strip()))
        if plan:
            zone = plan.settings.get("zone", "public")
            for item in plan.settings.get("ports", []):
                spec = f"{item['port']}/{item['proto']}"
                ok = run(["firewall-cmd", "--zone", zone, "--query-port", spec], timeout=10).returncode == 0
                results.append(CheckResult(f"порт {spec}", ok, f"зона {zone}"))
        return results
