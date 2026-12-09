"""NAT и forwarding: сделать машину шлюзом для локальных сетей.

План:
  * включить net.ipv4.ip_forward через /etc/sysctl.d (файл, сохраняется);
  * если активен firewalld (Fedora/ALT) — masquerade через firewall-cmd;
    иначе правила nftables в отдельной таблице inet ulim_nat (её можно
    удалить целиком при откате);
  * ничего не меняет адреса и маршруты интерфейсов;
  * требует подтверждения (DeploymentEngine), как и любой сетевой конфиг.
"""
from __future__ import annotations

from modules.base import BaseModule, CommandAction, FileChange, ModulePlan

SYSCTL = "/etc/sysctl.d/99-ulim-forward.conf"
NFT = "/etc/nftables.d/ulim-nat.nft"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class NatModule(BaseModule):
    id = "nat"
    title = "NAT / forwarding"
    description = "Шлюз: ip_forward + masquerade для локальных сетей"
    packages: dict[str, list[str]] = {}
    provides = ["nat", "gateway"]
    topology_keys = ["subnets", "gateways", "services"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        primary = view.primary_interface()
        if primary is None:
            plan.warnings.append("Нет маршрута по умолчанию: неясен внешний интерфейс для NAT")
        networks = [str(net) for net in view.used_networks() if net.version == 4]
        plan.settings["networks"] = networks
        plan.settings["egress"] = primary.name if primary else ""
        plan.settings["firewalld"] = view.service_active("firewalld")
        plan.notes.append("Внешний интерфейс: " + (primary.name if primary else "не определён"))
        plan.notes.append("Локальные сети для NAT: " + (", ".join(networks) or "нет"))
        if plan.settings["firewalld"]:
            plan.notes.append("firewalld активен: masquerade добавляется через firewall-cmd (--permanent)")
        else:
            plan.notes.append(f"firewalld не активен: правила nftables в {NFT}")
        plan.warnings.append("Это меняет сетевую роль машины (включает forwarding) — подтвердите осознанно")
        plan.commands = self._commands(plan)
        return plan

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        commands = []
        if plan.settings.get("firewalld"):
            commands += [
                CommandAction("включить masquerade", ["firewall-cmd", "--add-masquerade", "--permanent"],
                              rollback_argv=["firewall-cmd", "--remove-masquerade", "--permanent"]),
                CommandAction("перечитать правила firewalld", ["firewall-cmd", "--reload"]),
            ]
        else:
            commands += [
                CommandAction("загрузить правила NAT", ["nft", "-f", NFT],
                              rollback_argv=["nft", "delete", "table", "inet", "ulim_nat"]),
            ]
        commands.append(CommandAction("применить sysctl", ["sysctl", "-p", SYSCTL]))
        return commands

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "networks" not in s:
            return []
        files = [FileChange(
            path=SYSCTL,
            content=HEADER + "net.ipv4.ip_forward = 1\n",
            reason="включение forwarding",
        )]
        if not s.get("firewalld"):
            lines = [HEADER.rstrip(), "table inet ulim_nat {", "  chain postrouting {",
                     "    type nat hook postrouting priority srcnat; policy accept;"]
            for network in s["networks"]:
                lines.append(f"    ip saddr {network} masquerade")
            lines += ["  }", "}"]
            files.append(FileChange(path=NFT, content="\n".join(lines) + "\n",
                                    reason="правила masquerade"))
        return files

    def validate_static(self, files: list[FileChange]):
        from modules.base import CheckResult

        if not self.tool("nft") and any(f.path == NFT for f in files):
            return [CheckResult("nft -c", None, "nftables не установлен")]
        results = []
        nft = next((f for f in files if f.path == NFT), None)
        if nft is not None:
            import tempfile
            from pathlib import Path

            with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as fh:
                fh.write(nft.content)
                tmp = fh.name
            try:
                out = self.run(["nft", "-c", "-f", tmp])
            finally:
                Path(tmp).unlink(missing_ok=True)
            results.append(CheckResult("nft -c", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[-300:]))
        return results

    def health(self, plan: ModulePlan | None = None):
        from core.system import run
        from modules.base import CheckResult

        results = []
        out = run(["sysctl", "-n", "net.ipv4.ip_forward"], timeout=5)
        results.append(CheckResult("ip_forward", out.stdout.strip() == "1", out.stdout.strip()))
        if plan and plan.settings.get("firewalld"):
            out = run(["firewall-cmd", "--query-masquerade"], timeout=10)
            results.append(CheckResult("firewalld masquerade", out.returncode == 0, out.stdout.strip()))
        elif self.tool("nft"):
            out = run(["nft", "list", "table", "inet", "ulim_nat"], timeout=10)
            results.append(CheckResult("таблица ulim_nat", out.returncode == 0,
                                       out.stderr.strip()[:200]))
        return results
