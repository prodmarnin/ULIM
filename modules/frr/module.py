"""FRR: базовая маршрутизация и OSPF только по подтверждению.

Что делает модуль:
  * находит UP-интерфейсы с IPv4 и существующие маршруты;
  * пишет базовый /etc/frr/frr.conf (hostname, логирование, zebra/staticd);
  * предлагает сети для OSPF, но НЕ включает OSPF без явного подтверждения
    (enable_ospf=False по умолчанию; включается ключом --ospf в CLI);
  * не меняет ip_forward и не трогает существующие маршруты.
"""
from __future__ import annotations

import ipaddress
import re
import tempfile
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, read_text

CONFIG = "/etc/frr/frr.conf"
DAEMONS = "/etc/frr/daemons"
HEADER = "! Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def ospf_candidates(view) -> list[str]:  # noqa: ANN001
    """Подсети, которые имеет смысл анонсировать по OSPF (все глобальные IPv4)."""
    nets = []
    for iface in view.interfaces():
        if iface.kind == "loopback":
            continue
        # у wireguard/tun состояние UNKNOWN при поднятом линке: не отбрасываем
        if not iface.up and iface.state != "UNKNOWN":
            continue
        for addr in iface.ipv4():
            if addr.scope == "global" and str(addr.network) not in nets:
                nets.append(str(addr.network))
    return nets


class FrrModule(BaseModule):
    id = "frr"
    title = "FRR"
    description = "Маршрутизация (zebra, staticd, OSPF по подтверждению)"
    packages = {"dnf": ["frr"], "apt": ["frr"], "default": ["frr"]}
    service = "frr"
    config_paths = [CONFIG]
    provides = ["routing"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["subnets", "gateways", "routes"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        ifaces = [i for i in view.interfaces() if i.up and i.kind != "loopback"]
        if not ifaces:
            plan.conflicts.append(Conflict(
                "no-interfaces", "critical", "Нет UP-интерфейсов для маршрутизации",
            ))
            return plan
        plan.settings["interfaces"] = [i.name for i in ifaces]
        plan.settings["tunnel_interfaces"] = [
            i.name for i in view.interfaces()
            if i.kind in ("wireguard", "tun", "tunnel", "vti")
            and any(a.scope == "global" for a in i.ipv4())
        ]
        plan.settings["networks"] = ospf_candidates(view)
        # router-id должен быть уникальным в домене OSPF: одинаковый
        # NAT-адрес на всех машинах не давал установить соседство.
        # Приоритет: туннель, затем LAN без маршрута по умолчанию, затем остальные.
        primary = view.primary_interface()
        primary_name = primary.name if primary else ""
        tunnel_names = set(plan.settings["tunnel_interfaces"])

        def rid_rank(iface) -> tuple[int, int]:
            if iface.name in tunnel_names:
                return (0, 0)
            return (1 if iface.name != primary_name else 2, 0)

        ordered = sorted(
            (i for i in ifaces if any(a.scope == "global" for a in i.ipv4())),
            key=rid_rank,
        )
        addresses = [a.address for i in ordered for a in i.ipv4() if a.scope == "global"]
        plan.settings["router_id"] = addresses[0] if addresses else "0.0.0.0"
        plan.settings["enable_ospf"] = False
        plan.settings["hostname"] = view.snapshot.system.hostname
        plan.settings["default_gateway"] = view.default_gateway()
        plan.notes.append("Интерфейсы: " + ", ".join(plan.settings["interfaces"]))
        if plan.settings["networks"]:
            plan.notes.append(
                "OSPF предложен для сетей: " + ", ".join(plan.settings["networks"])
                + " (не включается без подтверждения: --set frr:enable_ospf=true)"
            )
        if plan.settings["default_gateway"]:
            plan.notes.append(f"Маршрут по умолчанию через {plan.settings['default_gateway']}")
        if not view.port_free(89, "tcp"):
            plan.notes.append(f"tcp/89 уже слушается ({view.port_owner(89, 'tcp')}): OSPF уже работает")
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "interfaces" not in s:
            return []
        interfaces = s.get("interfaces")
        networks = s.get("networks")
        if not isinstance(interfaces, list) or not isinstance(networks, list):
            plan.warnings.append("Недопустимые interfaces/networks FRR: конфиг не формируется")
            return []
        hostname = str(s.get("hostname") or "ulim")
        router_id = str(s.get("router_id") or "0.0.0.0")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", hostname):
            plan.warnings.append(f"Недопустимый hostname FRR {hostname!r}")
            return []
        try:
            ipaddress.ip_address(router_id)
        except ValueError:
            plan.warnings.append(f"Недопустимый router-id FRR {router_id!r}")
            return []
        for iface in interfaces:
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", str(iface)):
                plan.warnings.append(f"Недопустимое имя интерфейса FRR {iface!r}")
                return []
        for net in networks:
            try:
                ipaddress.ip_network(str(net), strict=False)
            except ValueError:
                plan.warnings.append(f"Недопустимая сеть FRR {net!r}")
                return []
        lines = [HEADER.rstrip(), "frr defaults traditional",
                 f"hostname {hostname}",
                 "log syslog informational",
                 "service integrated-vtysh-config",
                 "!", "! zebra: интерфейсы видны FRR, адреса не меняются"]
        tunnels = set(s.get("tunnel_interfaces") or []) if isinstance(s.get("tunnel_interfaces"), list) else set()
        for name in interfaces:
            lines.append(f"interface {name}")
            if name in tunnels:
                # поверх туннелей OSPF лучше в point-to-point: без выбора DR/BDR
                lines.append(" ip ospf network point-to-point")
            lines.append("!")
        lines += ["! ip_forward не меняется: это отдельное решение админа", ""]
        if s.get("enable_ospf") and networks:
            lines += ["router ospf", " ospf router-id " + router_id]
            for net in networks:
                lines.append(f" network {ipaddress.ip_network(str(net), strict=False)} area 0")
            lines.append("!")
        return [FileChange(path=CONFIG, content="\n".join(lines) + "\n",
                           reason="базовая конфигурация FRR")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        # Если OSPF включен, нужно включить ospfd в daemons
        if plan.settings.get("enable_ospf"):
            files = self.render(plan)
            # Проверяем, есть ли файл daemons и включен ли ospfd
            daemons_content = read_text(DAEMONS)
            if "ospfd=no" in daemons_content:
                # Заменяем ospfd=no на ospfd=yes
                new_content = daemons_content.replace("ospfd=no", "ospfd=yes")
                files.append(FileChange(
                    path=DAEMONS,
                    content=new_content,
                    reason="включение ospfd для OSPF"
                ))
            return files
        return self.render(plan)

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        vtysh = self.tool("vtysh")
        if not vtysh:
            return [CheckResult("vtysh --dryrun", None, "FRR не установлен (проверка после установки)")]
        conf = next((f for f in files if f.path == CONFIG), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([vtysh, "--dryrun", "-f", tmp])
            if out.returncode == 127 or "invalid option" in (out.stderr or "").lower():
                return [CheckResult("vtysh --dryrun", None, "vtysh без поддержки --dryrun")]
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("vtysh --dryrun", out.returncode == 0, (out.stdout + out.stderr).strip()[:500])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("frr")]
        if self.tool("vtysh"):
            out = self.run(["vtysh", "-c", "show version"])
            results.append(CheckResult("vtysh отвечает", out.returncode == 0,
                                       out.stdout.splitlines()[0] if out.stdout else out.stderr.strip()))
        if plan and plan.settings.get("enable_ospf"):
            results.append(CheckResult(
                "OSPF (proto 89)", None, "проверяется вручную: ip proto 89 не слушается как порт"))
        return results
