"""OpenVPN: VPN-сервер.

План:
  * VPN-подсеть выбирается свободной в 10.8.0.0/16 (без пересечения с локальными);
  * PKI (CA, серверный ключ/сертификат, tls-crypt) создаётся командами, если её
    ещё нет: ключи без пароля, только для учебного стенда;
  * клиентам раздаются маршруты к локальным сетям через push route;
  * конфиг /etc/openvpn/ulim.conf, служба openvpn@ulim.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

CONFIG = "/etc/openvpn/ulim.conf"
PKI_DIR = "/etc/openvpn/ulim"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


class OpenvpnModule(BaseModule):
    id = "openvpn"
    title = "OpenVPN"
    description = "VPN-сервер OpenVPN"
    packages = {"dnf": ["openvpn"], "apt": ["openvpn"], "default": ["openvpn"]}
    service = "openvpn@ulim"
    config_paths = [CONFIG]
    provides = ["vpn"]
    ports = [(1194, "udp")]
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        subnet = view.free_subnet("10.8.0.0/16", 24)
        if subnet is None:
            plan.conflicts.append(Conflict(
                "no-free-subnet", "critical", "Нет свободной VPN-подсети /24 в 10.8.0.0/16",
            ))
            return plan
        owner = view.port_owner(1194, "udp")
        if owner and owner != "openvpn":
            plan.conflicts.append(Conflict(
                "port-conflict", "critical", f"udp/1194 занят ({owner})",
            ))
        plan.settings.update({
            "subnet": str(subnet),
            "pki_dir": PKI_DIR,
            "lan_routes": [str(net) for net in view.used_networks() if net.version == 4],
        })
        pki_ready = all(
            (Path(PKI_DIR) / name).exists()
            for name in ("ca.crt", "server.crt", "server.key", "tc.key")
        )
        plan.settings["pki_ready"] = pki_ready
        plan.notes.append(f"VPN-подсеть: {subnet} (свободна)")
        if pki_ready:
            plan.notes.append(f"PKI уже есть в {PKI_DIR}: не пересоздаётся")
        else:
            plan.warnings.append(
                f"PKI будет создана командами в {PKI_DIR} (CA без пароля, учебный стенд)"
            )
            plan.commands = self._pki_commands()
        plan.service_actions = ["enable", "restart"]
        return plan

    def _pki_commands(self) -> list[CommandAction]:
        d = PKI_DIR
        return [
            CommandAction(f"создать каталог {d}", ["mkdir", "-p", d]),
            CommandAction("корневой CA", [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt", "-subj", "/CN=ULIM-CA",
            ]),
            CommandAction("ключ сервера", [
                "openssl", "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", f"{d}/server.key", "-out", f"{d}/server.csr",
                "-subj", "/CN=openvpn-server",
            ]),
            CommandAction("сертификат сервера", [
                "openssl", "x509", "-req", "-in", f"{d}/server.csr",
                "-CA", f"{d}/ca.crt", "-CAkey", f"{d}/ca.key", "-CAcreateserial",
                "-out", f"{d}/server.crt", "-days", "3650",
            ]),
            CommandAction("tls-crypt ключ", ["openvpn", "--genkey", "secret", f"{d}/tc.key"]),
        ]

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "subnet" not in s:
            return []
        subnet = ipaddress.ip_network(s["subnet"])
        lines = [
            HEADER.rstrip(),
            "port 1194",
            "proto udp",
            "dev tun",
            "topology subnet",
            f"server {subnet.network_address} {subnet.netmask}",
            f"ca {s['pki_dir']}/ca.crt",
            f"cert {s['pki_dir']}/server.crt",
            f"key {s['pki_dir']}/server.key",
            f"tls-crypt {s['pki_dir']}/tc.key",
            "dh none",
            "keepalive 10 120",
            "persist-key",
            "persist-tun",
            "status /var/log/openvpn-status.log",
            "verb 3",
        ]
        for network in s["lan_routes"]:
            net = ipaddress.ip_network(network)
            lines.append(f'push "route {net.network_address} {net.netmask}"')
        return [FileChange(path=CONFIG, content="\n".join(lines) + "\n", reason="конфигурация OpenVPN")]

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        if not self.tool("openvpn"):
            return [CheckResult("openvpn", None, "OpenVPN не установлен")]
        return [CheckResult("openvpn --config", None, "проверка после создания PKI (health)")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("openvpn@ulim")]
        results.append(validator.udp_listener(1194))
        return results
