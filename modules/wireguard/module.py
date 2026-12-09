"""WireGuard: VPN-сервер с автоматическим выбором подсети и порта.

План:
  * подсеть выбирается в 10.66.0.0/16 первой свободной /24, без пересечения
    с локальными сетями и другими VPN-конфигами;
  * UDP-порт — первый свободный из 51820..51900;
  * ключи читаются из конфигов, если уже настроено, иначе генерируются
    `wg genkey` (при отсутствии wireguard-tools конфиг готовится после
    установки пакетов — prepare_apply);
  * NAT/forwarding не включаются автоматически: это отдельное решение.
"""
from __future__ import annotations

import ipaddress
import tempfile
from pathlib import Path

from modules.base import BaseModule, CheckResult, FileChange, ModulePlan

WG_DIR = Path("/etc/wireguard")
IFACE = "ulim0"
SERVER_CONF = "/etc/wireguard/ulim0.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"


def generate_keypair(wg: str = "wg") -> tuple[str, str] | None:
    """Приватный и публичный ключи WireGuard (None, если инструмент недоступен)."""
    from core.system import run

    private = run([wg, "genkey"], timeout=10)
    if private.returncode != 0 or not private.stdout.strip():
        return None
    public = run([wg, "pubkey"], timeout=10, input_text=private.stdout)
    if public.returncode != 0 or not public.stdout.strip():
        return None
    return private.stdout.strip(), public.stdout.strip()


def _read_key(path: Path) -> tuple[str, str] | None:
    """Ключи из конфига: PrivateKey и PublicKey (для повторных запусков)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    private = public = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PrivateKey"):
            private = line.split("=", 1)[1].strip()
        elif line.startswith("PublicKey"):
            public = line.split("=", 1)[1].strip()
    return (private, public) if private and public else None


class WireguardModule(BaseModule):
    id = "wireguard"
    title = "WireGuard"
    description = "VPN-сервер WireGuard"
    packages = {"dnf": ["wireguard-tools"], "apt": ["wireguard-tools"], "default": ["wireguard-tools"]}
    service = f"wg-quick@{IFACE}"
    config_paths = [SERVER_CONF]
    provides = ["vpn"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["subnets", "ports"]

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        subnet = view.free_subnet("10.66.0.0/16", 24)
        if subnet is None:
            plan.conflicts.append(__import__("core.topology", fromlist=["Conflict"]).Conflict(
                "no-free-subnet", "critical", "Нет свободной VPN-подсети /24 в 10.66.0.0/16",
            ))
            return plan
        server_ip = subnet.network_address + 1
        client_ip = subnet.network_address + 2
        port = view.free_udp_port(51820)
        primary = view.primary_interface()
        endpoint = ""
        if primary:
            v4 = [a for a in primary.ipv4() if a.scope == "global"]
            endpoint = v4[0].address if v4 else ""
        plan.settings.update({
            "interface": IFACE,
            "subnet": str(subnet),
            "server_ip": str(server_ip),
            "client_ip": str(client_ip),
            "listen_port": port,
            "endpoint": endpoint,
            "hostname": view.snapshot.system.hostname or "client",
        })
        plan.notes.append(f"VPN-подсеть: {subnet} (свободна, не пересекается с локальными сетями)")
        plan.notes.append(f"UDP-порт: {port}")
        if endpoint:
            plan.notes.append(f"Endpoint клиентов: {endpoint}:{port}")
            plan.assumptions.append(
                "Endpoint = адрес основного интерфейса; за NAT внешний адрес может отличаться"
            )
        else:
            plan.warnings.append("Не найден внешний IPv4: Endpoint клиента нужно указать вручную")
        plan.warnings.append("NAT/forwarding не включаются: при необходимости настройте отдельно")

        wg = self.tool("wg")
        if not wg:
            plan.warnings.append(
                "wireguard-tools не установлен: ключи и конфиги будут подготовлены после установки"
            )
            plan.settings["keys_pending"] = True
            return plan

        server_keys = _read_key(Path(SERVER_CONF)) or generate_keypair(wg)
        client_conf = WG_DIR / "clients" / f"{plan.settings['hostname']}.conf"
        client_keys = _read_key(client_conf) or generate_keypair(wg)
        if not server_keys or not client_keys:
            plan.warnings.append("Не удалось получить ключи WireGuard")
            plan.settings["keys_pending"] = True
            return plan
        plan.settings["server_private"], plan.settings["server_public"] = server_keys
        plan.settings["client_private"], plan.settings["client_public"] = client_keys
        plan.service_actions = ["enable", "restart"]
        return plan

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        if "subnet" not in s or s.get("keys_pending"):
            return []
        subnet = s["subnet"]
        client_name = f"{s['hostname']}"
        server = HEADER + f"""[Interface]
Address = {s['server_ip']}/24
ListenPort = {s['listen_port']}
PrivateKey = {s['server_private']}

[Peer]
# клиент {client_name}
PublicKey = {s['client_public']}
AllowedIPs = {s['client_ip']}/32
"""
        endpoint = f"{s['endpoint']}:{s['listen_port']}" if s.get("endpoint") else "ВАШ_ВНЕШНИЙ_IP:порт"
        client = HEADER + f"""[Interface]
Address = {s['client_ip']}/24
DNS = {s['server_ip']}
PrivateKey = {s['client_private']}

[Peer]
PublicKey = {s['server_public']}
Endpoint = {endpoint}
AllowedIPs = {subnet}
PersistentKeepalive = 25
"""
        return [
            FileChange(path=SERVER_CONF, content=server, mode=0o600, reason="конфиг сервера WireGuard"),
            FileChange(path=str(WG_DIR / "clients" / f"{client_name}.conf"), content=client,
                       mode=0o600, reason="конфиг клиента WireGuard"),
        ]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """После установки wireguard-tools дорисовать ключи и конфиги."""
        if not plan.settings.get("keys_pending"):
            return plan.files
        wg = self.tool("wg")
        if not wg:
            return plan.files
        plan.settings.pop("keys_pending", None)
        server_keys = _read_key(Path(SERVER_CONF)) or generate_keypair(wg)
        client_conf = WG_DIR / "clients" / f"{plan.settings['hostname']}.conf"
        client_keys = _read_key(client_conf) or generate_keypair(wg)
        if not server_keys or not client_keys:
            return plan.files
        plan.settings["server_private"], plan.settings["server_public"] = server_keys
        plan.settings["client_private"], plan.settings["client_public"] = client_keys
        return self.render(plan)

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        wg_quick = self.tool("wg-quick")
        if not wg_quick:
            return [CheckResult("wg-quick strip", None, "wireguard-tools не установлен")]
        conf = next((f for f in files if f.path == SERVER_CONF), None)
        if conf is None:
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([wg_quick, "strip", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("wg-quick strip", out.returncode == 0, (out.stdout + out.stderr).strip()[-300:])]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service(f"wg-quick@{IFACE}")]
        if self.tool("wg"):
            out = self.run(["wg", "show", IFACE])
            results.append(CheckResult(f"wg show {IFACE}", out.returncode == 0,
                                       out.stdout.splitlines()[0] if out.stdout else out.stderr.strip()))
        if plan and "listen_port" in plan.settings:
            results.append(validator.udp_listener(int(plan.settings["listen_port"])))
        if plan and "server_ip" in plan.settings:
            results.append(validator.interface_addr(IFACE, plan.settings["server_ip"]))
        return results
