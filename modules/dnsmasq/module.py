"""dnsmasq: DNS + DHCP сервер для локальной сети.

План строится на фактической топологии:
  * LAN-интерфейс выбирается из UP-интерфейсов с IPv4 (без ролей);
  * подсеть, адрес и маска берутся из интерфейса;
  * диапазон DHCP ищется в верхней части подсети и не пересекается
    со своими адресами, шлюзом и соседями из ARP;
  * проверяются конфликты: другой DHCP (udp/67), занятый DNS (53);
  * upstream DNS берётся из реальных DNS системы (кроме stub 127.0.0.53).
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from core.topology import Conflict
from modules.base import BaseModule, CheckResult, FileChange, ModulePlan, find_free_range

CONFIG = "/etc/dnsmasq.d/ulim-dnsmasq.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def saved_upstream_dns() -> list[str]:
    """Upstream-серверы из уже управляемого конфига dnsmasq.

    После первого применения дистрибутив может переключить /etc/resolv.conf
    на 127.0.0.1 (сам dnsmasq); тогда повторный план не должен терять
    внешние DNS-серверы и создавать петлю.
    """
    try:
        existing = Path(CONFIG).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    result: list[str] = []
    for line in existing.splitlines():
        stripped = line.strip()
        if not stripped.startswith("server="):
            continue
        value = stripped.split("=", 1)[1].strip()
        if not value or "/" in value:
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        if value not in result:
            result.append(value)
    return result


def _validate_render_settings(s: dict, plan: ModulePlan) -> bool:
    def bad(message: str) -> bool:
        if message not in plan.warnings:
            plan.warnings.append(message)
        return False

    iface = str(s.get("interface") or "")
    if not IFACE_RE.match(iface) or iface.startswith(("-", ".")):
        return bad(f"Недопустимый интерфейс dnsmasq {iface!r}: конфиг не формируется")
    try:
        network = ipaddress.ip_network(str(s.get("subnet") or ""), strict=False)
        address = ipaddress.ip_address(str(s.get("address") or ""))
    except ValueError:
        return bad("Недопустимые subnet/address dnsmasq: конфиг не формируется")
    if network.version != 4 or address not in network:
        return bad("subnet/address dnsmasq вне допустимого диапазона")
    domain = str(s.get("domain") or "")
    if not HOST_RE.match(domain) or ".." in domain:
        return bad(f"Недопустимый domain dnsmasq {domain!r}: конфиг не формируется")
    if s.get("dhcp_start") or s.get("dhcp_end"):
        for key in ("dhcp_start", "dhcp_end"):
            if not s.get(key):
                continue
            try:
                value = ipaddress.ip_address(str(s[key]))
            except ValueError:
                return bad(f"Недопустимый адрес {key} dnsmasq")
            if value not in network:
                return bad(f"{key} вне подсети dnsmasq")
    forward_zone = str(s.get("forward_zone") or "")
    forward_dns = str(s.get("forward_dns") or "")
    if forward_zone or forward_dns:
        if not (forward_zone and forward_dns) or not HOST_RE.match(forward_zone):
            return bad("Недопустимые forward_zone/forward_dns dnsmasq")
        try:
            ipaddress.ip_address(forward_dns)
        except ValueError:
            if not HOST_RE.match(forward_dns):
                return bad("Недопустимый forward_dns dnsmasq")
    for server in s.get("upstream_dns") or []:
        try:
            ipaddress.ip_address(str(server))
        except ValueError:
            return bad(f"Недопустимый upstream DNS {server!r}")
    return True


class DnsmasqModule(BaseModule):
    id = "dnsmasq"
    title = "dnsmasq"
    description = "DNS + DHCP сервер для локальной сети"
    packages = {"dnf": ["dnsmasq"], "apt": ["dnsmasq"], "default": ["dnsmasq"]}
    service = "dnsmasq"
    config_paths = [CONFIG]
    provides = ["dns", "dhcp"]
    ports = [(53, "udp"), (53, "tcp"), (67, "udp")]
    topology_keys = ["subnets", "ports", "dhcp", "gateways", "dns"]

    # -- анализ ------------------------------------------------------
    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        candidates = view.lan_candidates()
        if not candidates:
            plan.conflicts.append(Conflict(
                "no-lan-interface", "critical",
                "Не найден UP-интерфейс с глобальным IPv4-адресом: DHCP/DNS не к чему привязать",
            ))
            return plan
        iface = candidates[0]
        # Если ARP-соседи есть только на одном кандидате, это и есть сеть,
        # где обслуживаются клиенты (на роутере первый интерфейс может быть
        # внешним — в тесте на ALT dnsmasq встал на адрес в сторону ISP).
        counts = {
            cand.name: len(view.snapshot.neighbours_for(cand.name))
            for cand in candidates
        }

        primary = view.snapshot.primary_interface()
        default_name = primary.name if primary else ""

        def rank(cand) -> tuple[int, int, int]:
            try:
                cidr = next(a.cidr for a in cand.ipv4() if a.scope == "global")
                size = ipaddress.ip_network(cidr, strict=False).num_addresses
            except (StopIteration, ValueError):
                size = 0
            # DHCP обслуживает клиентов: интерфейс с маршрутом по умолчанию
            # (в сторону провайдера) не LAN; затем соседи и размер подсети.
            return (0 if cand.name == default_name else 1, counts[cand.name], size)

        iface = max(candidates, key=rank)
        if counts[iface.name]:
            plan.assumptions.append(
                f"LAN-интерфейс выбран как {iface.name}: на нём {counts[iface.name]} ARP-сосед(ей)"
            )
        else:
            plan.assumptions.append(
                f"LAN-интерфейс выбран как {iface.name} (самая большая подсеть среди UP с IPv4). "
                "Если это не так, можно переопределить: --set dnsmasq:interface=... "
                "--set dnsmasq:address=... --set dnsmasq:subnet=..."
            )
        iface_v4 = [a for a in iface.ipv4() if a.scope == "global"]
        if not iface_v4:
            plan.conflicts.append(Conflict(
                "no-ipv4", "critical", f"У {iface.name} нет глобального IPv4-адреса",
            ))
            return plan
        address = iface_v4[0]
        network = ipaddress.ip_network(address.cidr, strict=False)
        plan.settings.update({
            "interface": iface.name,
            "address": address.address,
            "subnet": str(network),
            "netmask": str(network.netmask),
        })
        domain = view.snapshot.system.hostname.split(".", 1)[1] if "." in view.snapshot.system.hostname else "lan"
        plan.settings["domain"] = domain
        # форвард зоны на другой DNS (например, домен AD живёт на DC)
        plan.settings.setdefault("forward_zone", "")
        plan.settings.setdefault("forward_dns", "")

        # диапазон DHCP
        reserved = view.occupied_addresses(iface.name)
        reserved.add(address.address)
        reserved.update(view.gateways())
        plan.settings["reserved"] = sorted(reserved)
        dhcp_range = find_free_range(network, reserved)
        if dhcp_range:
            plan.settings["dhcp_start"], plan.settings["dhcp_end"] = str(dhcp_range[0]), str(dhcp_range[1])
            plan.notes.append(f"Диапазон DHCP: {dhcp_range[0]}–{dhcp_range[1]} (вне своих адресов и шлюзов)")
        else:
            plan.warnings.append("Не удалось найти свободный диапазон DHCP в подсети")

        # upstream DNS
        upstream = view.upstream_dns()
        if not upstream:
            saved = saved_upstream_dns()
            if saved:
                upstream = saved
                plan.notes.append(
                    "Upstream DNS сохранён из существующего конфига: " + ", ".join(upstream)
                )
        plan.settings["upstream_dns"] = upstream
        if not upstream:
            plan.warnings.append(
                "Внешние DNS-серверы не обнаружены: dnsmasq будет читать /etc/resolv.conf как есть"
            )

        # конфликты
        if view.has_dhcp_server():
            owner = view.dhcp_owner() or "неизвестный процесс"
            if owner != "dnsmasq":
                plan.conflicts.append(Conflict(
                    "dhcp-conflict", "warning",
                    f"DHCP уже слушает udp/67 ({owner}): нельзя вешать второй DHCP на ту же сеть",
                ))
            else:
                plan.notes.append("DHCP уже обслуживает dnsmasq: конфигурация будет обновлена")
        dns_owner = view.port_owner(53, "udp")
        if dns_owner and dns_owner != "dnsmasq":
            plan.conflicts.append(Conflict(
                "dns-port-conflict", "warning",
                f"udp/53 занят ({dns_owner}): если это systemd-resolved stub на 127.0.0.53, "
                "bind-interfaces на LAN-адресе обычно не конфликтует; проверьте после запуска",
            ))
        if not view.port_free(53, "tcp") and view.port_owner(53, "tcp") not in ("dnsmasq", ""):
            plan.warnings.append(f"tcp/53 занят: {view.port_owner(53, 'tcp')}")

        plan.service_actions = ["enable", "restart"]
        plan.notes.append(f"DNS для клиентов: {address.address}")
        plan.notes.append(f"Шлюз для клиентов: {address.address}")
        return plan

    # -- конфигурация -----------------------------------------------
    def render(self, plan: ModulePlan) -> list[FileChange]:
        if "interface" not in plan.settings:
            return []
        s = plan.settings
        if not _validate_render_settings(s, plan):
            return []
        lines = [HEADER.rstrip(), f"# подсеть {s['subnet']}, интерфейс {s['interface']}", ""]
        lines += [
            f"interface={s['interface']}",
            "bind-interfaces",
            "domain-needed",
            "bogus-priv",
            f"domain={s['domain']}",
            "dhcp-authoritative",
            "log-dhcp",
        ]
        if s.get("dhcp_start") and s.get("dhcp_end"):
            try:
                netmask = str(ipaddress.ip_network(s["subnet"], strict=False).netmask)
            except ValueError:
                netmask = s.get("netmask", "255.255.255.0")
            lines.append(
                f"dhcp-range={s['dhcp_start']},{s['dhcp_end']},{netmask},12h"
            )
        lines += [
            f"dhcp-option=option:router,{s['address']}",
            f"dhcp-option=option:dns-server,{s['address']}",
        ]
        if s.get("forward_zone") and s.get("forward_dns"):
            lines.append(f"server=/{s['forward_zone']}/{s['forward_dns']}")
        upstream = s.get("upstream_dns") or []
        if upstream:
            lines.append("no-resolv")
            lines += [f"server={server}" for server in upstream]
        else:
            lines.append("# upstream DNS не задан: используются серверы из /etc/resolv.conf")
        return [FileChange(path=CONFIG, content="\n".join(lines) + "\n", reason="DNS/DHCP конфигурация dnsmasq")]

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        """Пересчитать DHCP-диапазон после --set subnet/address/interface.

        analyze() считает диапазон до применения --set, поэтому если старый
        диапазон не входит в новую подсеть (или не задан), ищем заново.
        """
        s = plan.settings
        if "subnet" in s:
            try:
                network = ipaddress.ip_network(str(s["subnet"]), strict=False)
            except ValueError:
                network = None
            if network is not None:
                inside = False
                try:
                    start = ipaddress.ip_address(str(s.get("dhcp_start") or ""))
                    end = ipaddress.ip_address(str(s.get("dhcp_end") or ""))
                    inside = (start in network and end in network
                              and s.get("dhcp_start") and s.get("dhcp_end"))
                except ValueError:
                    inside = False
                if not inside:
                    reserved = set(s.get("reserved") or [])
                    if s.get("address"):
                        reserved.add(s["address"])
                    found = find_free_range(network, reserved)
                    if found:
                        s["dhcp_start"], s["dhcp_end"] = str(found[0]), str(found[1])
                    else:
                        s.pop("dhcp_start", None)
                        s.pop("dhcp_end", None)
        files = self.render(plan)
        plan.files = files
        return files

    # -- проверки ---------------------------------------------------
    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        binary = self.tool("dnsmasq")
        if not binary:
            return [CheckResult("dnsmasq --test", None, "dnsmasq не установлен (проверка после установки)")]
        conf = next((f for f in files if f.path.endswith(".conf")), None)
        if conf is None:
            return []
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(conf.content)
            tmp = fh.name
        try:
            out = self.run([binary, "--test", "-C", tmp])
        finally:
            Path(tmp).unlink(missing_ok=True)
        return [CheckResult("dnsmasq --test", out.returncode == 0, (out.stdout + out.stderr).strip())]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        results = [validator.service("dnsmasq")]
        results.append(validator.udp_listener(53))
        if plan and "interface" in plan.settings:
            address = plan.settings["address"]
            results.append(validator.interface_addr(plan.settings["interface"], address))
            results.append(validator.dns(address, "localhost", allow_nxdomain=True))
            if plan.settings.get("dhcp_start") and plan.settings.get("dhcp_end"):
                results.append(validator.udp_listener(67))
        return results
