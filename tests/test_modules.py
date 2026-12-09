"""Тесты модулей: выбор диапазона, планы dnsmasq/wireguard/nginx/ufw, зависимости."""
from __future__ import annotations

import ipaddress
import unittest

from core.dependency_manager import DependencyCycle, DependencyManager
from core.network_discovery import Interface, Listener, NetService
from core.topology import TopologyEngine, TopologyView
from modules.base import BaseModule
from modules.dnsmasq.module import DnsmasqModule, find_free_range
from modules.nginx.module import NginxModule, pick_web_port
from modules.ufw.module import UfwModule
from modules.wireguard.module import WireguardModule
from tests.helpers import default_route, lan_iface, make_snapshot


def make_view(snapshot) -> TopologyView:
    return TopologyView(TopologyEngine().build(snapshot), snapshot)


class FakeModule(BaseModule):
    def __init__(self, module_id: str, requires: list[str] | None = None):
        self.id = module_id
        self.title = module_id
        self.requires = requires or []

    def analyze(self, view):
        raise NotImplementedError

    def render(self, plan):
        return []


class DhcpRangeTest(unittest.TestCase):
    def test_range_avoids_reserved(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        start, end = find_free_range(net, {"192.168.1.1", "192.168.1.10", "192.168.1.254"})
        self.assertIn(start, net)
        self.assertIn(end, net)
        for reserved in ("192.168.1.1", "192.168.1.10", "192.168.1.254"):
            self.assertFalse(ipaddress.ip_address(reserved) >= start and ipaddress.ip_address(reserved) <= end,
                            f"{reserved} попадает в диапазон {start}-{end}")

    def test_tiny_network(self):
        net = ipaddress.ip_network("10.0.0.0/30")
        result = find_free_range(net, set(), size=100)
        self.assertIsNotNone(result)


class DnsmasqPlanTest(unittest.TestCase):
    def _view(self, **kwargs):
        return make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}, **kwargs))

    def test_plan_uses_real_subnet(self):
        view = self._view(dns_servers=["8.8.8.8", "127.0.0.53"])
        view.planned_ports = {}
        plan = DnsmasqModule().analyze(view)
        self.assertEqual(plan.settings["interface"], "eth0")
        self.assertEqual(plan.settings["subnet"], "192.168.10.0/24")
        self.assertEqual(plan.settings["netmask"], "255.255.255.0")
        self.assertIn("192.168.10.", plan.settings["dhcp_start"])
        self.assertEqual(plan.settings["upstream_dns"], ["8.8.8.8"])

    def test_dhcp_conflict_detected(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("udp", "0.0.0.0", 67, "dhcpd")],
        )
        plan = DnsmasqModule().analyze(make_view(snapshot))
        self.assertTrue(any(c.kind == "dhcp-conflict" for c in plan.conflicts))

    def test_dns_port_conflict(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("udp", "127.0.0.53", 53, "systemd-resolve")],
        )
        plan = DnsmasqModule().analyze(make_view(snapshot))
        self.assertTrue(any(c.kind == "dns-port-conflict" for c in plan.conflicts))


class WireguardPlanTest(unittest.TestCase):
    def test_free_subnet_skips_used(self):
        view = make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "10.66.0.0", prefix=24)}))
        subnet = view.free_subnet("10.66.0.0/16", 24)
        self.assertIsNotNone(subnet)
        self.assertNotEqual(subnet, ipaddress.ip_network("10.66.0.0/24"))

    def test_plan_picks_free_port(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("udp", "0.0.0.0", 51820, "other")],
        )
        view = make_view(snapshot)
        plan = WireguardModule().analyze(view)
        self.assertGreater(plan.settings["listen_port"], 51820)
        self.assertTrue(plan.settings["subnet"].startswith("10.66."))


class FrrPlanTest(unittest.TestCase):
    def test_router_id_is_host_address_not_network(self):
        from modules.frr.module import FrrModule

        view = make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}))
        plan = FrrModule().analyze(view)
        self.assertEqual(plan.settings["router_id"], "192.168.10.10")
        self.assertEqual(plan.settings["networks"], ["192.168.10.0/24"])
        self.assertFalse(plan.settings["enable_ospf"])  # OSPF только по подтверждению


class NginxPlanTest(unittest.TestCase):
    def test_port_choice(self):
        self.assertEqual(pick_web_port("", True)[0], 80)
        self.assertEqual(pick_web_port("nginx", False)[0], 80)
        self.assertEqual(pick_web_port("apache2", False)[0], 8080)

    def test_conflict_when_both_ports_busy(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("tcp", "0.0.0.0", 80, "apache2"), Listener("tcp", "0.0.0.0", 8080, "other")],
        )
        plan = NginxModule().analyze(make_view(snapshot))
        self.assertTrue(any(c.severity == "critical" for c in plan.conflicts))


class UfwPlanTest(unittest.TestCase):
    def _snapshot(self):
        return make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("tcp", "0.0.0.0", 2026, "sshd")],
            services={"firewalld.service": NetService("firewalld.service", True, "running", "firewalld")},
        )

    def test_blocked_by_firewalld(self):
        view = make_view(self._snapshot())
        view.planned_ports = {("udp", 53): "dnsmasq", ("tcp", 80): "nginx"}
        plan = UfwModule().analyze(view)
        self.assertTrue(plan.settings["firewalld_active"])
        self.assertEqual(plan.commands, [])
        allowed = {(a["port"], a["proto"]) for a in plan.settings["allowed"]}
        self.assertEqual(allowed, {(2026, "tcp"), (53, "udp"), (80, "tcp")})

    def test_replace_firewalld_builds_commands(self):
        view = make_view(self._snapshot())
        view.planned_ports = {("udp", 53): "dnsmasq"}
        module = UfwModule()
        plan = module.analyze(view)
        plan.settings["replace_firewalld"] = True
        module.rebuild(plan)
        flat = [" ".join(c.argv) for c in plan.commands]
        self.assertTrue(any("stop firewalld" in c for c in flat))
        self.assertTrue(any("ufw allow 2026/tcp" in c for c in flat))
        self.assertTrue(any("ufw allow 53/udp" in c for c in flat))
        self.assertTrue(any("enable" in c for c in flat))


class DependencyTest(unittest.TestCase):
    def test_order_and_resolve(self):
        modules = {
            "a": FakeModule("a", requires=["b"]),
            "b": FakeModule("b", requires=["c"]),
            "c": FakeModule("c"),
        }
        deps = DependencyManager(modules)
        self.assertEqual(deps.resolve(["a"]), ["c", "b", "a"])
        self.assertEqual(deps.order(["b", "c"]), ["c", "b"])

    def test_cycle_detected(self):
        modules = {
            "a": FakeModule("a", requires=["b"]),
            "b": FakeModule("b", requires=["a"]),
        }
        with self.assertRaises(DependencyCycle):
            DependencyManager(modules).resolve(["a"])

    def test_missing_dependency(self):
        with self.assertRaises(Exception):
            DependencyManager({"a": FakeModule("a", requires=["nope"])}).resolve(["a"])


if __name__ == "__main__":
    unittest.main()
