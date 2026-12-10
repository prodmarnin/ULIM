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


class NewModulesTest(unittest.TestCase):
    """Модули, добавленные расширением каталога."""

    def _view(self, **kwargs):
        return make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}, **kwargs))

    def test_bind_zone_and_reverse(self):
        import ipaddress

        from modules.bind.module import BindModule, reverse_zone, zone_from_soa

        self.assertEqual(reverse_zone(ipaddress.ip_network("192.168.10.0/24")), "10.168.192.in-addr.arpa")
        self.assertIsNone(reverse_zone(ipaddress.ip_network("10.0.0.0/16")))
        module = BindModule()
        plan = module.analyze(self._view())
        files = module.render(plan)
        zone = next(f for f in files if f.path.endswith("ulim.zone.db"))
        self.assertIn("192.168.10.10", zone.content)
        self.assertEqual(zone_from_soa(zone.content), "lan")

    def test_dhcpd_range_and_gateway(self):
        from modules.dhcpd.module import DhcpdModule

        plan = DhcpdModule().analyze(self._view())
        self.assertTrue(plan.settings["range_start"].startswith("192.168.10."))
        self.assertEqual(plan.settings["gateway"], "192.168.10.10")
        self.assertEqual(plan.settings["netmask"], "255.255.255.0")

    def test_httpd_port_conflict(self):
        from modules.httpd.module import HttpdModule

        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("tcp", "0.0.0.0", 80, "nginx")],
        )
        plan = HttpdModule().analyze(make_view(snapshot))
        self.assertTrue(any(c.severity == "critical" for c in plan.conflicts))

    def test_nat_uses_firewalld_when_active(self):
        from modules.nat.module import NatModule

        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            routes=[default_route()],
            services={"firewalld.service": NetService("firewalld.service", True, "running", "firewalld")},
        )
        plan = NatModule().analyze(make_view(snapshot))
        flat = [" ".join(c.argv) for c in plan.commands]
        self.assertTrue(any("--add-masquerade" in c for c in flat))
        files = NatModule().render(plan)
        self.assertTrue(any(f.path.endswith("99-ulim-forward.conf") for f in files))

    def test_sshd_uses_real_port(self):
        from modules.sshd.module import SshdModule

        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0")},
            listeners=[Listener("tcp", "0.0.0.0", 2026, "sshd")],
        )
        module = SshdModule()
        plan = module.analyze(make_view(snapshot))
        self.assertEqual(plan.settings["port"], 2026)
        self.assertIn("Port 2026", module.render(plan)[0].content)

    def test_merge_block_preserves_original(self):
        from modules.base import merge_managed_block

        original = "[global]\n   workgroup = TEST\n"
        merged = merge_managed_block(original, "samba", "[ulim]\n   path = /x\n")
        self.assertIn("workgroup = TEST", merged)
        self.assertIn("# BEGIN ULIM samba", merged)
        merged2 = merge_managed_block(merged, "samba", "[ulim]\n   path = /y\n")
        self.assertEqual(merged2.count("# BEGIN ULIM samba"), 1)
        self.assertIn("/y", merged2)
        self.assertNotIn("/x", merged2)

    def test_mariadb_binds_lan_address(self):
        from modules.mariadb.module import MariadbModule

        plan = MariadbModule().analyze(self._view())
        self.assertEqual(plan.settings["bind_address"], "192.168.10.10")

    def test_podman_warns_on_subnet_overlap(self):
        from modules.podman.module import PodmanModule

        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "10.88.5.10")})
        plan = PodmanModule().analyze(make_view(snapshot))
        self.assertTrue(any("10.88.0.0/16" in w for w in plan.warnings))


class ExtendedModulesTest(unittest.TestCase):
    """Второе расширение каталога: сетевые службы, мониторинг, домен."""

    def _view(self, **kwargs):
        return make_view(make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")}, **kwargs))

    def test_firewalld_opens_planned_ports(self):
        from modules.firewalld.module import FirewalldModule

        view = self._view()
        view.planned_ports = {("udp", 53): "dnsmasq", ("tcp", 80): "nginx"}
        plan = FirewalldModule().analyze(view)
        specs = {(p["port"], p["proto"]) for p in plan.settings["ports"]}
        self.assertIn((53, "udp"), specs)
        self.assertIn((80, "tcp"), specs)
        self.assertIn((22, "tcp"), specs)  # SSH

    def test_keepalived_vip_is_free(self):
        from modules.keepalived.module import KeepalivedModule

        plan = KeepalivedModule().analyze(self._view())
        self.assertTrue(plan.settings["vip"].startswith("192.168.10."))
        self.assertNotEqual(plan.settings["vip"], "192.168.10.10")

    def test_haproxy_frontend_free(self):
        from modules.haproxy.module import HaproxyModule

        plan = HaproxyModule().analyze(self._view())
        self.assertGreaterEqual(plan.settings["frontend_port"], 8080)

    def test_postfix_mynetworks(self):
        from modules.postfix.module import PostfixModule

        plan = PostfixModule().analyze(self._view())
        self.assertIn("192.168.10.0/24", plan.settings["mynetworks"])

    def test_nfs_client_without_server_has_no_files(self):
        from importlib import import_module

        module = import_module("modules.nfs-client.module").NfsClientModule()
        plan = module.analyze(self._view())
        self.assertEqual(module.render(plan), [])

    def test_nfs_client_unit_after_server_set(self):
        from importlib import import_module

        module = import_module("modules.nfs-client.module").NfsClientModule()
        plan = module.analyze(self._view())
        plan.settings["server"] = "192.168.10.1"
        files = module.render(plan)
        self.assertTrue(files[0].path.endswith("mnt-nfs.mount"))
        self.assertIn("192.168.10.1:/srv/nfs/ulim", files[0].content)

    def test_raid_needs_explicit_disks(self):
        from modules.raid.module import RaidModule

        module = RaidModule()
        plan = module.analyze(self._view())
        self.assertEqual(plan.commands, [])
        plan.settings["disks"] = "/dev/sdb,/dev/sdc"
        plan.settings["level"] = "1"
        # не зависим от дисков реальной машины (на Linux lsblk фильтрует
        # несуществующие /dev/sdb,/dev/sdc): свободные задаём явно
        plan.settings["free_disks"] = ["/dev/sdb", "/dev/sdc"]
        module.reconfigure(plan)
        self.assertIn("mdadm", plan.commands[0].argv[0])
        self.assertIn("--create", plan.commands[0].argv)

    def test_prometheus_target(self):
        from modules.prometheus.module import PrometheusModule

        view = self._view()
        view.planned_ports = {("tcp", 9100): "node-exporter"}
        plan = PrometheusModule().analyze(view)
        self.assertIn("127.0.0.1:9100", plan.settings["targets"])


class StatusCacheTest(unittest.TestCase):
    def test_status_cached_until_invalidated(self):
        # TUI зовёт status() на каждую перерисовку: без кэша это ~2 с
        # подпроцессов на кадр. Кэш сбрасывается после действий над службой.
        class CountingModule(FakeModule):
            packages = {"default": ["some-pkg"]}
            calls = 0

            def _pkg_installed(self, name):  # noqa: ARG002
                type(self).calls += 1
                return True

        module = CountingModule("count")
        module.status()
        module.status()
        self.assertEqual(CountingModule.calls, 1)
        module.invalidate_status()
        module.status()
        self.assertEqual(CountingModule.calls, 2)


class LiveFindingsTest(unittest.TestCase):
    """Дефекты, найденные живым прогоном на ALT (docs/live-test-*.md)."""

    def test_raid_health_without_array_is_not_failure(self):
        # RAID не настроен: пустой /proc/mdstat не должен считаться провалом
        from modules.raid.module import RaidModule

        results = RaidModule().health()
        self.assertTrue(all(result.ok is not False for result in results),
                        [(r.name, r.ok) for r in results])

    def test_haproxy_health_accepts_any_http_response(self):
        from unittest import mock

        from core.validation_engine import ValidationEngine
        from urllib.error import HTTPError

        def fake_urlopen(url, timeout=None):  # noqa: ARG001
            raise HTTPError(url, 404, "Not Found", None, None)

        with mock.patch("core.validation_engine.urllib.request.urlopen", side_effect=fake_urlopen):
            strict = ValidationEngine().http("http://127.0.0.1:8080/")
            any_status = ValidationEngine().http("http://127.0.0.1:8080/", accept_any=True)
        self.assertFalse(strict.ok)
        self.assertTrue(any_status.ok)

    def test_sshd_service_detected_not_by_package_manager(self):
        from unittest import mock

        from modules.sshd.module import SshdModule

        # ALT: apt-get есть, но юнит sshd, а не ssh
        with mock.patch.object(SshdModule, "detect_service", return_value="sshd"):
            self.assertEqual(SshdModule().service, "sshd")
        with mock.patch.object(SshdModule, "detect_service", return_value="ssh"):
            self.assertEqual(SshdModule().service, "ssh")

    def test_zabbix_unit_detected(self):
        from importlib import import_module
        from unittest import mock

        module_cls = import_module("modules.zabbix-agent.module").ZabbixAgentModule
        # ALT: юнит zabbix_agentd, а не zabbix-agent
        with mock.patch.object(module_cls, "detect_service", return_value="zabbix_agentd"):
            self.assertEqual(module_cls().service, "zabbix_agentd")


class AltPackagesTest(unittest.TestCase):
    """ALT: apt-get есть, но база RPM и имена пакетов свои."""

    class PackageModule(FakeModule):
        packages = {"apt": ["deb-name"], "alt": ["alt-name"], "default": ["d"]}

    def _system(self, pm="apt"):
        from types import SimpleNamespace

        return SimpleNamespace(package_manager=pm)

    def test_alt_uses_alt_names_with_apt(self):
        from unittest import mock

        module = self.PackageModule("p")
        with mock.patch("core.system.detect_system", return_value=self._system()), \
                mock.patch("core.system.is_debian_family", return_value=False):
            self.assertEqual(module.packages_for(), ["alt-name"])

    def test_debian_uses_apt_names(self):
        from unittest import mock

        module = self.PackageModule("p")
        with mock.patch("core.system.detect_system", return_value=self._system()), \
                mock.patch("core.system.is_debian_family", return_value=True):
            self.assertEqual(module.packages_for(), ["deb-name"])

    def test_alt_without_alt_key_keeps_apt_names(self):
        from unittest import mock

        class NoAlt(FakeModule):
            packages = {"apt": ["deb-name"], "default": ["d"]}

        module = NoAlt("p")
        with mock.patch("core.system.detect_system", return_value=self._system()), \
                mock.patch("core.system.is_debian_family", return_value=False):
            self.assertEqual(module.packages_for(), ["deb-name"])


    def test_wireguard_own_unit_without_wg_quick(self):
        # ALT: wireguard-tools без wg-quick - поднимаем интерфейс своей unit
        from unittest import mock

        from modules.base import ModulePlan
        from modules.wireguard.module import WireguardModule

        def fake_tool(name):
            return None if name == "wg-quick" else f"/usr/bin/{name}"

        with mock.patch.object(WireguardModule, "tool", side_effect=fake_tool):
            module = WireguardModule()
        self.assertEqual(module.service, "ulim-wireguard")
        plan = ModulePlan("wireguard", "WireGuard")
        plan.settings.update({
            "interface": "ulim0", "subnet": "10.66.0.0/24",
            "server_ip": "10.66.0.1", "client_ip": "10.66.0.2",
            "listen_port": 51820, "endpoint": "", "hostname": "host",
            "server_private": "a", "server_public": "b",
            "client_private": "c", "client_public": "d",
        })
        paths = [change.path for change in module.render(plan)]
        self.assertIn("/etc/systemd/system/ulim-wireguard.service", paths)
        self.assertIn("/etc/wireguard/ulim0-up.sh", paths)


    def test_keepalived_comments_dead_foreign_instance(self):
        from modules.keepalived.module import comment_dead_instances

        text = """global_defs {
   router_id LVS_DEVEL
}
vrrp_instance VI_1 {
    state MASTER
    interface eth0
    virtual_router_id 51
}
vrrp_instance LIVE {
    state BACKUP
    interface enp0s8
}
"""
        cleaned = comment_dead_instances(text, {"eth0"})
        self.assertNotIn("\ninterface eth0", cleaned)
        self.assertIn("#     interface eth0", cleaned)
        self.assertIn("interface enp0s8", cleaned)
        self.assertIn("global_defs {", cleaned)


    def test_sssd_adds_domains_when_missing(self):
        # без domains= в [sssd] служба не стартует: дописываем, но секцию не дублируем
        import tempfile
        from pathlib import Path as P
        from unittest import mock

        from modules.base import ModulePlan
        from modules.sssd import module as sssd

        with tempfile.TemporaryDirectory() as tmp:
            conf = P(tmp) / "sssd.conf"
            conf.write_text("[sssd]\nservices = nss, pam\n", encoding="utf-8")
            module = sssd.SssdModule()
            plan = ModulePlan("sssd", "SSSD")
            plan.settings["domain"] = "new.lan"
            with mock.patch.object(sssd, "CONFIG", str(conf)):
                files = module.render(plan)
            content = files[0].content
            self.assertEqual(content.count("[sssd]"), 1)
            self.assertIn("domains = new.lan", content)
            self.assertIn("[domain/new.lan]", content)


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
