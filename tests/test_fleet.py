"""Тесты стенда: инвентарь, SSH-команды, разбор удалённого бандла, анализ узлов."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.fleet import HostScan, fleet_issues, parse_remote_bundle, shared_subnets, split_bundle
from core.inventory import Node, load_inventory
from core.remote import RemoteHost
from tests.helpers import default_route, lan_iface, make_snapshot

INVENTORY = """[node:DE-ISP]
host = 192.168.100.254
user = sshuser
port = 2222
key = ~/.ssh/id_ed25519
become = true

[node:DE-HQ-SRV]
host = 192.168.100.1
password = secret
"""

BUNDLE = """===os
NAME="TestOS"
ID=testos
VERSION_ID="1"
===hostname
node1
===kernel
6.1.0-test
===arch
x86_64
===pm
/usr/bin/dnf
===addr
[{"ifname":"eth0","operstate":"UP","mtu":1500,"link_type":"ether","address":"aa:bb:cc:dd:ee:ff",
  "addr_info":[{"family":"inet","local":"10.1.1.5","prefixlen":24,"scope":"global","dynamic":true}]}]
===link
[{"ifname":"eth0","link_type":"ether"}]
===route4
[{"dst":"default","gateway":"10.1.1.1","dev":"eth0"}]
===route6
[]
===neigh
[]
===ss
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=2,fd=3))
===svc
  sshd.service loaded active running OpenSSH server
===dns
nameserver 10.1.1.1
===wifi
===speed
eth0 1000
"""


class InventoryTest(unittest.TestCase):
    def test_load_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.conf"
            path.write_text(INVENTORY, encoding="utf-8")
            nodes = load_inventory(path)
        self.assertEqual([n.name for n in nodes], ["DE-ISP", "DE-HQ-SRV"])
        self.assertEqual(nodes[0].port, 2222)
        self.assertTrue(nodes[0].become)
        self.assertEqual(nodes[1].password, "secret")

    def test_missing_file_is_empty(self):
        self.assertEqual(load_inventory("/nonexistent/inventory.conf"), [])


class RemoteCommandTest(unittest.TestCase):
    def test_key_uses_batchmode(self):
        argv = RemoteHost(Node("n", "10.0.0.1", user="admin", port=2222, key="/k")).ssh_argv("true")
        self.assertEqual(argv[0], "ssh")
        self.assertIn("BatchMode=yes", argv)
        self.assertEqual(argv[-2:], ["admin@10.0.0.1", "true"])
        self.assertIn("2222", argv)

    def test_password_goes_through_sshpass_env(self):
        host = RemoteHost(Node("n", "10.0.0.1", user="admin", password="pw"))
        argv = host.ssh_argv("true")
        self.assertEqual(argv[:2], ["sshpass", "-e"])
        self.assertNotIn("pw", argv)
        self.assertEqual(host._env(), {"SSHPASS": "pw"})
        self.assertEqual(host.sudo_prefix(), "sudo -S -p '' ")

    def test_sudo_prefix(self):
        self.assertEqual(RemoteHost(Node("n", "h", user="admin")).sudo_prefix(), "sudo -n ")
        self.assertEqual(RemoteHost(Node("n", "h", user="root")).sudo_prefix(), "")
        self.assertEqual(RemoteHost(Node("n", "h", user="admin", password="pw")).sudo_prefix(),
                         "sudo -S -p '' ")
        self.assertIsNone(RemoteHost(Node("n", "h", user="root")).sudo_input())


class BundleTest(unittest.TestCase):
    def test_split_bundle(self):
        parts = split_bundle(BUNDLE)
        self.assertEqual(parts["hostname"].strip(), "node1")
        self.assertIn("nameserver", parts["dns"])

    def test_parse_remote_bundle(self):
        snapshot = parse_remote_bundle(BUNDLE)
        self.assertEqual(snapshot.system.hostname, "node1")
        self.assertEqual(snapshot.system.package_manager, "dnf")
        self.assertEqual(snapshot.interfaces["eth0"].speed, "1000 Мбит/с")
        self.assertTrue(snapshot.interfaces["eth0"].dhcp)
        self.assertEqual(snapshot.gateways(), ["10.1.1.1"])
        self.assertEqual(snapshot.dns_servers, ["10.1.1.1"])
        self.assertEqual(snapshot.dns_source, "resolv.conf")
        self.assertTrue(snapshot.service_active("sshd"))

    def test_resolvectl_dns_detected(self):
        text = BUNDLE.replace("nameserver 10.1.1.1", "Link 3 (eth0): 9.9.9.9")
        snapshot = parse_remote_bundle(text)
        self.assertEqual(snapshot.dns_servers, ["9.9.9.9"])
        self.assertEqual(snapshot.dns_source, "resolvectl")


def scan(name: str, snapshot) -> HostScan:
    return HostScan(Node(name, "10.0.0.1"), True, "", snapshot)


class FleetAnalysisTest(unittest.TestCase):
    def test_duplicate_ip_between_hosts(self):
        a = scan("node-a", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.5")}))
        b = scan("node-b", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.5")}))
        issues = fleet_issues([a, b])
        self.assertTrue(any(i.kind == "ip-duplicate" and i.severity == "critical" for i in issues))

    def test_mask_mismatch(self):
        a = scan("node-a", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.5", 24)}))
        b = scan("node-b", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.6", 25)}))
        issues = fleet_issues([a, b])
        self.assertTrue(any(i.kind == "mask-mismatch" for i in issues))

    def test_gateway_outside_subnet(self):
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0", "192.168.1.5")},
            routes=[default_route("10.9.9.1", "eth0")],
        )
        issues = fleet_issues([scan("node-a", snapshot)])
        self.assertTrue(any(i.kind == "gateway-outside" for i in issues))

    def test_shared_subnet_is_not_an_error(self):
        a = scan("node-a", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.5")}))
        b = scan("node-b", make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.6")}))
        shared = shared_subnets([a, b])
        self.assertEqual(shared["192.168.1.0/24"], ["node-a", "node-b"])
        self.assertEqual(fleet_issues([a, b]), [])


if __name__ == "__main__":
    unittest.main()
