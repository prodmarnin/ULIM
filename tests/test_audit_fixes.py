"""Регрессионные тесты на баги, найденные аудитом ULIM 2026-12-16."""
from __future__ import annotations

import base64
import contextlib
import io
import os
import re
import socket
import stat
import struct
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from core import packaging
from core.backup import BackupManager
from core.configuration_engine import ChangeSet, ConfigurationEngine
from core.fleet import deploy_module, parse_remote_bundle
from core.host_discovery import NetworkHost, discover_network
from core.network_discovery import Interface, Route, enrich_interfaces, parse_link_json
from core.packaging import PackageManager
from core.system import run as system_run
from core.topology import TopologyEngine
from core.validation_engine import (
    ValidationEngine,
    _decode_name,
    dns_query,
    parse_dns_response,
)
from modules.base import ModulePlan, merge_managed_block
from modules.users.module import (
    UsersModule,
    parse_accounts,
    validate_username,
)
from modules.vlan.module import VlanModule, valid_iface
from modules.wireguard import module as wg_module
from tests.helpers import lan_iface, make_snapshot


class TopologyAuditTest(unittest.TestCase):
    def test_wireguard_own_subnet_does_not_conflict_with_itself(self):
        with TemporaryDirectory() as tmp:
            wg_dir = Path(tmp)
            (wg_dir / "wg0.conf").write_text(
                "[Interface]\nAddress = 10.8.0.1/24\n", encoding="utf-8"
            )
            topology = TopologyEngine(wireguard_dir=wg_dir).build(make_snapshot())
        self.assertNotIn("vpn-overlap", {c.kind for c in topology.conflicts})

    def test_ipv6_link_local_gateway_is_not_reported(self):
        with TemporaryDirectory() as tmp:
            snapshot = make_snapshot(
                interfaces={"eth0": lan_iface("eth0")},
                routes=[Route(dst="default", gateway="fe80::1", dev="eth0", family=6)],
            )
            topology = TopologyEngine(wireguard_dir=Path(tmp)).build(snapshot)
        self.assertEqual(topology.conflicts, [])

    def test_duplicate_route_reported(self):
        with TemporaryDirectory() as tmp:
            route = Route(dst="10.0.0.0/8", gateway="192.0.2.1", dev="eth0",
                          family=4, table="main", metric=10)
            topology = TopologyEngine(wireguard_dir=Path(tmp)).build(
                make_snapshot(routes=[route, route])
            )
        messages = [c.message for c in topology.conflicts if c.kind == "route-conflict"]
        self.assertTrue(any("Повторяющийся маршрут" in m for m in messages), messages)


class ValidationAuditTest(unittest.TestCase):
    def test_truncated_dns_pointer_raises_value_error(self):
        with self.assertRaises(ValueError):
            _decode_name(b"\x03www\xc0", 0)

    def test_truncated_question_raises_value_error(self):
        data = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0"
        with self.assertRaises(ValueError):
            parse_dns_response(data)

    def test_valid_dns_response_parsed(self):
        name = b"\x03www\x07example\x03com\x00"
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
        parsed = parse_dns_response(header + name + struct.pack("!HH", 1, 1) + answer)
        self.assertEqual(parsed["answers"][0]["value"], "1.2.3.4")

    def test_ipv6_dns_query_uses_af_inet6_and_checks_qid(self):
        created = []

        class FakeSocket:
            def __init__(self, family, kind):
                self.family = family
                self.replies = []
                self.sent = None
                created.append(self)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, timeout):
                pass

            def sendto(self, data, target):
                self.sent = (data, target)
                qid = data[:2]
                self.replies = [
                    (b"\x99\x99" + b"\x00" * 10, ("2001:db8::53", 53, 0, 0)),
                    (struct.pack("!HHHHHH", struct.unpack("!H", qid)[0], 0x8180, 0, 0, 0, 0),
                     ("2001:db8::53", 53, 0, 0)),
                ]

            def recvfrom(self, size):
                return self.replies.pop(0)

        with mock.patch("core.validation_engine.socket.socket", FakeSocket):
            result = dns_query("2001:db8::53", "example.com")
        self.assertEqual(created[0].family, socket.AF_INET6)
        self.assertEqual(result["rcode"], 0)

    def test_udp_listener_without_ss_returns_none(self):
        missing = SimpleNamespace(returncode=127, stdout="", stderr="не найдено: ss")
        with mock.patch("core.validation_engine.run", return_value=missing):
            result = ValidationEngine().udp_listener(67, wait=0.05)
        self.assertIsNone(result.ok)

    def test_ping_whitespace_output_does_not_crash(self):
        out = SimpleNamespace(returncode=0, stdout="   \n\n", stderr="")
        with mock.patch("core.validation_engine.which", return_value="/usr/bin/ping"), \
                mock.patch("core.validation_engine.run", return_value=out):
            result = ValidationEngine().ping("127.0.0.1")
        self.assertTrue(result.ok)


class ConfigurationEngineAuditTest(unittest.TestCase):
    def test_dynamic_planned_ports_are_conflict_checked(self):
        engine = object.__new__(ConfigurationEngine)
        engine.deps = SimpleNamespace(conflicts=lambda ids: [])
        sshd = ChangeSet(
            module=SimpleNamespace(id="sshd", ports=[]),
            plan=SimpleNamespace(settings={"planned_ports": [["tcp", 3128]]}, conflicts=[]),
        )
        squid = ChangeSet(
            module=SimpleNamespace(id="squid", ports=[(3128, "tcp")]),
            plan=SimpleNamespace(settings={}, conflicts=[]),
        )
        engine._cross_conflicts([sshd, squid])
        self.assertTrue(any(c.kind == "port-conflict" for c in squid.plan.conflicts))


class HostDiscoveryAuditTest(unittest.TestCase):
    def test_discover_network_returns_without_cancel_futures_and_keeps_results(self):
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "10.9.0.1", 29)})

        def slow_probe(address, ping_available):
            time.sleep(0.12)
            return NetworkHost(address, state="up", method="ICMP")

        with mock.patch("core.host_discovery.which", return_value=None), \
                mock.patch("core.host_discovery._probe_one", side_effect=slow_probe):
            result = discover_network(snapshot, timeout=0.1, workers=2, max_hosts=10)
        self.assertEqual(result.method, "ICMP + TCP")
        self.assertGreaterEqual(len(result.hosts), 1)
        self.assertTrue(any("прервано по таймауту" in w for w in result.warnings))


class NetworkDiscoveryAuditTest(unittest.TestCase):
    def test_vlan_parent_taken_from_link_field(self):
        info = parse_link_json(
            '[{"ifname":"vlan100","link_type":"vlan","link":"eth0",'
            '"linkinfo":{"info_kind":"vlan","info_data":{"id":100}}}]'
        )
        self.assertEqual(info["vlan100"]["parent"], "eth0")

    def test_is_virtual_ignores_local_sys_for_remote_snapshot(self):
        enriched = enrich_interfaces(
            [Interface(name="eth0")], {}, sys_net=Path("/nonexistent-remote")
        )
        self.assertFalse(enriched["eth0"].is_virtual)


class FleetAuditTest(unittest.TestCase):
    def test_resolvectl_empty_falls_back_to_resolv(self):
        snapshot = parse_remote_bundle("===dns\n\n===resolv\nnameserver 1.1.1.1\n")
        self.assertEqual(snapshot.dns_servers, ["1.1.1.1"])
        self.assertEqual(snapshot.dns_source, "resolv.conf")

    def test_deploy_tar_excludes_local_network_overrides(self):
        captured = []

        class FakeRemote:
            def __init__(self, node):
                self.node = node

            def run(self, command, timeout=15):
                if command.startswith("command -v python3"):
                    return SimpleNamespace(returncode=0, stdout="/usr/bin/python3\n", stderr="")
                raise AssertionError(command)

        def fake_run(argv, timeout=30):
            captured.append(list(argv))
            return SimpleNamespace(returncode=1, args=list(argv), stdout="", stderr="tar fail")

        node = SimpleNamespace(name="n1")
        with TemporaryDirectory() as tmp, \
                mock.patch("core.fleet.RemoteHost", FakeRemote), \
                mock.patch("core.fleet.run", side_effect=fake_run):
            deploy_module(node, Path(tmp), "nginx")
        argv = captured[0]
        self.assertIn("--exclude=conf/network.json", argv)


class BackupAuditTest(unittest.TestCase):
    def test_write_same_content_fixes_wrong_mode(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret.conf"
            path.write_text("same\n", encoding="utf-8")
            os.chmod(path, 0o644)
            manager = BackupManager(root=Path(tmp) / "backups", stamp="s1")
            changed = manager.write(path, "same\n", 0o600)
            self.assertFalse(changed)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_backup_entry_stores_owner_and_restore_keeps_mode(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "conf"
            path.write_text("old\n", encoding="utf-8")
            os.chmod(path, 0o640)
            manager = BackupManager(root=Path(tmp) / "backups", stamp="s2")
            entry = manager.backup(path)
            self.assertEqual(entry.uid, os.getuid())
            self.assertEqual(entry.gid, os.getgid())
            manager.write(path, "new\n", 0o644)
            manager.restore_all()
            self.assertEqual(path.read_text(encoding="utf-8"), "old\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)


class PackagingAuditTest(unittest.TestCase):
    def test_dangerous_package_names_rejected(self):
        self.assertTrue(packaging.validate_package_names(["-oFoo"]))
        self.assertTrue(packaging.validate_package_names(["a b"]))
        self.assertEqual(packaging.validate_package_names(["tree", "curl"]), "")
        ok, _detail = packaging.install(["--allow-unauthenticated"])
        self.assertFalse(ok)

    def test_alien_install_candidate_uses_install_flag(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "pkg.deb"
            path.write_bytes(b"deb")
            manager = PackageManager("test", "test", ("test", "install"),
                                     file_install=(), file_exts=(".rpm",))
            which = lambda name: "/usr/bin/alien" if name == "alien" else None
            with mock.patch.object(packaging, "_which", side_effect=which):
                ok, detail = packaging.install_file(path, dry_run=True, manager=manager)
        self.assertTrue(ok, detail)
        self.assertIn("alien -r -i", detail)

    def test_apt_dependency_fix_does_not_report_false_success(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "pkg.deb"
            path.write_bytes(b"deb")
            manager = PackageManager("apt", "apt-get", ("apt-get", "install", "-y"),
                                     file_install=(), file_exts=(".deb",))

            def fake_run(argv, timeout=600):
                if argv[:2] == ["dpkg-deb", "-f"]:
                    return SimpleNamespace(returncode=0, stdout="foo\n", stderr="")
                if argv[:2] == ["dpkg", "-i"]:
                    return SimpleNamespace(returncode=1, stdout="", stderr="missing dep")
                if argv[:3] == ["apt-get", "install", "-f"]:
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="unexpected")

            available = lambda name: f"/usr/bin/{name}" if name in (
                "dpkg", "dpkg-deb", "apt-get"
            ) else None
            with mock.patch.object(packaging, "_which", side_effect=available), \
                    mock.patch.object(packaging, "_run", side_effect=fake_run), \
                    mock.patch.object(packaging, "is_installed", return_value=False):
                ok, detail = packaging.install_file(path, manager=manager)
        self.assertFalse(ok)
        self.assertIn("не установлен", detail)

    def test_installed_version_supports_pacman(self):
        out = SimpleNamespace(returncode=0, stdout="tree 2.1.1-1\n", stderr="")
        which = lambda name: "/usr/bin/pacman" if name == "pacman" else None
        with mock.patch.object(packaging, "_which", side_effect=which), \
                mock.patch.object(packaging, "_run", return_value=out):
            self.assertEqual(packaging.installed_version("tree"), "2.1.1-1")


class SystemAuditTest(unittest.TestCase):
    def test_timeout_keeps_partial_stderr(self):
        exc = __import__("subprocess").TimeoutExpired(
            ["cmd"], 1, output=b"out", stderr=b"partial error"
        )
        with mock.patch("core.system.subprocess.run", side_effect=exc):
            out = system_run(["cmd"], timeout=1)
        self.assertEqual(out.returncode, 124)
        self.assertIn("partial error", out.stderr)


class ModulesAuditTest(unittest.TestCase):
    def test_users_sudo_disabled_by_default(self):
        plan = UsersModule().analyze(None)
        self.assertFalse(plan.settings["sudo"])
        self.assertFalse(parse_accounts({"accounts": "user:pw"})[0]["sudo"])
        self.assertTrue(parse_accounts({"accounts": "user:pw::sudo"})[0]["sudo"])
        self.assertTrue(parse_accounts({"name": "user", "sudo": True})[0]["sudo"])

    def test_users_name_validation(self):
        self.assertEqual(validate_username("good_user"), "")
        for bad in ("root", "a/b", "-x", "bad name", ""):
            self.assertTrue(validate_username(bad), bad)
        module = UsersModule()
        plan = ModulePlan("users", "Учётные записи")
        plan.settings.update({
            "accounts": "bad/name:pw::sudo,good:pw::sudo", "name": "", "password": "",
            "uid": "", "sudo": False, "shell": "/bin/bash",
        })
        files = module.render(plan)
        self.assertEqual([f.path for f in files], ["/etc/sudoers.d/ulim-good"])
        self.assertTrue(any("отклонена" in w for w in plan.warnings))

    def test_users_password_hash_passed_via_stdin(self):
        calls = []

        def fake_run(argv, timeout=15, input_text=None):
            calls.append((argv, input_text))
            return SimpleNamespace(returncode=0, stdout="$6$hash\n", stderr="")

        with mock.patch("modules.base.run", side_effect=fake_run), \
                mock.patch.object(UsersModule, "tool", staticmethod(lambda name: "/usr/bin/openssl")):
            hashed = UsersModule()._hash_password("secret-pass")
        self.assertEqual(hashed, "$6$hash")
        argv, input_text = calls[0]
        self.assertEqual(argv, ["openssl", "passwd", "-6", "-stdin"])
        self.assertNotIn("secret-pass", argv)
        self.assertEqual(input_text, "secret-pass\n")
        with mock.patch.object(UsersModule, "tool", staticmethod(lambda name: None)):
            self.assertEqual(UsersModule()._hash_password("x"), "")

    def test_wireguard_current_subnet_preserved(self):
        with TemporaryDirectory() as tmp:
            conf = Path(tmp) / "ulim0.conf"
            conf.write_text("[Interface]\nAddress = 10.66.7.1/24\n", encoding="utf-8")
            with mock.patch.object(wg_module, "SERVER_CONF", str(conf)):
                subnet = wg_module.current_subnet()
        self.assertEqual(str(subnet), "10.66.7.0/24")

    def test_wireguard_hostname_and_private_key_validation(self):
        self.assertTrue(wg_module.valid_hostname("host-1.lan"))
        for bad in ("", "a/b", "..", "a..b", "../x"):
            self.assertFalse(wg_module.valid_hostname(bad), bad)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.conf"
            path.write_text("[Interface]\nPrivateKey\n", encoding="utf-8")
            self.assertEqual(wg_module._read_private(path), "");
            path.write_text("[Interface]\nPrivateKey = abc\n", encoding="utf-8")
            self.assertEqual(wg_module._read_private(path), "abc")

    def test_vlan_rejects_injected_parent(self):
        self.assertFalse(valid_iface("eth0; touch /tmp/x"))
        self.assertFalse(valid_iface("$(id)"))
        self.assertTrue(valid_iface("eth0.100"))
        module = VlanModule()
        plan = ModulePlan("vlan", "VLAN")
        plan.settings.update({"parent": "eth0; touch /tmp/pwned", "ids": "100", "addresses": ""})
        self.assertEqual(module.render(plan), [])
        self.assertTrue(plan.warnings)
        plan.settings["parent"] = "eth0"
        files = module.render(plan)
        script = files[0].content
        self.assertIn("ip link add link eth0 name eth0.100 type vlan id 100", script)
        self.assertNotIn("; touch", script)

    def test_dhcpd_detects_debian_unit_name(self):
        from modules.dhcpd.module import DhcpdModule

        with mock.patch("modules.dhcpd.module.is_debian_family", return_value=True), \
                mock.patch.object(DhcpdModule, "detect_service", staticmethod(lambda *c: c[0])):
            self.assertEqual(DhcpdModule().service, "isc-dhcp-server")
        with mock.patch("modules.dhcpd.module.is_debian_family", return_value=False), \
                mock.patch.object(DhcpdModule, "detect_service", staticmethod(lambda *c: c[0])):
            self.assertEqual(DhcpdModule().service, "dhcpd")

    def test_merge_managed_block_does_not_mix_id_prefixes(self):
        original = (
            "top\n"
            "# BEGIN ULIM samba\nold\n# END ULIM samba\n"
            "# BEGIN ULIM samba-dc\nold2\n# END ULIM samba-dc\n"
            "tail\n"
        )
        merged = merge_managed_block(original, "samba", "new")
        self.assertIn("new", merged)
        self.assertIn("old2", merged)
        self.assertNotIn("\nold\n", merged)


class CliAuditTest(unittest.TestCase):
    def test_cmd_logs_skips_new_empty_log(self):
        from core import cli

        with TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            old = log_dir / "20260101-000000-ulim.log"
            old.write_text("old line\n", encoding="utf-8")
            (log_dir / "20260102-000000-ulim.log").write_text("", encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.object(cli, "DEFAULT_LOG_DIR", log_dir), \
                    contextlib.redirect_stdout(buf):
                code = cli.cmd_logs(SimpleNamespace(lines=10))
        self.assertEqual(code, 0)
        self.assertIn("old line", buf.getvalue())


class WebAuditTest(unittest.TestCase):
    def test_load_password_creates_file_0600(self):
        from web import server as web_server

        with TemporaryDirectory() as tmp:
            password_file = Path(tmp) / "sub" / "web.pass"
            with mock.patch.object(web_server, "PASSWORD_FILE", password_file), \
                    mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ULIM_WEB_PASSWORD", None)
                first = web_server.load_password()
                second = web_server.load_password()
                mode = stat.S_IMODE(password_file.stat().st_mode)
        self.assertEqual(first, second)
        self.assertEqual(mode, 0o600)

    def test_network_set_rejects_non_ascii_iface(self):
        from web.server import network_set

        result = network_set("эт0", "10.0.0.1/24")
        self.assertFalse(result["ok"])

    def test_html_script_has_valid_js_syntax(self):
        import shutil
        import subprocess
        from web.server import HTML

        node = shutil.which("node")
        if not node:
            self.skipTest("node не установлен")
        match = re.search(r"<script[^>]*>(.*?)</script>", HTML, re.S)
        self.assertIsNotNone(match)
        blocks = re.findall(r"<script[^>]*>(.*?)</script>", HTML, re.S)
        with TemporaryDirectory() as tmp:
            for index, block in enumerate(blocks):
                path = Path(tmp) / f"panel-{index}.js"
                path.write_text(block, encoding="utf-8")
                out = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stderr)

    def test_non_ascii_basic_auth_returns_401(self):
        from web.server import Handler

        class Local(Handler):
            password = "secret"

        server = ThreadingHTTPServer(("127.0.0.1", 0), Local)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            auth = "Basic " + base64.b64encode("admin:пароль".encode("utf-8")).decode()
            request = (
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Authorization: {auth}\r\nConnection: close\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                sock.sendall(request.encode("ascii"))
                status_line = sock.recv(1024).decode("latin-1").splitlines()[0]
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("401", status_line)

    def test_negative_content_length_rejected(self):
        from web.server import Handler

        class Local(Handler):
            password = "secret"

        server = ThreadingHTTPServer(("127.0.0.1", 0), Local)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            auth = "Basic " + base64.b64encode(b"admin:secret").decode()
            request = (
                f"POST /api/network HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Authorization: {auth}\r\nContent-Type: application/json\r\n"
                "Content-Length: -1\r\nConnection: close\r\n\r\n"
            )
            with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                sock.sendall(request.encode("ascii"))
                status_line = sock.recv(1024).decode("latin-1").splitlines()[0]
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("400", status_line)


class UiAuditTest(unittest.TestCase):
    def test_color_pairs_advance_on_error(self):
        from ui import widgets

        with mock.patch.object(widgets, "THEME", {}), \
                mock.patch.object(widgets, "_NEXT_PAIR", 1), \
                mock.patch.object(widgets.curses, "init_pair",
                                  side_effect=[widgets.curses.error, None, None]):
            widgets._add("a", 1)
            widgets._add("b", 2)
            self.assertEqual(widgets.THEME["a"], 0)
            self.assertEqual(widgets.THEME["b"], 2)
            self.assertEqual(widgets._NEXT_PAIR, 3)

    def test_theme_not_marked_ready_on_start_color_failure(self):
        from ui import widgets

        with mock.patch.object(widgets, "_THEME_READY", False), \
                mock.patch.object(widgets, "_COLOR_256", False), \
                mock.patch.object(widgets.curses, "has_colors", return_value=True), \
                mock.patch.object(widgets.curses, "start_color",
                                  side_effect=widgets.curses.error):
            widgets.init_theme()
            self.assertFalse(widgets._THEME_READY)

    def test_suspended_curses_restores_on_exception(self):
        from ui import widgets

        with mock.patch.object(widgets.curses, "def_prog_mode") as prog, \
                mock.patch.object(widgets.curses, "endwin") as endwin, \
                mock.patch.object(widgets.curses, "reset_prog_mode") as reset:
            with self.assertRaises(RuntimeError):
                with widgets.suspended_curses():
                    raise RuntimeError("boom")
        prog.assert_called_once()
        endwin.assert_called_once()
        reset.assert_called_once()


if __name__ == "__main__":
    unittest.main()
