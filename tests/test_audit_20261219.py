"""Регрессии аудита ULIM 2026-12-19: безопасность, идемпотентность, откат, веб."""
from __future__ import annotations

import importlib
import inspect
import io
import contextlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from core import cli, fleet, host_discovery, packaging, proxmox, topology
from core.backup import BackupManager
from core.configuration_engine import (
    ChangeSet,
    ConfigurationEngine,
    effective_ports,
)
from core.deployment_engine import DeploymentEngine, DeploymentResult, Step
from core.inventory import Node
from core.network_discovery import Interface, IpAddr, Snapshot, parse_addr_json
from core.state import StateStore
from core.system import SystemInfo, _redact
from core.validation_engine import ValidationEngine
from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan
from modules.gre.module import GreModule
from modules.keepalived.module import KeepalivedModule
from modules.nginx.module import NginxModule
from modules.rsyslog.module import RsyslogModule
from modules.sssd.module import SssdModule
from modules.users.module import UsersModule
from modules.wireguard.module import WireguardModule
from tests.helpers import lan_iface, make_snapshot

domain_users = importlib.import_module("modules.domain-users.module")
mariadb_mod = importlib.import_module("modules.mariadb.module")
nfs_client_mod = importlib.import_module("modules.nfs-client.module")
nfs_server_mod = importlib.import_module("modules.nfs-server.module")
ca_mod = importlib.import_module("modules.ca.module")
chrony_mod = importlib.import_module("modules.chrony.module")
httpd_mod = importlib.import_module("modules.httpd.module")
vsftpd_mod = importlib.import_module("modules.vsftpd.module")
samba_mod = importlib.import_module("modules.samba.module")
dnsmasq_mod = importlib.import_module("modules.dnsmasq.module")
php_fpm_mod = importlib.import_module("modules.php-fpm.module")


class CoerceRedactTest(unittest.TestCase):
    def test_secret_values_not_coerced(self):
        self.assertEqual(cli._coerce("true", "admin_password"), "true")
        self.assertEqual(cli._coerce("00123", "password"), "00123")
        self.assertEqual(cli._coerce("1", "admin_password"), "1")
        self.assertEqual(cli._coerce("true", "enable_ospf"), True)
        self.assertEqual(cli._coerce("123", "uid"), 123)
        self.assertEqual(cli._coerce("00123", "uid"), "00123")

    def test_accounts_redacted(self):
        red = cli._redacted_settings({"accounts": "alice:secret:1:sudo", "name": "alice"})
        self.assertEqual(red["accounts"], "***")
        self.assertEqual(red["name"], "alice")

    def test_redact_positional_value_not_trigger(self):
        args = ["cmd", "SuperSecret123", "--given-name=Ivan"]
        self.assertEqual(_redact(args), args)
        self.assertEqual(_redact(["--password", "s3cret"]), ["--password", "***"])
        self.assertEqual(_redact(["samba-tool", "--adminpass=x"]), ["samba-tool", "--adminpass=***"])


class FakeDeployModule(BaseModule):
    def __init__(self, module_id="m", *, prepare_adds=False, fail_health=False):
        self.id = module_id
        self.title = module_id
        self.prepare_adds = prepare_adds
        self.fail_health = fail_health
        self.prepare_calls = 0

    def packages_for(self, pm=None):
        return []

    def analyze(self, view):
        raise NotImplementedError

    def render(self, plan):
        return plan.files

    def prepare_apply(self, plan):
        self.prepare_calls += 1
        if self.prepare_adds:
            plan.commands[:] = [CommandAction("добавленная команда", ["prepared-cmd"])]
            return [FileChange(path=plan.settings["path"], content="prepared\n")]
        return plan.files

    def validate_static(self, files):
        return []

    def health(self, plan=None):
        return [CheckResult("health", not self.fail_health, "test")]


class EngineFixTest(unittest.TestCase):
    def _engine(self, tmp):
        return DeploymentEngine(
            BackupManager(root=Path(tmp) / "backups", stamp="t"),
            ValidationEngine(), None, dry_run=False, auto_rollback=True,
        )

    def test_check_argv_skips_existing_command(self):
        calls = []

        def fake_run(argv, timeout=None, **kw):
            calls.append(list(argv))
            if argv[:2] == ["check", "ok"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        module = FakeDeployModule("skip")
        plan = ModulePlan("skip", "skip", service_actions=["restart"])
        module.service = None
        plan.commands = [CommandAction("already", ["do-something"], check_argv=["check", "ok"])]
        cs = ChangeSet(module=module, plan=plan, files=[], commands=plan.commands)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("core.deployment_engine.run", side_effect=fake_run), \
                mock.patch("core.deployment_engine.is_root", return_value=True):
            result = self._engine(tmp).apply([cs], confirm=lambda _t: True)
        self.assertTrue(result.ok, result.messages)
        self.assertNotIn(["do-something"], calls)
        self.assertTrue(any("уже выполнено" in step.detail for step in result.steps))

    def test_keyboard_interrupt_rolls_back(self):
        def fake_run(argv, timeout=None, **kw):
            if argv == ["boom"]:
                raise KeyboardInterrupt
            return subprocess.CompletedProcess(argv, 0, "", "")

        module = FakeDeployModule("intr")
        class InterruptModule(FakeDeployModule):
            pass
        module = InterruptModule("intr")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.conf"
            target.write_text("old\n", encoding="utf-8")
            plan = ModulePlan("intr", "intr")
            files = [FileChange(str(target), "new\n")]
            plan.files = files
            cs = ChangeSet(module=module, plan=plan, files=files,
                           commands=[CommandAction("boom", ["boom"])])
            with mock.patch("core.deployment_engine.run", side_effect=fake_run), \
                    mock.patch("core.deployment_engine.is_root", return_value=True):
                with self.assertRaises(KeyboardInterrupt):
                    self._engine(tmp).apply([cs], confirm=lambda _t: True)
            self.assertEqual(target.read_text(encoding="utf-8"), "old\n")

    def test_confirm_sees_prepare_apply_actions(self):
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "new.conf"
            plan = ModulePlan("prev", "prev")
            plan.settings["path"] = str(target)
            cs = ChangeSet(module=FakeDeployModule("prev", prepare_adds=True),
                           plan=plan, files=[], commands=[])
            with mock.patch("core.deployment_engine.run",
                            return_value=subprocess.CompletedProcess([], 0, "", "")), \
                    mock.patch("core.deployment_engine.is_root", return_value=True):
                result = self._engine(tmp).apply([cs], confirm=lambda text: seen.append(text) or True)
            self.assertTrue(result.ok, result.messages)
            self.assertIn("добавленная команда", seen[0])
            self.assertIn(str(target), seen[0])
            self.assertEqual(target.read_text(encoding="utf-8"), "prepared\n")

    def test_fail_closed_without_confirm(self):
        module = FakeDeployModule("noconfirm")
        plan = ModulePlan("noconfirm", "noconfirm")
        cs = ChangeSet(module=module, plan=plan, files=[], commands=[])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("core.deployment_engine.is_root", return_value=True):
            result = self._engine(tmp).apply([cs])
        self.assertFalse(result.ok)
        self.assertIn("отменено", " ".join(result.messages))

    def test_reassigned_prepare_commands_executed(self):
        calls = []

        class Reassign(FakeDeployModule):
            def prepare_apply(self, plan):
                plan.commands = [CommandAction("new", ["new-cmd"])]
                return plan.files

        module = Reassign("reassign")
        plan = ModulePlan("reassign", "reassign")
        plan.commands = [CommandAction("old", ["old-cmd"])]
        cs = ChangeSet(module=module, plan=plan, files=[], commands=plan.commands)

        def fake_run(argv, timeout=None, **kw):
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("core.deployment_engine.run", side_effect=fake_run), \
                mock.patch("core.deployment_engine.is_root", return_value=True):
            result = self._engine(tmp).apply([cs], confirm=lambda _t: True)
        self.assertTrue(result.ok, result.messages)
        self.assertIn(["new-cmd"], calls)
        self.assertNotIn(["old-cmd"], calls)


class BackupFixTest(unittest.TestCase):
    def test_mode_change_rolled_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "same.conf"
            target.write_text("same\n", encoding="utf-8")
            os.chmod(target, 0o644)
            backup = BackupManager(root=Path(tmp) / "backups", stamp="m")
            self.assertFalse(backup.write(target, "same\n", 0o600))
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            backup.restore_all()
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_tampered_copy_not_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.conf"
            target.write_text("old\n", encoding="utf-8")
            backup = BackupManager(root=Path(tmp) / "backups", stamp="h")
            backup.write(target, "new\n")
            copy = Path(backup.backup_set.entries[0].backup)
            copy.write_text("tampered\n", encoding="utf-8")
            errors = backup.restore_all()
            self.assertTrue(errors)
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")


class LoggerWebFixTest(unittest.TestCase):
    def test_logger_private_permissions(self):
        import logging

        from core.logger import setup_logging

        logger = logging.getLogger("ulim")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "logs"
            directory.mkdir()
            saved = list(logger.handlers)
            logger.handlers = []
            try:
                log_file = setup_logging(log_dir=directory, console=False)
                self.assertIsNotNone(log_file)
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o600)
            finally:
                for handler in list(logger.handlers):
                    handler.close()
                    logger.removeHandler(handler)
                logger.handlers = saved

    def test_host_allowlist_blocks_rebinding(self):
        from web.server import Handler

        handler = object.__new__(Handler)
        handler.allowed_hosts = {"127.0.0.1", "localhost", "::1"}
        for host, expected in (
            ("127.0.0.1:9090", True),
            ("localhost:9090", True),
            ("[::1]:9090", True),
            ("evil.example:9090", False),
            ("evil.example@127.0.0.1:9090", False),
            ("", False),
        ):
            handler.headers = {"Host": host}
            self.assertEqual(handler._host_ok(), expected, host)

    def test_load_password_replaces_symlink_and_fixes_mode(self):
        from web import server as web_server

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret-target"
            target.write_text("original\n", encoding="utf-8")
            link = Path(tmp) / "web.pass"
            link.symlink_to(target)
            with mock.patch.object(web_server, "PASSWORD_FILE", link), \
                    mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ULIM_WEB_PASSWORD", None)
                password = web_server.load_password()
            self.assertNotIn(password, ("", "original"))
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
            self.assertFalse(link.is_symlink())
            self.assertEqual(stat.S_IMODE(link.stat().st_mode), 0o600)

    def test_action_log_private(self):
        from web import server as web_server

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "web-actions.jsonl"
            with mock.patch.object(web_server, "ACTION_LOG", path):
                web_server.log_action("apply", "nginx", True, "ok")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                data = web_server.actions_payload()
            self.assertEqual(data["entries"][0]["target"], "nginx")

    def test_web_and_simple_apply_are_not_dry_run(self):
        from ui import simple
        from web import server as web_server

        self.assertIn("dry_run=False", inspect.getsource(web_server.apply_module))
        self.assertIn("dry_run=False", inspect.getsource(simple._apply))

    def test_plan_apply_uses_root_not_allow_apply(self):
        from web.server import HTML

        self.assertNotIn("нужен запуск с --allow-apply", HTML)
        self.assertIn("state.status.root", HTML)


class ModuleSecurityTest(unittest.TestCase):
    def test_sssd_stdin_and_service_sync(self):
        class View:
            def port_free(self, *args):
                return True

            def port_owner(self, *args):
                return ""

        module = SssdModule()
        plan = module.analyze(View())
        self.assertEqual(module.service, "")
        plan.settings.update({
            "domain": "au-team.irpo", "server": "10.0.0.2", "admin_password": "pa'ss",
        })
        files = module.prepare_apply(plan)
        self.assertEqual(module.service, "sssd")
        self.assertFalse(any(f.path.endswith(".sh") for f in files))
        join = next(c for c in plan.commands if c.description == "вступить в домен")
        self.assertNotIn("pa'ss", " ".join(join.argv))
        self.assertEqual(join.input_text, "pa'ss\n")
        self.assertTrue(join.detach_tty)
        plan.settings["domain"] = "bad.lan;id"
        self.assertEqual(module.render(plan), [])

    def test_gre_rejects_injected_name(self):
        module = GreModule()
        plan = ModulePlan("gre", "GRE")
        plan.settings.update({"name": "x; id", "local": "10.0.0.1",
                              "remote": "10.0.0.2", "address": "10.1.0.1/30"})
        self.assertEqual(module.render(plan), [])
        self.assertTrue(plan.warnings)

    def test_wireguard_rejects_postup_injection(self):
        module = WireguardModule()
        plan = ModulePlan("wireguard", "WG")
        plan.settings.update({
            "hostname": "h", "subnet": "10.66.0.0/24",
            "server_ip": "10.66.0.1", "client_ip": "10.66.0.2",
            "listen_port": 51820, "endpoint": "",
            "server_private": "privA", "server_public": "pubA",
            "client_private": "privB", "client_public": "pubB",
            "peer_public_key": "peerpub",
            "peer_endpoint": "1.2.3.4:51820\nPostUp = id",
        })
        self.assertEqual(module.render(plan), [])
        plan.settings["peer_endpoint"] = "1.2.3.4:51820"
        self.assertTrue(module.render(plan))

    def test_config_injection_rejected(self):
        zabbix = importlib.import_module("modules.zabbix-agent.module").ZabbixAgentModule()
        plan = ModulePlan("zabbix-agent", "Z")
        plan.settings.update({"server": "127.0.0.1\nUserParameter=id,id", "hostname": "h"})
        self.assertEqual(zabbix.render(plan), [])

        rsyslog = RsyslogModule()
        plan = ModulePlan("rsyslog", "R")
        plan.settings["port"] = '514")\naction(type="omfwd"'
        self.assertEqual(rsyslog.render(plan), [])

        keep = KeepalivedModule()
        plan = ModulePlan("keepalived", "K")
        plan.settings.update({
            "interface": "eth0\n    script \"/tmp/x\"", "vip": "192.168.1.50",
            "prefix": 24, "router_id": 50, "priority": 100,
        })
        self.assertEqual(keep.render(plan), [])

    def test_path_overrides_ignored(self):
        view = make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.10.10")})
        topo = topology.TopologyEngine().build(view)
        tv = topology.TopologyView(topo, view)
        # chrony
        module = chrony_mod.ChronyModule()
        plan = module.analyze(tv)
        plan.settings.update({"config_path": "/etc/passwd", "standalone": True})
        files = module.render(plan)
        self.assertTrue(all(f.path != "/etc/passwd" for f in files))
        # nfs-server
        module = nfs_server_mod.NfsServerModule()
        plan = module.analyze(tv)
        plan.settings.update({"path": "/etc/shadow", "standalone": True})
        files = module.render(plan)
        self.assertTrue(all(f.path != "/etc/shadow" for f in files))
        # mariadb
        module = mariadb_mod.MariadbModule()
        plan = module.analyze(tv)
        plan.settings["config_path"] = "/etc/cron.d/evil"
        files = module.render(plan)
        self.assertTrue(all(f.path != "/etc/cron.d/evil" for f in files))
        # vsftpd
        module = vsftpd_mod.VsftpdModule()
        plan = module.analyze(tv)
        plan.settings["config"] = "/etc/cron.d/evil"
        files = module.render(plan)
        self.assertTrue(all(f.path != "/etc/cron.d/evil" for f in files))
        # php-fpm
        module = php_fpm_mod.PhpFpmModule()
        plan = module.analyze(tv)
        plan.settings["config"] = "/etc/cron.d/evil"
        files = module.render(plan)
        self.assertTrue(all(f.path != "/etc/cron.d/evil" for f in files))

    def test_domain_users_password_via_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp) / "users.csv"
            csv.write_text("hquser1,Parol1,mail=u1@au-team.irpo\nbad;login,pass\n", encoding="utf-8")
            module = domain_users.DomainUsersModule()
            plan = ModulePlan("domain-users", "U")
            plan.settings.update({"csv": str(csv), "group": "hq"})
            module.prepare_apply(plan)
            create = next(c for c in plan.commands if "создать пользователя" in c.description)
            self.assertNotIn("Parol1", create.argv)
            self.assertEqual(create.input_text, "Parol1\nParol1\n")
            self.assertTrue(create.detach_tty)
            self.assertFalse(any("bad;login" in c.description for c in plan.commands))

    def test_mariadb_sql_escaping_and_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "dump.sql"
            dump.write_text("SELECT 1;\n", encoding="utf-8")
            module = mariadb_mod.MariadbModule()
            plan = ModulePlan("mariadb", "DB")
            plan.settings.update({
                "bind_address": "127.0.0.1", "port": 3306,
                "config_path": "/etc/my.cnf.d/ulim.cnf",
                "dump": str(dump), "database": "webdb",
                "user": "webuser", "password": "pa'ss",
            })
            files = module.prepare_apply(plan)
            sql_file = next(f for f in files if f.path.endswith("db-user.sql"))
            self.assertIn("pa''ss", sql_file.content)
            self.assertEqual(sql_file.mode, 0o600)
            self.assertTrue(any("создать базу webdb" in c.description for c in plan.commands))

    def test_users_password_not_in_argv(self):
        module = UsersModule()
        plan = ModulePlan("users", "U")
        plan.settings.update({
            "accounts": "", "name": "alice", "password": "secret",
            "uid": "", "sudo": False, "shell": "/bin/bash",
        })
        calls = []

        def fake_run(self, argv, timeout=15, input_text=None):
            calls.append((list(argv), input_text))
            if argv[:1] == ["id"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            if argv[:1] == ["openssl"]:
                return subprocess.CompletedProcess(argv, 0, "$6$hash\n", "")
            if argv[:1] == ["getent"]:
                return subprocess.CompletedProcess(argv, 2, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(UsersModule, "run", fake_run):
            module.prepare_apply(plan)
        pw_cmd = next(c for c in plan.commands if "задать пароль" in c.description)
        self.assertEqual(pw_cmd.argv, ["chpasswd", "-e"])
        self.assertEqual(pw_cmd.input_text, "alice:$6$hash\n")
        self.assertNotIn("secret", " ".join(pw_cmd.argv))

    def test_ca_permissions_and_san_validation(self):
        module = ca_mod.CaModule()
        plan = ModulePlan("ca", "CA")
        plan.settings.update({"key": "rsa", "common_name": "srv.lan",
                              "dir": "/tmp/ulim-ca-test", "days": 30, "san": ""})
        with mock.patch.object(module, "tool", staticmethod(lambda name: "/usr/bin/" + name)):
            module.prepare_apply(plan)
        flat = [" ".join(c.argv) for c in plan.commands]
        self.assertTrue(any("chmod 700 /tmp/ulim-ca-test" in c for c in flat))
        self.assertTrue(any("chmod 600 /tmp/ulim-ca-test/ca.key" in c for c in flat))
        self.assertTrue(any("chmod 600 /tmp/ulim-ca-test/server.key" in c for c in flat))
        plan.settings["san"] = "DNS:a.lan\ninclude /etc/passwd"
        self.assertEqual(module.prepare_apply(plan), [])

    def test_dnsmasq_recomputes_stale_range(self):
        module = dnsmasq_mod.DnsmasqModule()
        view = make_snapshot(
            interfaces={"eth0": lan_iface("eth0", "192.168.10.10")},
        )
        topo = topology.TopologyEngine().build(view)
        plan = module.analyze(topology.TopologyView(topo, view))
        self.assertTrue(plan.settings["dhcp_start"].startswith("192.168.10."))
        plan.settings.update({"subnet": "10.20.0.0/24", "address": "10.20.0.1"})
        files = module.reconfigure(plan)
        self.assertIn("dhcp-range=10.20.0.", files[0].content)
        self.assertNotIn("192.168.10.", files[0].content)

    def test_dnsmasq_keeps_upstream_after_resolv_switch(self):
        module = dnsmasq_mod.DnsmasqModule()
        snapshot = make_snapshot(
            interfaces={"eth0": lan_iface("eth0", "10.0.2.15")},
            dns_servers=["127.0.0.1"],
        )
        topo = topology.TopologyEngine().build(snapshot)
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "ulim-dnsmasq.conf"
            conf.write_text("no-resolv\nserver=10.0.2.3\n", encoding="utf-8")
            with mock.patch.object(dnsmasq_mod, "CONFIG", str(conf)):
                plan = module.analyze(topology.TopologyView(topo, snapshot))
        self.assertEqual(plan.settings["upstream_dns"], ["10.0.2.3"])
        self.assertEqual(plan.settings["dhcp_start"][:7], "10.0.2.")

    def test_httpd_single_prepare_apply_layout(self):
        module = httpd_mod.HttpdModule()
        plan = ModulePlan("httpd", "HTTPD")
        plan.settings.update({"port": 80, "server_name": "web.lan",
                              "root": "/var/www/html", "app_dir": ""})
        with mock.patch.object(httpd_mod.HttpdModule, "detect_service",
                               return_value="apache2"):
            files = module.prepare_apply(plan)
        self.assertEqual(module.service, "apache2")
        self.assertEqual(files[0].path, "/etc/apache2/conf-available/ulim.conf")
        self.assertEqual(sum(1 for c in plan.commands if c.argv[:1] == ["a2enconf"]), 1)

    def test_nfs_client_unit_and_mkdir_follow_mountpoint(self):
        self.assertEqual(nfs_client_mod.unit_name("/mnt/my-nfs"), "mnt-my\\x2dnfs.mount")
        module = nfs_client_mod.NfsClientModule()
        plan = ModulePlan("nfs-client", "NFS")
        plan.settings.update({"server": "192.168.10.2", "remote_path": "/srv/nfs/ulim",
                              "mountpoint": "/mnt/data"})
        files = module.reconfigure(plan)
        self.assertEqual(module.service, "mnt-data.mount")
        self.assertTrue(any(f.path == "/etc/systemd/system/mnt-data.mount" for f in files))
        self.assertTrue(any(c.argv == ["mkdir", "-p", "/mnt/data"] for c in plan.commands))
        plan.settings["mountpoint"] = "/mnt/a b"
        self.assertEqual(module.render(plan), [])

    def test_nginx_auth_file_readable_and_validation(self):
        module = NginxModule()
        plan = ModulePlan("nginx", "nginx")
        plan.settings.update({
            "port": 80, "server_name": "web.lan", "root": "/var/www/html",
            "address": "", "proxy_pass": "", "auth_user": "admin",
            "auth_password": "secret",
        })
        files = module.render(plan)
        htpasswd = next(f for f in files if ".htpasswd" in f.path)
        self.assertEqual(htpasswd.mode, 0o644)
        plan.settings["auth_user"] = "admin\nroot"
        self.assertEqual(module.render(plan), [])
        plan.settings["auth_user"] = "admin"
        plan.settings["root"] = "/etc"
        self.assertEqual(module.render(plan), [])

    def test_samba_rejects_path_escape(self):
        module = samba_mod.SambaModule()
        plan = ModulePlan("samba", "Samba")
        plan.settings.update({"share": "ulim", "path": "/etc"})
        self.assertEqual(module.render(plan), [])
        plan.settings["path"] = "/srv/samba/ulim"
        plan.settings["share"] = "ulim\nread only = no"
        self.assertEqual(module.render(plan), [])


class CoreMediumFixTest(unittest.TestCase):
    def test_effective_ports_replaces_static_port(self):
        module = SimpleNamespace(id="nginx", ports=[(80, "tcp")])
        plan = SimpleNamespace(settings={"port": 8080, "planned_ports": [["tcp", 443]]})
        self.assertEqual(effective_ports(module, plan), {("tcp", 8080), ("tcp", 443)})
        cs = ChangeSet(module=module, plan=plan)
        self.assertEqual(ConfigurationEngine._effective_ports(cs), {("tcp", 8080), ("tcp", 443)})

    def test_overridden_port_conflict_substring_fixed(self):
        from modules.base import ModulePlan as MP
        from core.topology import Conflict

        module = SimpleNamespace(id="nginx", service="nginx", ports=[(80, "tcp")])
        plan = MP("nginx", "nginx", settings={"port": 80})
        plan.conflicts.append(Conflict("port-conflict", "warning",
                                       "Порт tcp/8080 нужен и A, и B"))
        cs = ChangeSet(module=module, plan=plan, files=[], commands=[])
        view = SimpleNamespace(port_owner=lambda port, proto: "otherproc")
        cli._validate_overridden_ports(cs, [cs], view, {"port": 80})
        self.assertTrue(any(c.severity == "critical" for c in plan.conflicts))

    def test_state_and_network_unicode_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_bytes(b'{"components": {"x": "\xff"}}')
            store = StateStore(path).load()
            self.assertEqual(store.data["components"], {})
            net = Path(tmp) / "network.json"
            net.write_bytes(b'{"eth0": "\xff", "../../x": "10.0.0.1/24"}')
            from core.network_override import load_overrides
            self.assertEqual(load_overrides(net), {})

    def test_fleet_mask_mismatch_overlapping_different_netaddr(self):
        def snap(addr, prefix):
            iface = Interface(name="eth0", kind="ethernet", state="UP",
                              ips=[IpAddr(addr, prefix, 4, scope="global")])
            return Snapshot(
                system=SystemInfo("h", "t", "T", "1", "6", "x", "dnf", True),
                interfaces={"eth0": iface}, routes=[], neighbours=[],
                dns_servers=[], dns_source="", listeners=[], services={},
            )

        scans = [
            fleet.HostScan(Node("a", "10.0.0.1"), True, "", snap("192.168.1.5", 24)),
            fleet.HostScan(Node("b", "10.0.0.2"), True, "", snap("192.168.1.200", 25)),
        ]
        issues = fleet.fleet_issues(scans)
        self.assertTrue(any(i.kind == "mask-mismatch" for i in issues))

    def test_host_discovery_collapses_overlap(self):
        snapshot = make_snapshot(interfaces={"eth0": lan_iface("eth0", "192.168.1.5", 24)})
        targets, networks, _ = host_discovery._scan_targets(snapshot, 4096, ["192.168.1.0/25"])
        self.assertEqual(len(targets), len(set(targets)))
        self.assertEqual(networks, ["192.168.1.0/24"])

    def test_topology_link_local_not_duplicate(self):
        a = Interface(name="eth0", kind="ethernet", state="UP", ips=[
            IpAddr("192.168.1.5", 24, 4, scope="global"),
            IpAddr("fe80::1", 64, 6, scope="link"),
        ])
        b = Interface(name="eth1", kind="ethernet", state="UP", ips=[
            IpAddr("192.168.2.5", 24, 4, scope="global"),
            IpAddr("fe80::1", 64, 6, scope="link"),
        ])
        topo = topology.TopologyEngine().build(
            make_snapshot(interfaces={"eth0": a, "eth1": b})
        )
        self.assertFalse(any(c.kind == "ip-duplicate" for c in topo.conflicts))

    def test_parse_addr_json_bad_data_does_not_crash_topology(self):
        interfaces = parse_addr_json(
            '[{"ifname":"eth0","addr_info":[{"family":"inet","prefixlen":24}]}]'
        )
        self.assertEqual(interfaces[0].ips, [])
        topology.TopologyEngine().build(make_snapshot(interfaces={"eth0": interfaces[0]}))

    def test_packaging_query_rejects_option_like_name(self):
        self.assertFalse(packaging.valid_package_name("-oFoo"))
        with mock.patch.object(packaging, "_run") as run:
            self.assertFalse(packaging.is_installed("-oFoo"))
            run.assert_not_called()

    def test_proxmox_no_redirects(self):
        handler = proxmox._NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://evil"))

    def test_validation_http_blocks_redirect_and_bad_scheme(self):
        result = ValidationEngine().http("file:///etc/passwd")
        self.assertIsNone(result.ok)
        self.assertEqual(ValidationEngine().ping("-c 1 127.0.0.1").ok, None)

    def test_simple_ui_step_fields(self):
        from ui import simple

        class FakeEngine:
            def __init__(self, *args, **kwargs):
                pass

            def apply(self, changesets, confirm=None):
                return DeploymentResult(
                    ok=False, dry_run=False,
                    steps=[Step("m", "health", "check", False, "fail")],
                )

        plan = ModulePlan("m", "m")
        cs = ChangeSet(module=FakeDeployModule("m"), plan=plan, files=[], commands=[])
        out = io.StringIO()
        with mock.patch.object(simple, "_build", return_value=[cs]), \
                mock.patch("core.deployment_engine.DeploymentEngine", FakeEngine), \
                mock.patch("core.system.is_root", return_value=True), \
                mock.patch.object(simple, "_ask", return_value="y"), \
                mock.patch("core.backup.BackupManager"), \
                mock.patch("core.validation_engine.ValidationEngine"), \
                mock.patch("core.state.StateStore") as state, \
                contextlib.redirect_stdout(out):
            state.return_value.load.return_value = None
            simple._apply("m")
        self.assertIn("FAIL health check: fail", out.getvalue())


if __name__ == "__main__":
    unittest.main()
