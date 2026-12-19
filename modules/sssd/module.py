"""SSSD: вход в домен (AD/LDAP).

Параметры домена не угадываются:
    --set sssd:domain=au-team.irpo --set sssd:server=<ip>
Без них план только объясняет шаги и ничего не пишет.

Конфиг /etc/sssd/sssd.conf (права 600) вставляется блоком ULIM.
Подключение к PAM выполняется вручную: authselect select sssd (или pam-auth-update).
"""
from __future__ import annotations

import re

from pathlib import Path

from modules.base import (BaseModule, CheckResult, CommandAction, FileChange, ModulePlan,
                          merge_managed_block, read_text)

CONFIG = "/etc/sssd/sssd.conf"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def valid_domain(value: str) -> bool:
    return bool(value) and bool(DOMAIN_RE.match(value)) and ".." not in value


def valid_server(value: str) -> bool:
    """IP-адрес или FQDN для ad_server (без переводов строк/метасимволов)."""
    if not value or ".." in value:
        return False
    try:
        import ipaddress

        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(HOST_RE.match(value))


class SssdModule(BaseModule):
    id = "sssd"
    title = "SSSD"
    description = "Вход в домен (AD/LDAP)"
    packages = {
        "dnf": ["sssd", "sssd-ad", "oddjob-mkhomedir"],
        "apt": ["sssd", "sssd-ad", "libpam-sss", "libnss-sss", "oddjob-mkhomedir"],
        "alt": ["sssd", "sssd-ad", "oddjob-mkhomedir"],
        "default": ["sssd"],
    }
    service = "sssd"
    config_paths = [CONFIG]
    provides = ["directory"]
    ports: list[tuple[int, str]] = []
    topology_keys = ["ports"]

    def _sync_service(self, plan: ModulePlan) -> None:
        domain = str(plan.settings.get("domain") or "").strip()
        if domain and not valid_domain(domain):
            plan.warnings.append(f"Недопустимый домен {domain!r}: нужны буквы/цифры/точки")
            domain = ""
        if domain:
            self.service = "sssd"
            plan.service_actions = ["enable", "restart"]
            # --set применяется после analyze: убираем устаревшее предупреждение
            plan.warnings[:] = [w for w in plan.warnings if not w.startswith("Домен не задан")]
        else:
            # sssd без домена не стартует: не пытаемся запускать службу
            self.service = ""
            plan.service_actions = []
            warning = "Домен не задан: --set sssd:domain=<домен> --set sssd:server=<ip>"
            if warning not in plan.warnings:
                plan.warnings.append(warning)

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.setdefault("domain", "")
        plan.settings.setdefault("server", "")
        plan.settings.setdefault("admin_password", "")
        plan.notes.append("После конфига включите вход в домен вручную: authselect select sssd")
        plan.notes.append("Порт LDAP/Kerberos обнаруживается в listening-портах, если DC рядом")
        for port, proto, service in ((389, "tcp", "LDAP"), (88, "tcp", "Kerberos"), (445, "tcp", "SMB")):
            if not view.port_free(port, proto):
                plan.notes.append(f"{service} ({proto}/{port}) уже слушает {view.port_owner(port, proto)}")
        self._sync_service(plan)
        return plan

    def reconfigure(self, plan: ModulePlan) -> list[FileChange]:
        self._sync_service(plan)
        files = self.render(plan)
        plan.files = files
        return files

    def render(self, plan: ModulePlan) -> list[FileChange]:
        s = plan.settings
        domain = str(s.get("domain") or "").strip()
        if not domain:
            return []
        if not valid_domain(domain):
            warning = f"Недопустимый домен {domain!r}: конфиг SSSD не формируется"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return []
        server = str(s.get("server") or "").strip()
        if server and not valid_server(server):
            warning = f"Недопустимый сервер домена {server!r}: конфиг SSSD не формируется"
            if warning not in plan.warnings:
                plan.warnings.append(warning)
            return []
        original = read_text(CONFIG)
        domain_block = f"""[domain/{domain}]
id_provider = ad
auth_provider = ad
access_provider = ad
ad_domain = {domain}"""
        if server:
            domain_block += f"\nad_server = {server}"
        if "[sssd]" in original:
            # Второй [sssd] сделал бы конфиг невалидным (дубль секции).
            # Добавляем только [domain/...], а в существующую [sssd] дописываем
            # domains=, если его там нет: без него sssd не стартует вообще.
            block = domain_block
            if "domains" not in re.search(r"^\[sssd\].*?(?=^\[|\Z)", original, re.S | re.M).group(0):
                original = re.sub(
                    r"(^\[sssd\][^\n]*\n)",
                    rf"\1domains = {domain}\n",
                    original, count=1, flags=re.M,
                )
                plan.notes.append(f"В [sssd] добавлено domains = {domain}")
            else:
                warning = (
                    f"В {CONFIG} [sssd] уже содержит domains: проверьте, что там есть "
                    f"domains = {domain} (ULIM не перезаписывает чужое значение)"
                )
                if warning not in plan.warnings:
                    plan.warnings.append(warning)
        else:
            block = f"""[sssd]
services = nss, pam
domains = {domain}

{domain_block}"""
        return [FileChange(path=CONFIG, content=merge_managed_block(original, self.id, block),
                           mode=0o600, reason="домен SSSD")]

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        """Ввод машины в домен, если задан пароль администратора.

        Пароль не попадает в argv и в файлы: adcli читает его из stdin
        (--stdin-password), процесс отсоединён от управляющего терминала.
        """
        self._sync_service(plan)
        files = super().prepare_apply(plan)
        plan.commands[:] = [c for c in plan.commands if c.description != "вступить в домен"]
        s = plan.settings
        domain = str(s.get("domain") or "").strip()
        server = str(s.get("server") or "").strip()
        password = str(s.get("admin_password") or "")
        if domain and server and password:
            if not valid_domain(domain) or not valid_server(server):
                warning = "Ввод в домен пропущен: недопустимый домен или сервер"
                if warning not in plan.warnings:
                    plan.warnings.append(warning)
            elif "\n" in password or "\r" in password:
                warning = "Ввод в домен пропущен: перевод строки в пароле недопустим"
                if warning not in plan.warnings:
                    plan.warnings.append(warning)
            else:
                plan.commands.append(CommandAction(
                    "вступить в домен",
                    ["adcli", "join", "--domain-controller", server,
                     "-U", "Administrator", "--stdin-password", domain],
                    check_argv=["test", "-f", "/etc/krb5.keytab"],
                    input_text=password + "\n",
                    detach_tty=True,
                ))
                note = f"Ввод в домен: adcli join через {server}"
                if note not in plan.notes:
                    plan.notes.append(note)
        plan.files = files
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        return [CheckResult("sssd.conf", None, "нет неразрушающей проверки: проверка службы в health")]

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        from core.validation_engine import ValidationEngine

        validator = ValidationEngine()
        if not self.service or "[domain/" not in read_text(CONFIG):
            # без [domain/...] sssd не стартует: проверять службу бессмысленно
            return [CheckResult("служба sssd", None, "домен не настроен: служба не запускается")]
        results = [validator.service(self.service)]
        keytab = self.run(["test", "-f", "/etc/krb5.keytab"], timeout=5)
        results.append(CheckResult("вступление в домен (krb5.keytab)", keytab.returncode == 0,
                                   "есть" if keytab.returncode == 0 else "нет: домен не введён"))
        if self.tool("getent") and plan and plan.settings.get("domain"):
            if not Path("/etc/krb5.keytab").exists():
                # без вступления в домен (keytab) запрос пользователя бессмыслен:
                # это не провал настройки SSSD, а шаг вне ULIM
                results.append(CheckResult(
                    "getent доменного пользователя", None,
                    "нет /etc/krb5.keytab: сначала вступите в домен (realm join / net ads join)",
                ))
            else:
                out = self.run(["getent", "passwd", "administrator@" + plan.settings["domain"]], timeout=15)
                results.append(CheckResult("getent доменного пользователя", out.returncode == 0,
                                           out.stdout.strip()[:200] or out.stderr.strip()[:200]))
        return results
