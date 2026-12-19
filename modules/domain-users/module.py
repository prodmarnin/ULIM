"""Импорт пользователей в домен Samba DC из CSV.

--set domain-users:csv=/path/users.csv [domain-users:group=hq]

CSV (по одной записи на строку): логин,пароль[,атрибут=значение,...]
Выполняется на контроллере домена (samba-tool). Занятый логин пропускается
через check: `samba-tool user list` в health/плане не парсится, поэтому
повторный импорт того же пользователя даст ошибку команды и откат.
"""
from __future__ import annotations

import re
from pathlib import Path

from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan, read_text

LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ATTR_WHITELIST = frozenset({
    "mail", "mail-address", "given-name", "surname", "display-name", "initials",
    "telephone-number", "department", "company", "description", "job-title",
    "uid-number", "gid-number", "login-shell", "home-directory", "unix-home",
    "gecos", "profile-path", "script-path", "home-drive",
})
ATTR_ALIASES = {
    "givenname": "given-name", "displayname": "display-name",
    "mailaddress": "mail-address", "telephonenumber": "telephone-number",
    "jobtitle": "job-title", "uidnumber": "uid-number", "gidnumber": "gid-number",
    "loginshell": "login-shell", "homedirectory": "home-directory",
    "unixhome": "unix-home", "profilepath": "profile-path",
    "scriptpath": "script-path", "homedrive": "home-drive",
}


def valid_login(value: str) -> bool:
    return bool(LOGIN_RE.match(value)) and value not in (".", "..")


def parse_csv(text: str) -> list[dict]:
    """CSV → [{login, password, attrs}] без пустых и комментарных строк."""
    result = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2 or not parts[0] or not parts[1]:
            continue
        attrs = []
        for extra in parts[2:]:
            if "=" in extra:
                key, _, value = extra.partition("=")
                key = key.strip().lower()
                key = ATTR_ALIASES.get(key, key)
                value = value.strip()
                if key in ATTR_WHITELIST and not any(ch in value for ch in ("\n", "\r", "\x00")):
                    attrs += ["--" + key, value]
        result.append({"login": parts[0], "password": parts[1], "attrs": attrs})
    return result


class DomainUsersModule(BaseModule):
    id = "domain-users"
    title = "Пользователи домена"
    description = "Импорт учётных записей в Samba DC из CSV"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({"csv": "", "group": ""})
        plan.warnings.append(
            "Без файла ничего не импортируется: --set domain-users:csv=/path/users.csv"
        )
        return plan

    def render(self, plan: ModulePlan) -> list:
        """Конфигов нет: всё выполняется командами в prepare_apply."""
        return []

    def _rows(self, plan: ModulePlan) -> list[dict]:
        path = str(plan.settings.get("csv") or "")
        if not path or not Path(path).is_file():
            return []
        return parse_csv(read_text(path))

    def prepare_apply(self, plan: ModulePlan) -> list:
        plan.commands.clear()
        rows = self._rows(plan)
        if not rows:
            plan.warnings.append("CSV не найден или пуст: импорт не выполняется")
            return []
        group = str(plan.settings.get("group") or "").strip()
        if group and not valid_login(group):
            plan.warnings.append(f"Недопустимое имя группы {group!r}: импорт не выполняется")
            return []
        if group and self.tool("samba-tool"):
            listed = self.run(["samba-tool", "group", "list"], timeout=30)
            if group not in (listed.stdout or "").split():
                plan.commands.append(CommandAction(
                    f"создать группу {group}",
                    ["samba-tool", "group", "add", group],
                    rollback_argv=["samba-tool", "group", "delete", group],
                ))
        for row in rows:
            login = row["login"]
            if not valid_login(login):
                plan.warnings.append(f"Пользователь {login!r} пропущен: недопустимое имя")
                continue
            password = row["password"]
            if "\n" in password or "\r" in password:
                plan.warnings.append(f"Пользователь {login} пропущен: перевод строки в пароле")
                continue
            plan.commands.append(CommandAction(
                f"создать пользователя домена {login}",
                # Пароль НЕ в argv: samba-tool спрашивает его через getpass,
                # читаем из stdin дважды (detach_tty уводит от /dev/tty).
                ["samba-tool", "user", "create", login, *row["attrs"]],
                rollback_argv=["samba-tool", "user", "delete", login],
                input_text=password + "\n" + password + "\n",
                detach_tty=True,
            ))
            if group:
                plan.commands.append(CommandAction(
                    f"добавить {login} в группу {group}",
                    ["samba-tool", "group", "addmembers", group, login],
                    rollback_argv=["samba-tool", "group", "removemembers", group, login],
                ))
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        rows = self._rows(plan) if plan else []
        if not rows:
            return [CheckResult("пользователи домена", None, "CSV не задан")]
        out = self.run(["samba-tool", "user", "list"], timeout=30)
        login = rows[0]["login"]
        names = {line.strip() for line in (out.stdout or "").splitlines()}
        ok = out.returncode == 0 and login in names
        return [CheckResult(f"пользователь {login} в домене", ok,
                            "найден" if ok else (out.stdout + out.stderr).strip()[:200])]
