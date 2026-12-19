"""Локальные учётные записи и sudo без пароля (только при явном sudo=true).

--set users:accounts=sshuser:P@ssw0rd:2026:sudo,net_admin:P@ssw0rd::sudo
      формат: имя:пароль[:uid][:sudo]
--set users:name=sshuser --set users:password=... [users:uid=2026] [users:sudo=true]

Пароль не попадает в argv: хэш считается `openssl passwd -6 -stdin` (пароль
передаётся через stdin) и передаётся через `usermod -p`. Если хэш посчитать
не удалось, usermod не запускается. sudo без пароля по умолчанию выключен и
выдаётся только при явном sudo=true (4-е поле sudo/true/1/yes/да или
users:sudo=true) — файл /etc/sudoers.d/ulim-<имя> (0440). Имя, uid и shell
проверяются до формирования файлов и команд.
"""
from __future__ import annotations

import re

from modules.base import BaseModule, CheckResult, CommandAction, FileChange, ModulePlan

SUDOERS_DIR = "/etc/sudoers.d"
HEADER = "# Управляется ULIM (linux-infra-manager). Не редактировать вручную.\n"
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
SHELL_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
UID_MIN = 1
UID_MAX = 60000


def _is_true(value) -> bool:  # noqa: ANN001
    """Явно истинное значение из --set/accounts (bool, 1 или true/yes/да)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    return str(value).strip().lower() in ("1", "true", "yes", "on", "да", "sudo")


def validate_username(name: str) -> str:
    """Текст ошибки для имени пользователя или пустая строка."""
    if not name:
        return "пустое имя"
    if len(name) > 32:
        return "имя длиннее 32 символов"
    if name == "root":
        return "имя root запрещено"
    if not USERNAME_RE.match(name):
        return "недопустимые символы в имени (нужно ^[a-z_][a-z0-9_-]*$)"
    return ""


def validate_uid(uid) -> str:  # noqa: ANN001
    """Текст ошибки для uid или пустая строка (пустой uid допустим)."""
    text = str(uid).strip() if uid not in (None, "") else ""
    if not text:
        return ""
    if not re.fullmatch(r"[0-9]+", text):
        return f"uid {text!r} должен быть целым неотрицательным числом"
    value = int(text)
    if not UID_MIN <= value <= UID_MAX:
        return f"uid {value} вне диапазона {UID_MIN}..{UID_MAX}"
    return ""


def validate_shell(shell: str) -> str:
    """Текст ошибки для пути shell или пустая строка."""
    if not shell:
        return "пустой shell"
    if len(shell) > 128:
        return "слишком длинный путь shell"
    if shell == "/" or shell.endswith("/") or ".." in shell:
        return f"недопустимый путь shell {shell!r}"
    if not SHELL_RE.match(shell):
        return f"недопустимые символы в shell {shell!r}"
    return ""


def parse_accounts(plan_settings: dict) -> list[dict]:
    """Список учётных записей из accounts=... или одиночных name/password."""
    accounts: list[dict] = []
    raw = str(plan_settings.get("accounts") or "")
    global_sudo = _is_true(plan_settings.get("sudo"))
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(":")
        name = parts[0].strip()
        if not name:
            continue
        accounts.append({
            "name": name,
            "password": parts[1] if len(parts) > 1 else "",
            "uid": parts[2].strip() if len(parts) > 2 else "",
            # без 4-го поля sudo выдаётся только при явном users:sudo=true
            "sudo": _is_true(parts[3]) if len(parts) > 3 else global_sudo,
        })
    single = str(plan_settings.get("name") or "").strip()
    if single and all(item["name"] != single for item in accounts):
        accounts.append({
            "name": single,
            "password": str(plan_settings.get("password") or ""),
            "uid": str(plan_settings.get("uid") or "").strip(),
            "sudo": _is_true(plan_settings.get("sudo")),
        })
    return accounts


class UsersModule(BaseModule):
    id = "users"
    title = "Учётные записи"
    description = "Локальные пользователи и sudo без пароля (только при sudo=true)"
    packages = {}
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        plan.settings.update({
            "accounts": "", "name": "", "password": "", "uid": "", "sudo": False,
            "shell": "/bin/bash",
        })
        plan.warnings.append(
            "Без параметров ничего не создаётся: "
            "--set users:accounts=имя:пароль[:uid][:sudo],..."
        )
        plan.notes.append(
            f"sudo без пароля: {SUDOERS_DIR}/ulim-<имя> (только при явном sudo=true)"
        )
        return plan

    @staticmethod
    def _warn(plan: ModulePlan, message: str) -> None:
        if message not in plan.warnings:
            plan.warnings.append(message)

    def _validated_accounts(self, plan: ModulePlan) -> tuple[list[dict], str]:
        """Проверенные учётные записи и shell; ошибки — в plan.warnings."""
        shell = str(plan.settings.get("shell") or "/bin/bash")
        shell_error = validate_shell(shell)
        if shell_error:
            self._warn(plan, f"Shell {shell!r} отклонён: {shell_error}; "
                             "учётные записи не создаются")
            return [], shell
        valid: list[dict] = []
        for account in parse_accounts(plan.settings):
            name = account["name"]
            errors = []
            name_error = validate_username(name)
            if name_error:
                errors.append(name_error)
            uid_error = validate_uid(account["uid"])
            if uid_error:
                errors.append(uid_error)
            if errors:
                self._warn(plan, f"Учётная запись {name!r} отклонена: "
                                 + "; ".join(errors))
                continue
            valid.append(account)
        return valid, shell

    def prepare_apply(self, plan: ModulePlan) -> list[FileChange]:
        accounts, shell = self._validated_accounts(plan)
        plan.commands.clear()
        for account in accounts:
            name = account["name"]
            existed = self.run(["id", name], timeout=5).returncode == 0
            old_hash = self._shadow_hash(name) if existed else ""
            argv = ["useradd", "-m", "-s", shell]
            if account["uid"]:
                argv += ["-u", str(account["uid"])]
            argv.append(name)
            plan.commands.append(CommandAction(
                f"создать пользователя {name}", argv,
                check_argv=["id", name], rollback_argv=["userdel", name],
            ))
            password = account["password"]
            if password:
                if "\n" in password or "\r" in password:
                    self._warn(plan, f"Пароль {name} не задан: перевод строки "
                                     "в пароле недопустим")
                    continue
                hashed = self._hash_password(password)
                if not hashed:
                    self._warn(
                        plan,
                        f"Пароль {name} не задан: не удалось посчитать хэш "
                        "(нужен openssl: openssl passwd -6 -stdin)",
                    )
                    continue
                # Хэш передаём через stdin (chpasswd -e), а не аргументом.
                # Для существующего пользователя сохраняем прежний хэш для отката.
                rollback = []
                if existed and old_hash:
                    rollback = ["usermod", "-p", old_hash, name]
                plan.commands.append(CommandAction(
                    f"задать пароль {name}",
                    ["chpasswd", "-e"],
                    rollback_argv=rollback,
                    input_text=f"{name}:{hashed}\n",
                ))
        return self.render(plan)

    def _shadow_hash(self, name: str) -> str:
        """Текущий хэш пароля из /etc/shadow (для отката изменения пароля)."""
        out = self.run(["getent", "shadow", name], timeout=5)
        if out.returncode != 0 or not out.stdout:
            return ""
        parts = out.stdout.strip().split(":", 2)
        if len(parts) < 2:
            return ""
        value = parts[1]
        # Хэш не должен содержать переводов строк/двоеточий (защита argv).
        if not value or any(ch in value for ch in ("\n", "\r", ":", "\x00")):
            return ""
        return value

    def _hash_password(self, password: str) -> str:
        """SHA-512 хэш через stdin; пустая строка при ошибке/нет openssl."""
        if not self.tool("openssl"):
            return ""
        out = self.run(["openssl", "passwd", "-6", "-stdin"], timeout=10,
                       input_text=password + "\n")
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        return ""

    def render(self, plan: ModulePlan) -> list[FileChange]:
        accounts, _shell = self._validated_accounts(plan)
        files = []
        for account in accounts:
            if not account["sudo"]:
                continue
            content = HEADER + f"{account['name']} ALL=(ALL) NOPASSWD: ALL\n"
            files.append(FileChange(
                path=f"{SUDOERS_DIR}/ulim-{account['name']}", content=content,
                mode=0o440, reason="sudo без пароля",
            ))
        return files

    def validate_static(self, files: list[FileChange]) -> list[CheckResult]:
        if not self.tool("visudo"):
            return [CheckResult("visudo -c", None, "visudo не установлен")]
        results = []
        import tempfile
        from pathlib import Path

        for change in files:
            with tempfile.NamedTemporaryFile("w", suffix=".sudoers", delete=False) as fh:
                fh.write(change.content.replace("Управляется ULIM", "ULIM"))
                tmp = fh.name
            try:
                out = self.run(["visudo", "-cf", tmp])
            finally:
                Path(tmp).unlink(missing_ok=True)
            results.append(CheckResult(f"visudo {change.path}", out.returncode == 0,
                                       (out.stdout + out.stderr).strip()[:300]))
        return results

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        results: list[CheckResult] = []
        for account in parse_accounts(plan.settings if plan else {}):
            name = account["name"]
            name_error = validate_username(name)
            if name_error:
                results.append(CheckResult(f"пользователь {name}", False,
                                           f"некорректное имя: {name_error}"))
                continue
            out = self.run(["id", name])
            results.append(CheckResult(f"пользователь {name}", out.returncode == 0,
                                       out.stdout.strip() or out.stderr.strip()))
            if account["sudo"]:
                sudo = self.run(["sudo", "-n", "-l", "-U", name])
                results.append(CheckResult(
                    f"sudo без пароля {name}",
                    sudo.returncode == 0 and "NOPASSWD" in sudo.stdout,
                    "NOPASSWD" if "NOPASSWD" in sudo.stdout else (sudo.stderr.strip() or "нет"),
                ))
        return results
