"""Веб-интерфейс ULIM (экспериментальный, в духе Cockpit).

Только стандартная библиотека: http.server + json.
  * по умолчанию 127.0.0.1:9090 и Basic-аутентификация (admin / пароль);
  * пароль: --password, ULIM_WEB_PASSWORD или ~/.config/ulim/web.pass
    (создаётся случайным, файл 0600);
  * применение модулей из веба запрещено, пока не передан --allow-apply
    (и требует root);
  * никаких shell-команд из запросов: только внутренние функции ULIM.
"""
from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PASSWORD_FILE = Path.home() / ".config" / "ulim" / "web.pass"
USER = "admin"
MAX_BODY = 4096

HTML = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>ULIM</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body { font-family: system-ui, sans-serif; margin: 0; background: #101418; color: #dde3ea; }
 header { padding: 14px 22px; background: #151b22; border-bottom: 1px solid #232c36;
          display: flex; gap: 14px; align-items: baseline; }
 header b { font-size: 20px; } header span { color: #7f8c9b; }
 main { padding: 18px 22px; display: grid; gap: 16px; max-width: 1100px; }
 .card { background: #151b22; border: 1px solid #232c36; border-radius: 10px; padding: 14px 18px; }
 .card h2 { margin: 0 0 10px; font-size: 14px; color: #7f8c9b; text-transform: uppercase; letter-spacing: .08em; }
 table { width: 100%; border-collapse: collapse; font-size: 14px; }
 th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid #1d2530; }
 th { color: #7f8c9b; font-weight: 500; }
 .ok { color: #46d98a; } .bad { color: #ef6b6b; } .dim { color: #7f8c9b; }
 button { background: #223247; color: #dde3ea; border: 1px solid #2f4460; border-radius: 6px;
          padding: 4px 10px; cursor: pointer; }
 button:hover { background: #2b3f5a; }
 #msg { color: #f0c674; min-height: 1em; }
</style>
</head>
<body>
<header><b>ULIM</b><span>Universal Linux Infrastructure Manager</span></header>
<main>
 <div class="card"><h2>Узел</h2><div id="host" class="dim">загрузка...</div></div>
 <div class="card"><h2>Интерфейсы</h2><table id="ifaces"></table></div>
 <div class="card"><h2>Модули <button onclick="load()">обновить</button></h2>
   <div id="msg"></div><table id="modules"></table></div>
</main>
<script>
async function load() {
  const r = await fetch('/api/status');
  if (!r.ok) { document.getElementById('msg').textContent = 'ошибка ' + r.status; return; }
  const d = await r.json();
  document.getElementById('host').textContent =
    d.host + ' · ' + d.os + ' · шлюз: ' + (d.gateways[0] || 'нет') + ' · конфликтов: ' + d.conflicts;
  const t = document.getElementById('ifaces');
  t.innerHTML = '<tr><th>интерфейс</th><th>состояние</th><th>адреса</th></tr>' +
    d.interfaces.map(i => '<tr><td>' + i.name + '</td><td class="' + (i.state === 'UP' ? 'ok' : 'dim') +
      '">' + i.state + '</td><td>' + (i.addresses.join(', ') || '-') + '</td></tr>').join('');
  const m = document.getElementById('modules');
  m.innerHTML = '<tr><th>модуль</th><th>служба</th><th>состояние</th><th>установлен</th></tr>' +
    d.modules.map(x => '<tr><td>' + x.id + '</td><td>' + (x.service || '-') + '</td><td class="' +
      (x.state === 'active' ? 'ok' : (x.state === 'inactive' || x.state === 'not-configured' ? 'dim' : 'bad')) + '">' +
      x.state + '</td><td>' + (x.installed ? 'да' : 'нет') + '</td></tr>').join('');
}
load(); setInterval(load, 10000);
</script>
</body>
</html>
"""


def load_password(explicit: str = "") -> str:
    """Пароль веб-интерфейса: аргумент → env → файл → сгенерировать."""
    if explicit:
        return explicit
    env = os.environ.get("ULIM_WEB_PASSWORD")
    if env:
        return env
    if PASSWORD_FILE.is_file():
        stored = PASSWORD_FILE.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    password = secrets.token_urlsafe(12)
    PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
    PASSWORD_FILE.write_text(password + "\n", encoding="utf-8")
    PASSWORD_FILE.chmod(0o600)
    return password


def status_payload() -> dict:
    """Данные панели: узел, интерфейсы, модули (из реального обнаружения)."""
    from core.context import load_context

    snapshot, topology, modules, _view = load_context()
    return {
        "host": snapshot.system.hostname,
        "os": snapshot.system.label,
        "gateways": snapshot.gateways(),
        "conflicts": len(topology.conflicts),
        "interfaces": [
            {
                "name": iface.name,
                "state": iface.state,
                "addresses": [a.cidr for a in iface.ipv4() if a.scope == "global"],
            }
            for iface in sorted(snapshot.interfaces.values(), key=lambda item: item.name)
        ],
        "modules": [
            {
                "id": module.id,
                "service": module.service or "",
                "state": module.status().service,
                "installed": module.status().installed,
            }
            for module in modules.all()
        ],
    }


def apply_module(module_id: str) -> dict:
    """Применить модуль (только при --allow-apply и root)."""
    from core.backup import BackupManager
    from core.configuration_engine import ConfigurationEngine
    from core.context import load_context
    from core.deployment_engine import DeploymentEngine
    from core.state import StateStore
    from core.system import is_root
    from core.validation_engine import ValidationEngine

    if not is_root():
        return {"ok": False, "error": "нужен root"}
    _snapshot, _topology, modules, view = load_context()
    if modules.get(module_id) is None:
        return {"ok": False, "error": f"модуль {module_id!r} не найден"}
    changesets = ConfigurationEngine(modules, view).build([module_id])
    engine = DeploymentEngine(BackupManager(), ValidationEngine(), StateStore().load())
    result = engine.apply(changesets, confirm=lambda _text: True)
    return {"ok": result.ok, "rolled_back": result.rolled_back,
            "messages": list(result.messages)}


class Handler(BaseHTTPRequestHandler):
    server_version = "ULIM-Web"
    password: str = ""
    allow_apply: bool = False

    # -- служебное ----------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:  # тише в консоли
        if os.environ.get("ULIM_WEB_DEBUG"):
            super().log_message(fmt, *args)

    def _auth_ok(self) -> bool:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8", "replace")
        except ValueError:
            return False
        user, _, password = decoded.partition(":")
        return user == USER and hmac.compare_digest(password, self.password)

    def _send(self, code: int, body: str, ctype: str = "application/json; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _unauthorized(self) -> None:
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="ULIM"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json(self, payload: dict, code: int = 200) -> None:
        self._send(code, json.dumps(payload, ensure_ascii=False))

    # -- маршруты ------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        if not self._auth_ok():
            return self._unauthorized()
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._send(200, HTML, "text/html; charset=utf-8")
        if path == "/api/status":
            try:
                return self._json(status_payload())
            except Exception as exc:  # ошибка обнаружения не роняет сервер
                return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
        return self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        if not self._auth_ok():
            return self._unauthorized()
        path = urlparse(self.path).path
        if not path.startswith("/api/apply/"):
            return self._json({"error": "not found"}, 404)
        if not self.allow_apply:
            return self._json({"error": "применение из веба запрещено: запустите с --allow-apply"}, 403)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json({"error": "слишком большой запрос"}, 413)
        module_id = path.rsplit("/", 1)[-1]
        return self._json(apply_module(module_id))


def start_background(host: str = "127.0.0.1", port: int = 9090, *,
                     allow_apply: bool = False, password: str = "") -> ThreadingHTTPServer:
    """Запустить веб-интерфейс в фоновом потоке (для TUI).

    Возвращает сервер: его можно остановить через shutdown()/server_close().
    """
    Handler.password = load_password(password)
    Handler.allow_apply = allow_apply
    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True,
                              name="ulim-web")
    thread.start()
    return server


def serve(host: str = "127.0.0.1", port: int = 9090, *,
          allow_apply: bool = False, password: str = "") -> int:
    """Запустить веб-интерфейс. Возвращает код выхода."""
    Handler.password = load_password(password)
    Handler.allow_apply = allow_apply
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"ULIM web: http://{host}:{port}/  (пользователь {USER})")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("ВНИМАНИЕ: сервер доступен из сети; применяйте --allow-apply осознанно")
    if allow_apply:
        print("Применение модулей из веба разрешено (--allow-apply)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nостановлено")
    finally:
        server.server_close()
    return 0
