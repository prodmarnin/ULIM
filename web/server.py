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
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

PASSWORD_FILE = Path.home() / ".config" / "ulim" / "web.pass"
USER = "admin"
MAX_BODY = 4096
# Допустимое имя сетевого интерфейса Linux: ASCII, не длиннее IFNAMSIZ-1.
IFACE_RE = re.compile(r"[A-Za-z0-9_.:-]+")
IFACE_MAX_LEN = 15
# Сериализует изменяющие операции (применение, службы, заданная сеть),
# чтобы параллельные запросы не перезаписывали бэкапы/state/network.json.
MUTATION_LOCK = threading.Lock()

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
 main { padding: 18px 22px; display: grid; gap: 16px; max-width: 1200px; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); }
 .card { background: #151b22; border: 1px solid #232c36; border-radius: 10px; padding: 14px 18px; }
 .wide { grid-column: 1 / -1; }
 .card h2 { margin: 0 0 10px; font-size: 14px; color: #7f8c9b; text-transform: uppercase; letter-spacing: .08em; }
 table { width: 100%; border-collapse: collapse; font-size: 14px; }
 th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid #1d2530; }
 th { color: #7f8c9b; font-weight: 500; }
 .ok { color: #46d98a; } .bad { color: #ef6b6b; } .dim { color: #7f8c9b; }
 button, input, select { background: #223247; color: #dde3ea; border: 1px solid #2f4460;
          border-radius: 6px; padding: 4px 10px; cursor: pointer; font-size: 13px; }
 input, select { background: #101418; cursor: text; }
 button:hover { background: #2b3f5a; }
 button.small { padding: 2px 7px; font-size: 12px; }
 #msg { color: #f0c674; min-height: 1em; margin: 6px 0; }
 pre { background: #0c1014; border: 1px solid #1d2530; border-radius: 8px; padding: 10px;
       max-height: 340px; overflow: auto; font-size: 12px; white-space: pre-wrap; }
 .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
</style>
</head>
<body>
<header><b>ULIM</b><span>Universal Linux Infrastructure Manager</span></header>
<main>
 <div class="card"><h2>Узел</h2><div id="host" class="dim">загрузка...</div></div>

 <div class="card"><h2>Задать сеть</h2>
   <div id="netlist" class="dim">...</div>
   <div class="row">
     <select id="iface"></select>
     <input id="cidr" placeholder="192.168.100.1/24" size="18">
     <button onclick="setNet()">Задать</button>
     <button onclick="clearNet()">Сбросить</button>
   </div>
 </div>

 <div class="card wide"><h2>Интерфейсы</h2><table id="ifaces"></table></div>

 <div class="card wide"><h2>Модули <button class="small" onclick="loadModules()">обновить</button></h2>
   <div id="msg"></div>
   <table id="modules"></table>
 </div>

 <div class="card wide"><h2>План модуля</h2><pre id="plan">выберите «План» у модуля</pre></div>

 <div class="card"><h2>Проверка инфраструктуры <button class="small" onclick="checkHealth()">запустить</button></h2>
   <pre id="health">не запускалась</pre></div>

 <div class="card"><h2>Логи <button class="small" onclick="showLogs()">показать</button></h2>
   <pre id="logs">нажмите «показать»</pre></div>
</main>
<script>
const $ = id => document.getElementById(id);
function msg(text) { $('msg').textContent = text || ''; }

async function api(path, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  let r;
  try {
    r = await fetch(path, Object.assign({signal: controller.signal}, options || {}));
  } catch (exc) {
    return {error: exc.name === 'AbortError' ? 'таймаут запроса (20 с)' : 'нет связи с сервером'};
  } finally {
    clearTimeout(timer);
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.error) data.error = 'ошибка ' + r.status;
  return data;
}

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function load() {
  const d = await api('/api/status');
  if (d.error) { $('host').textContent = d.error; return; }
  $('host').textContent = d.host + ' · ' + d.os + ' · шлюз: ' + (d.gateways[0] || 'нет') + ' · конфликтов: ' + d.conflicts;
  const t = $('ifaces');
  t.innerHTML = '<tr><th>интерфейс</th><th>состояние</th><th>адреса</th></tr>' +
    d.interfaces.map(i => '<tr><td>' + esc(i.name) + '</td><td class="' + (i.state === 'UP' ? 'ok' : 'dim') +
      '">' + esc(i.state) + '</td><td>' + esc(i.addresses.join(', ') || '-') + '</td></tr>').join('');
  const sel = $('iface');
  const current = sel.value;
  sel.innerHTML = d.interfaces.map(i => '<option value="' + esc(i.name) + '">' + esc(i.name) + '</option>').join('');
  if (current) sel.value = current;
  loadModules(d.modules);
}

function loadModules(modules) {
  if (!modules) { api('/api/status').then(d => loadModules(d.modules)); return; }
  const m = $('modules');
  m.innerHTML = '<tr><th>модуль</th><th>служба</th><th>состояние</th><th>установлен</th><th>действия</th></tr>' +
    modules.map(x => {
      const cls = x.state === 'active' ? 'ok' : (x.state === 'inactive' || x.state === 'not-configured' ? 'dim' : 'bad');
      const id = esc(x.id);
      const svc = x.service
        ? '<button class="small" data-action="svc" data-svc="start" data-id="' + id + '">старт</button> ' +
          '<button class="small" data-action="svc" data-svc="stop" data-id="' + id + '">стоп</button> ' +
          '<button class="small" data-action="svc" data-svc="restart" data-id="' + id + '">рестарт</button>'
        : '-';
      return '<tr><td>' + id + '</td><td>' + esc(x.service || '-') + '</td><td class="' + cls + '">' + esc(x.state) +
        '</td><td>' + (x.installed ? 'да' : 'нет') + '</td><td>' +
        '<button class="small" data-action="plan" data-id="' + id + '">План</button> ' +
        '<button class="small" data-action="apply" data-id="' + id + '">Применить</button> ' + svc + '</td></tr>';
    }).join('');
}

$('modules').addEventListener('click', ev => {
  const btn = ev.target.closest('button[data-action]');
  if (!btn) return;
  const id = btn.dataset.id || '';
  const action = btn.dataset.action;
  if (action === 'plan') plan(id);
  else if (action === 'apply') apply(id);
  else if (action === 'svc') svc(id, btn.dataset.svc);
});

async function setNet() {
  const d = await api('/api/network', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({iface: $('iface').value, cidr: $('cidr').value})});
  msg(d.error || (d.ok ? 'сеть сохранена' : 'не сохранено'));
  loadNet(); load();
}
async function clearNet() {
  const d = await api('/api/network', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({iface: $('iface').value, cidr: ''})});
  msg(d.error || 'сброшено'); loadNet(); load();
}
async function loadNet() {
  const d = await api('/api/network');
  $('netlist').textContent = d.error ? d.error : (Object.keys(d.overrides).length
    ? Object.entries(d.overrides).map(([k, v]) => k + ' = ' + v).join(', ')
    : 'заданная сеть не настроена (' + d.path + ')');
}
async function plan(id) {
  $('plan').textContent = 'строю план ' + id + '...';
  const d = await api('/api/plan/' + encodeURIComponent(id));
  if (d.error) { $('plan').textContent = d.error; return; }
  $('plan').textContent = d.plans.map(p =>
    '=== ' + p.title + ' ===\\n' +
    p.notes.map(n => '• ' + n).join('\\n') +
    (p.warnings.length ? '\\n\\n! ' + p.warnings.join('\\n! ') : '') +
    (p.conflicts.length ? '\\n\\nКОНФЛИКТЫ:\\n' +
      p.conflicts.map(c => '[' + c.severity + '] ' + c.message).join('\\n') : '') +
    '\\n\\nФАЙЛЫ:\\n' + p.files.map(f => f.path + '\\n' + f.diff).join('\\n') +
    '\\nКОМАНДЫ:\\n' + (p.commands.length ? p.commands.join('\\n') : '-') +
    '\\nСЛУЖБЫ: ' + (p.services.join(', ') || '-')
  ).join('\\n\\n');
}
async function apply(id) {
  if (!confirm('Применить ' + id + '?')) return;
  msg('применяю ' + id + '...');
  const d = await api('/api/apply/' + encodeURIComponent(id),
    {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  msg(d.error || ('итог: ' + (d.ok ? 'OK' : 'FAIL') + (d.rolled_back ? ' (откат)' : '') + ' ' + (d.messages || []).join('; ')));
  load(); loadNet();
}
async function svc(id, action) {
  const d = await api('/api/service/' + encodeURIComponent(id) + '/' + encodeURIComponent(action),
    {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  msg(d.error || (action + ' ' + (d.unit || id) + ': ' + (d.ok ? 'OK' : 'FAIL') + ' ' + (d.detail || '')));
  loadModules();
}
async function checkHealth() {
  $('health').textContent = 'проверяю...';
  const d = await api('/api/health');
  if (d.error) { $('health').textContent = d.error; return; }
  $('health').textContent = d.modules.map(m => (m.ok ? 'OK   ' : 'FAIL ') + m.module +
    (m.ok ? '' : '\\n     ' + m.checks.filter(c => c.ok === false).map(c => c.name + ': ' + c.detail).join('\\n     '))).join('\\n');
}
async function showLogs() {
  const d = await api('/api/logs');
  $('logs').textContent = d.error ? d.error : (d.file ? '# ' + d.file + '\\n' + d.lines.join('') : 'логов нет');
}
load(); loadNet(); setInterval(load, 15000);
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
        try:
            stored = PASSWORD_FILE.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            stored = ""
        if stored:
            return stored
    password = secrets.token_urlsafe(12)
    # Создаём файл с 0600 сразу (без окна с правами umask) и атомарно
    # подменяем: временный файл + os.replace.
    tmp = PASSWORD_FILE.with_name(
        PASSWORD_FILE.name + f".{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(password + "\n")
        os.replace(str(tmp), str(PASSWORD_FILE))
    except OSError:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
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


def topology_payload() -> dict:
    """Модель топологии: объекты и конфликты."""
    from core.context import load_context

    _snapshot, topology, _modules, _view = load_context()
    return {
        "nodes": len(topology.nodes),
        "conflicts": [
            {"severity": getattr(c, "severity", "?"), "message": c.message}
            for c in topology.conflicts
        ],
    }


def plan_payload(module_id: str) -> dict:
    """План модуля: заметки, файлы (с diff), команды, службы."""
    from core.configuration_engine import ConfigurationEngine
    from core.context import load_context

    _snapshot, _topology, modules, view = load_context()
    if modules.get(module_id) is None:
        return {"error": f"модуль {module_id!r} не найден"}
    changesets = ConfigurationEngine(modules, view).build([module_id])
    result = []
    for cs in changesets:
        plan = cs.plan
        result.append({
            "module": cs.module_id,
            "title": plan.title,
            "notes": list(plan.notes),
            "warnings": list(plan.warnings),
            "conflicts": [
                {"severity": getattr(c, "severity", "?"), "message": c.message}
                for c in plan.conflicts
            ],
            "files": [
                {"path": change.path, "diff": change.diff()[:6000]}
                for change in cs.files
            ],
            "commands": [command.description for command in cs.commands],
            "services": list(plan.service_actions),
        })
    return {"plans": result}


def network_payload() -> dict:
    """Текущая и заданная сеть."""
    from core.network_override import load_overrides, override_path

    path = override_path()
    return {"path": str(path), "overrides": load_overrides(path)}


def network_set(iface: str, cidr: str) -> dict:
    """Задать адрес интерфейсу (или сбросить пустым cidr)."""
    from core.network_override import load_overrides, normalize_cidr, override_path, save_overrides

    if not iface or len(iface) > IFACE_MAX_LEN or not IFACE_RE.fullmatch(iface):
        return {"ok": False, "error": "неверное имя интерфейса"}
    path = override_path()
    with MUTATION_LOCK:
        overrides = load_overrides(path)
        if not cidr:
            overrides.pop(iface, None)
        else:
            try:
                overrides[iface] = normalize_cidr(cidr)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
        save_overrides(path, overrides)
    return {"ok": True, "overrides": overrides}


def _nonempty_log(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def logs_payload(lines: int = 60) -> dict:
    """Последний лог ULIM."""
    from core.cli import DEFAULT_LOG_DIR
    from core.logger import tail_log

    files = sorted(DEFAULT_LOG_DIR.glob("*.log")) if DEFAULT_LOG_DIR.is_dir() else []
    # текущий процесс создаёт при старте новый пустой лог — показываем
    # последний непустой, как и `ulim logs`.
    files = [path for path in files if _nonempty_log(path)]
    if not files:
        return {"file": "", "lines": []}
    return {"file": str(files[-1]), "lines": list(tail_log(files[-1], max(1, min(lines, 500))))}


def health_payload() -> dict:
    """Проверка инфраструктуры: health всех установленных компонентов."""
    from core.context import load_context
    from core.validation_engine import ValidationEngine

    _snapshot, _topology, modules, _view = load_context()
    validator = ValidationEngine()
    result = []
    for module in modules.all():
        if not module.status().installed:
            continue
        checks = validator.module_health(module)
        failed = [c for c in checks if c.ok is False]
        result.append({
            "module": module.id,
            "ok": not failed,
            "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail[:200]} for c in checks],
        })
    return {"modules": result}


def service_action(module_id: str, action: str) -> dict:
    """start/stop/restart службы модуля (только при --allow-apply и root)."""
    from core.context import load_context
    from core.system import is_root, run

    if not is_root():
        return {"ok": False, "error": "нужен root"}
    if action not in ("start", "stop", "restart"):
        return {"ok": False, "error": "недопустимое действие"}
    with MUTATION_LOCK:
        _snapshot, _topology, modules, _view = load_context()
        module = modules.get(module_id)
        if module is None or not module.service:
            return {"ok": False, "error": "у модуля нет службы"}
        unit = module.service
        out = run(["systemctl", action, unit], timeout=120)
    return {"ok": out.returncode == 0, "unit": unit,
            "detail": (out.stdout + out.stderr).strip()[:300]}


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
    with MUTATION_LOCK:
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
            raw = base64.b64decode(header[6:].strip(), validate=True)
            decoded = raw.decode("utf-8")
        except ValueError:  # сюда же binascii.Error и UnicodeDecodeError
            return False
        user, sep, password = decoded.partition(":")
        if not sep or user != USER:
            return False
        # compare_digest для str падает на не-ASCII — сравниваем байты.
        return hmac.compare_digest(password.encode("utf-8"),
                                   str(self.password).encode("utf-8"))

    def _same_origin(self) -> bool:
        """Origin/Referer (если есть) должны указывать на наш же Host."""
        host = self.headers.get("Host", "").strip().lower()
        for name in ("Origin", "Referer"):
            value = self.headers.get(name)
            if not value:
                continue
            parsed = urlparse(value.strip())
            if parsed.scheme not in ("http", "https") or parsed.netloc.lower() != host:
                return False
        return True

    def _csrf_ok(self) -> bool:
        """Защита от CSRF: изменяющий POST — только JSON и с того же источника."""
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return False
        return self._same_origin()

    def _csrf_error(self) -> None:
        self._json({"error": "запрос отклонён: требуется Content-Type "
                             "application/json и тот же источник"}, 403)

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
            return self._safe(status_payload)
        if path == "/api/topology":
            return self._safe(topology_payload)
        if path == "/api/network":
            return self._safe(network_payload)
        if path == "/api/logs":
            return self._safe(logs_payload)
        if path == "/api/health":
            return self._safe(health_payload)
        if path.startswith("/api/plan/"):
            module_id = unquote(path.rsplit("/", 1)[-1])
            return self._safe(lambda: plan_payload(module_id))
        return self._json({"error": "not found"}, 404)

    def _safe(self, builder, error_code: int = 404) -> None:
        """Ошибка обнаружения не роняет сервер, а уходит в JSON."""
        try:
            payload = builder()
        except Exception as exc:
            return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)
        if isinstance(payload, dict) and payload.get("error"):
            return self._json(payload, error_code)
        return self._json(payload, 200)

    def do_POST(self) -> None:  # noqa: N802
        if not self._auth_ok():
            return self._unauthorized()
        path = urlparse(self.path).path
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else 0
        except (TypeError, ValueError):
            return self._json({"error": "неверный Content-Length"}, 400)
        if length < 0:
            return self._json({"error": "неверный Content-Length"}, 400)
        if length > MAX_BODY:
            return self._json({"error": "слишком большой запрос"}, 413)
        # Запрет и CSRF для изменяющих маршрутов проверяем до чтения тела:
        # отказ не должен зависеть от его содержимого.
        if path == "/api/network":
            if not self._csrf_ok():
                return self._csrf_error()
        elif path.startswith("/api/apply/"):
            if not self.allow_apply:
                return self._json({"error": "применение из веба запрещено: запустите с --allow-apply"}, 403)
            if not self._csrf_ok():
                return self._csrf_error()
        elif path.startswith("/api/service/"):
            if not self.allow_apply:
                return self._json({"error": "управление службами из веба запрещено: запустите с --allow-apply"}, 403)
            if not self._csrf_ok():
                return self._csrf_error()
        body = {}
        if length:
            try:
                raw = self.rfile.read(length)
            except OSError:
                return self._json({"error": "не удалось прочитать тело запроса"}, 400)
            if len(raw) != length:
                return self._json({"error": "неполное тело запроса"}, 400)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._json({"error": "тело запроса не JSON"}, 400)
            if not isinstance(body, dict):
                return self._json({"error": "ожидается JSON-объект"}, 400)
        if path == "/api/network":
            return self._safe(lambda: network_set(str(body.get("iface") or ""),
                                                 str(body.get("cidr") or "")),
                              error_code=400)
        if path.startswith("/api/apply/"):
            module_id = unquote(path.rsplit("/", 1)[-1])
            return self._safe(lambda: apply_module(module_id))
        if path.startswith("/api/service/"):
            rest = path[len("/api/service/"):]
            parts = rest.split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                return self._json({"error": "формат: /api/service/<модуль>/<действие>"}, 400)
            module_id, action = unquote(parts[0]), unquote(parts[1])
            return self._safe(lambda: service_action(module_id, action), error_code=400)
        return self._json({"error": "not found"}, 404)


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
