"""Веб-интерфейс ULIM (экспериментальный, в духе Cockpit).

Только стандартная библиотека: http.server + json.
  * по умолчанию 127.0.0.1:9090 и Basic-аутентификация (admin / пароль);
  * пароль: --password, ULIM_WEB_PASSWORD или ~/.config/ulim/web.pass
    (создаётся случайным, файл 0600);
  * применение модулей и управление службами требуют root и CSRF;
  * терминал из веба разрешён только явным флагом --allow-apply;
  * никаких shell-команд из запросов: только внутренние функции ULIM.
"""
from __future__ import annotations

import atexit
import base64
import hmac
import json
import logging
import os
import pty
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

PASSWORD_FILE = Path.home() / ".config" / "ulim" / "web.pass"
USER = "admin"
MAX_BODY = 4096
# Допустимое имя сетевого интерфейса Linux: ASCII, не длиннее IFNAMSIZ-1.
IFACE_RE = re.compile(r"[A-Za-z0-9_.:-]+")
IFACE_MAX_LEN = 15
# Сериализует изменяющие операции (применение, службы, заданная сеть),
# чтобы параллельные запросы не перезаписывали бэкапы/state/network.json.
MUTATION_LOCK = threading.Lock()
# Защита от подбора пароля: неудачные входы считаются по IP в скользящем окне.
AUTH_LOCK = threading.Lock()
AUTH_FAILURES: dict[str, list[float]] = {}
AUTH_WINDOW = 60.0   # окно подсчёта, секунд
AUTH_MAX_FAILS = 5  # неудач в окне до блокировки
AUTH_BLOCK = 30.0   # сколько длится блокировка, секунд
# Тяжёлые API (health всех модулей, сводный план) выполняются по одному.
HEAVY_LOCK = threading.Lock()

log = logging.getLogger("ulim.web")

HTML = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>ULIM · панель управления</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Crect width='48' height='48' rx='12' fill='%232f5fd0'/%3E%3Cpath d='M13 21c0-6.5 4.8-11.5 11-11.5S35 14.5 35 21v2.5c0 7.4-4.8 12.5-11 12.5s-11-5.1-11-12.5z' fill='none' stroke='white' stroke-width='3.4' stroke-linejoin='round'/%3E%3Cpath d='M14.5 14.5 L10.5 5.5 L21 10.5 Z' fill='white'/%3E%3Cpath d='M33.5 14.5 L37.5 5.5 L27 10.5 Z' fill='white'/%3E%3Ccircle cx='19.5' cy='23' r='1.9' fill='white'/%3E%3Ccircle cx='28.5' cy='23' r='1.9' fill='white'/%3E%3Cpath d='M24 29 l-2.4 -2.6 h4.8 z' fill='white'/%3E%3C/svg%3E">
<script nonce="__CSP_NONCE__">
(function () {
  var t = null;
  try { t = localStorage.getItem('ulim-theme'); } catch (e) {}
  if (t !== 'light' && t !== 'dark') {
    t = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  document.documentElement.dataset.theme = t;
})();
</script>
<style>
:root {
  --bg: #f5f6f8;
  --surface: #ffffff;
  --surface-2: #fafbfc;
  --ink: #1b222c;
  --muted: #66717e;
  --faint: #98a1ab;
  --line: #e4e7eb;
  --line-strong: #d2d7dd;
  --accent: #2f5fd0;
  --accent-ink: #ffffff;
  --accent-tint: rgba(47, 95, 208, .09);
  --ok: #1c7c4a; --ok-dot: #24a35f; --ok-tint: rgba(36, 163, 95, .10);
  --warn: #8a5d00; --warn-dot: #d29a12; --warn-tint: rgba(210, 154, 18, .14);
  --bad: #b02a2f; --bad-dot: #e0494e; --bad-tint: rgba(224, 73, 78, .10);
  --shadow: 0 18px 44px rgba(16, 24, 40, .18), 0 2px 8px rgba(16, 24, 40, .08);
  --radius: 9px;
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "Noto Sans", sans-serif;
  --mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}
[data-theme="dark"] {
  --bg: #0e1116;
  --surface: #141920;
  --surface-2: #10151b;
  --ink: #e6eaf0;
  --muted: #8f99a6;
  --faint: #6b7683;
  --line: #222a34;
  --line-strong: #303b47;
  --accent: #7fa3ff;
  --accent-ink: #0d1117;
  --accent-tint: rgba(127, 163, 255, .12);
  --ok: #57cf8e; --ok-dot: #3ecb80; --ok-tint: rgba(62, 203, 128, .12);
  --warn: #e6bd63; --warn-dot: #e0aa2e; --warn-tint: rgba(224, 170, 46, .12);
  --bad: #ff8a8f; --bad-dot: #f4595e; --bad-tint: rgba(244, 89, 94, .13);
  --shadow: 0 18px 44px rgba(0, 0, 0, .55), 0 2px 8px rgba(0, 0, 0, .4);
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 14px/1.45 var(--sans);
  -webkit-font-smoothing: antialiased;
}
::selection { background: var(--accent-tint); color: var(--ink); }
* { scrollbar-width: thin; scrollbar-color: var(--line-strong) transparent; }
*::-webkit-scrollbar { width: 10px; height: 10px; }
*::-webkit-scrollbar-thumb { background: var(--line-strong); border-radius: 99px; border: 3px solid var(--bg); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
a { color: var(--accent); text-underline-offset: 3px; }
.mono { font-family: var(--mono); font-size: .92em; font-variant-numeric: tabular-nums; }
.dim { color: var(--muted); }
svg { flex: none; }

/* ---- каркас ---------------------------------------------------- */
.app { display: grid; grid-template-columns: 236px minmax(0, 1fr); min-height: 100dvh; }
.sidebar {
  position: sticky; top: 0; height: 100dvh; display: flex; flex-direction: column;
  padding: 18px 14px 14px; background: var(--surface); border-right: 1px solid var(--line);
}
.brand { display: flex; align-items: center; gap: 10px; padding: 2px 8px 20px; }
.mark {
  width: 30px; height: 30px; border-radius: 8px; background: var(--accent); color: var(--accent-ink);
  display: grid; place-items: center;
}
.brand-text { display: grid; line-height: 1.15; }
.brand-text strong { font-size: 15px; letter-spacing: .02em; }
.brand-text small { color: var(--muted); font-size: 11px; }
.nav { display: grid; gap: 2px; }
.nav a, .nav button {
  display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 7px;
  color: var(--muted); text-decoration: none; font-size: 13.5px; transition: background .15s, color .15s;
  width: 100%; border: 0; background: none; font-family: inherit; cursor: pointer; text-align: left;
}
.nav a:hover, .nav button:hover { background: var(--surface-2); color: var(--ink); }
.nav a[aria-current="page"] { background: var(--accent-tint); color: var(--accent); font-weight: 560; }
.sidebar-foot { margin-top: auto; display: grid; gap: 10px; padding: 10px 8px 0; border-top: 1px solid var(--line); }
.node-line { display: flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--muted); min-width: 0; }
.node-line span:last-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.foot-row { display: flex; align-items: center; justify-content: space-between; }
.ver { font: 11.5px var(--mono); color: var(--faint); }

.content { display: flex; flex-direction: column; min-width: 0; }
.topbar {
  position: sticky; top: 0; z-index: 20; display: flex; align-items: center; gap: 14px;
  padding: 10px 28px; background: var(--bg); border-bottom: 1px solid var(--line);
}
.crumbs { font-size: 13px; color: var(--muted); white-space: nowrap; }
.crumbs b { color: var(--ink); font-weight: 560; }
.chips { margin-left: auto; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.chip {
  display: inline-flex; align-items: center; gap: 7px; height: 28px; padding: 0 10px;
  border: 1px solid var(--line); border-radius: 99px; background: var(--surface); font-size: 12px;
}
.chip-k { color: var(--muted); }
.chip-v { font-weight: 560; font-variant-numeric: tabular-nums; }
.chip.is-warn { border-color: color-mix(in srgb, var(--warn-dot) 45%, var(--line)); background: var(--warn-tint); color: var(--warn); }
.chip.is-warn .chip-k { color: inherit; opacity: .8; }
.brand-mini { display: none; font-weight: 650; letter-spacing: .02em; }
.nav-mobile { display: none; }

.main { padding: 24px 28px 40px; width: 100%; max-width: 1240px; }
.view[hidden] { display: none; }
.view { animation: view-in .18s ease-out; }
@keyframes view-in { from { opacity: 0; transform: translateY(3px); } to { opacity: 1; transform: none; } }
.page-head { display: flex; align-items: end; justify-content: space-between; gap: 16px; margin: 0 0 18px; flex-wrap: wrap; }
.page-head h1 { margin: 0; font-size: 19px; font-weight: 620; letter-spacing: -.015em; }
.page-head p { margin: 2px 0 0; color: var(--muted); font-size: 13px; }

/* ---- панели ---------------------------------------------------- */
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; align-items: start; }
.panel {
  background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
  min-width: 0; overflow: hidden;
}
.panel.wide { grid-column: 1 / -1; }
.panel-head {
  display: flex; align-items: center; gap: 10px; justify-content: space-between;
  padding: 12px 16px; border-bottom: 1px solid var(--line); min-height: 46px;
}
.panel-head h2 { margin: 0; font-size: 13px; font-weight: 620; letter-spacing: -.005em; }
.panel-head .hint { color: var(--faint); font-size: 12px; }
.panel-body { padding: 14px 16px; }
.panel-body.tight { padding: 0; }
.empty { margin: 0; color: var(--faint); font-size: 13px; padding: 14px 16px; }
.stack { display: grid; gap: 8px; padding: 12px 16px; }

/* ---- таблицы --------------------------------------------------- */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 16px; border-bottom: 1px solid var(--line); vertical-align: middle; }
tr:last-child td { border-bottom: 0; }
th {
  font-size: 11.5px; font-weight: 540; color: var(--muted); padding-top: 9px; padding-bottom: 9px;
  border-bottom: 1px solid var(--line); white-space: nowrap;
}
tbody tr { transition: background .12s; }
tbody tr:hover { background: var(--surface-2); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.mod-cell { min-width: 150px; }
.mod-name { font-weight: 560; }
.mod-title { color: var(--faint); font-size: 11.5px; }
.svc { font-family: var(--mono); font-size: 12px; color: var(--muted); }
.actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
td.actions-cell { text-align: right; }
.addr { display: inline-block; font-family: var(--mono); font-size: 12px; color: var(--ink); background: var(--surface-2); border: 1px solid var(--line); border-radius: 5px; padding: 1px 6px; margin: 1px 2px 1px 0; }
tr.skeleton td { padding: 12px 16px; }
.skel {
  height: 10px; border-radius: 4px; width: 55%;
  background: linear-gradient(90deg, var(--line) 0%, var(--surface-2) 50%, var(--line) 100%);
  background-size: 200% 100%; animation: shimmer 1.4s linear infinite;
}
@keyframes shimmer { to { background-position: -200% 0; } }

/* ---- значки и кнопки ------------------------------------------- */
.badge {
  display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px 2px 7px;
  border-radius: 99px; font-size: 11.5px; font-weight: 540; white-space: nowrap;
}
.badge .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.badge.ok { color: var(--ok); background: var(--ok-tint); }
.badge.warn { color: var(--warn); background: var(--warn-tint); }
.badge.bad { color: var(--bad); background: var(--bad-tint); }
.badge.dim { color: var(--muted); background: var(--surface-2); border: 1px solid var(--line); }
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--faint); display: inline-block; }
.dot.ok { background: var(--ok-dot); } .dot.bad { background: var(--bad-dot); }

.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  height: 28px; padding: 0 11px; border-radius: 7px; border: 1px solid var(--line-strong);
  background: var(--surface); color: var(--ink); font: 12.5px/1 var(--sans); cursor: pointer;
  transition: background .13s, border-color .13s, color .13s;
}
.btn:hover { background: var(--surface-2); border-color: var(--muted); }
.btn:active { transform: translateY(1px); }
.btn.small { height: 25px; padding: 0 8px; font-size: 12px; }
.btn.accent { background: var(--accent-tint); border-color: color-mix(in srgb, var(--accent) 35%, var(--line)); color: var(--accent); }
.btn.accent:hover { background: color-mix(in srgb, var(--accent) 16%, transparent); }
.btn.danger { color: var(--bad); border-color: color-mix(in srgb, var(--bad-dot) 35%, var(--line)); background: var(--bad-tint); }
.btn.danger:hover { background: color-mix(in srgb, var(--bad-dot) 18%, transparent); }
.btn:disabled { opacity: .45; cursor: not-allowed; }
.icon-btn {
  display: inline-grid; place-items: center; width: 28px; height: 28px; padding: 0;
  border: 1px solid transparent; border-radius: 7px; background: transparent;
  color: var(--muted); cursor: pointer; transition: background .13s, color .13s;
}
.icon-btn:hover { background: var(--surface-2); color: var(--ink); }
.icon-btn.bordered { border-color: var(--line); background: var(--surface); }
.icon-btn.small { width: 25px; height: 25px; }
.icon-btn.danger:hover { color: var(--bad); background: var(--bad-tint); }
.spin { animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }

/* ---- поиск и фильтры ------------------------------------------- */
.toolbar { display: flex; align-items: center; gap: 8px; margin: 0 0 14px; flex-wrap: wrap; }
.search {
  display: flex; align-items: center; gap: 8px; height: 30px; padding: 0 10px;
  border: 1px solid var(--line-strong); border-radius: 7px; background: var(--surface); color: var(--muted);
  flex: 1 1 220px; max-width: 320px; transition: border-color .13s;
}
.search:focus-within { border-color: var(--accent); }
.search input { border: 0; outline: 0; background: transparent; color: var(--ink); font: 13px var(--sans); width: 100%; }
.search input::placeholder { color: var(--faint); }
.segmented { display: inline-flex; padding: 2px; gap: 2px; background: var(--surface); border: 1px solid var(--line); border-radius: 8px; }
.segmented button {
  height: 24px; padding: 0 9px; border: 0; border-radius: 6px; background: transparent;
  color: var(--muted); font: 12px var(--sans); cursor: pointer;
}
.segmented button[aria-pressed="true"] { background: var(--accent-tint); color: var(--accent); font-weight: 560; }
.toolbar .spacer { margin-left: auto; }

/* ---- обзор ------------------------------------------------------ */
.host-line { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.host-line h1 { margin: 0; font-size: 19px; font-weight: 620; letter-spacing: -.015em; }
.host-os { color: var(--muted); font-size: 13px; }
.net-list { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; min-height: 24px; }
.net-chip { display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2); font: 12px var(--mono); }
.net-chip b { font-weight: 560; color: var(--accent); }
.net-path { color: var(--faint); font: 11.5px var(--mono); word-break: break-all; }
.net-form { display: grid; grid-template-columns: minmax(120px, 1fr) minmax(150px, 1.4fr) auto auto; gap: 8px; align-items: center; }
.field {
  height: 30px; padding: 0 9px; border: 1px solid var(--line-strong); border-radius: 7px;
  background: var(--surface); color: var(--ink); font: 13px var(--sans); min-width: 0;
}
.field.mono { font-family: var(--mono); font-size: 12.5px; }
.field:focus { outline: 0; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-tint); }
select.field { cursor: pointer; }
.topology-line { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 13px; }
.conflict-list { margin: 10px 0 0; padding: 0; list-style: none; display: grid; gap: 6px; }
.conflict-list li { display: flex; gap: 8px; align-items: baseline; font-size: 12.5px; }
.conflict-list .sev { font: 10.5px var(--mono); text-transform: uppercase; color: var(--warn); }

/* ---- метрики ---------------------------------------------------- */
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 18px; padding: 14px 16px; }
.metric-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; font-size: 12px; color: var(--muted); }
.metric-head b { color: var(--ink); font: 600 13px var(--sans); font-variant-numeric: tabular-nums; }
.bar { height: 5px; border-radius: 99px; background: var(--line); overflow: hidden; margin-top: 7px; }
.bar i { display: block; height: 100%; width: 0; border-radius: inherit; background: var(--accent); transition: width .4s ease; }
.bar i.warn { background: var(--warn-dot); }
.bar i.bad { background: var(--bad-dot); }
.metric-foot { color: var(--faint); font: 11px var(--mono); margin-top: 6px; }

/* ---- граф топологии -------------------------------------------- */
.topo-wrap { height: 460px; overflow: hidden; cursor: grab; touch-action: none; position: relative; }
.topo-wrap.grabbing { cursor: grabbing; }
.topo-wrap svg { width: 100%; height: 100%; display: block; }
.topo-controls { margin-left: auto; display: flex; align-items: center; gap: 2px; }
.topo-zoom-level { font: 11px var(--mono); color: var(--muted); min-width: 40px; text-align: center; font-variant-numeric: tabular-nums; }
.topo-edge { fill: none; stroke-width: 1.1; opacity: .8; transition: opacity .15s, stroke-width .15s; }
.topo-edge.hot { opacity: 1 !important; stroke-width: 2 !important; }
.topo-edge.cold { opacity: .05 !important; }
.topo-kind { font: 10px var(--mono); letter-spacing: .02em; }
.topo-node rect { fill: var(--surface); stroke: var(--line-strong); stroke-width: 1; }
.topo-node { cursor: grab; }
.topo-node text { fill: var(--ink); font: 10.5px var(--sans); }
.topo-node.assumed rect { stroke: var(--warn-dot); }
.topo-node.unknown rect { stroke-dasharray: 3 2; }
.topo-node.unknown text { fill: var(--faint); }
.topo-node:hover rect { fill: var(--accent-tint); stroke: var(--accent); }
.topo-legend { display: flex; gap: 14px; flex-wrap: wrap; padding: 0 16px 12px; color: var(--muted); font-size: 11.5px; }
.topo-legend span { display: inline-flex; align-items: center; gap: 6px; }
.topo-legend i { width: 9px; height: 9px; border-radius: 3px; border: 1px solid var(--line-strong); }
.topo-legend i.assumed { border-color: var(--warn-dot); }
.topo-legend i.unknown { border-style: dashed; }
.topo-detail {
  margin: 0 16px 12px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px;
  background: var(--surface-2); font-size: 12.5px; display: grid; gap: 7px;
}
.topo-detail .links { display: flex; flex-wrap: wrap; gap: 4px; }
.topo-detail .links span {
  font: 11px var(--mono); color: var(--muted); background: var(--surface);
  border: 1px solid var(--line); border-radius: 5px; padding: 1px 6px;
}

/* ---- проверка и логи -------------------------------------------- */
.check-row { display: flex; align-items: center; gap: 9px; padding: 7px 16px; border-bottom: 1px solid var(--line); }
.check-row:last-child { border-bottom: 0; }
.check-row .name { font-weight: 560; font-size: 12.5px; }
.check-detail { margin: 0; padding: 0 0 8px 44px; list-style: none; display: grid; gap: 2px; }
.check-detail li { font: 11.5px var(--mono); color: var(--bad); overflow-wrap: anywhere; }
pre {
  margin: 0; padding: 14px 16px; background: var(--surface-2); color: var(--ink);
  font: 12px/1.55 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere;
  max-height: 460px; overflow: auto; tab-size: 2;
}
.log-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--line); }
.log-head .path { font: 11.5px var(--mono); color: var(--faint); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

/* ---- панель плана ----------------------------------------------- */
.scrim {
  position: fixed; inset: 0; z-index: 40; background: rgba(10, 14, 20, .35);
  opacity: 0; pointer-events: none; transition: opacity .22s ease;
}
.scrim.open { opacity: 1; pointer-events: auto; }
.drawer {
  position: fixed; top: 0; right: 0; bottom: 0; z-index: 50; width: min(620px, 100vw);
  display: flex; flex-direction: column; background: var(--surface); border-left: 1px solid var(--line);
  box-shadow: var(--shadow); transform: translateX(102%); visibility: hidden;
  transition: transform .24s cubic-bezier(.22, 1, .36, 1), visibility 0s .24s;
}
.drawer.open { transform: none; visibility: visible; transition: transform .24s cubic-bezier(.22, 1, .36, 1); }
.drawer-head { display: flex; align-items: start; justify-content: space-between; gap: 12px; padding: 16px 18px 14px; border-bottom: 1px solid var(--line); }
.drawer-head h2 { margin: 1px 0 0; font-size: 15px; font-weight: 620; }
.eyebrow { font-size: 11px; color: var(--faint); letter-spacing: .01em; }
.drawer pre { flex: 1; max-height: none; border-top: 0; }
.drawer-foot { display: flex; justify-content: flex-end; gap: 8px; padding: 12px 18px; border-top: 1px solid var(--line); }

/* ---- терминал (левый док) --------------------------------------- */
.term-drawer {
  position: fixed; top: 0; left: 0; bottom: 0; z-index: 50; width: min(560px, 100vw);
  display: flex; flex-direction: column; background: var(--surface);
  border-right: 1px solid var(--line); box-shadow: var(--shadow);
  transform: translateX(-102%); visibility: hidden;
  transition: transform .24s cubic-bezier(.22, 1, .36, 1), visibility 0s .24s;
}
.term-drawer.open { transform: none; visibility: visible; transition: transform .24s cubic-bezier(.22, 1, .36, 1); }
.term-actions { display: flex; gap: 2px; }
.term-output {
  flex: 1; max-height: none; margin: 0; border-radius: 0; background: var(--surface-2);
  font-size: 12px; padding: 12px 14px;
}
.term-form { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-top: 1px solid var(--line); }
.term-prompt { font: 12px var(--mono); color: var(--accent); }
.term-input {
  flex: 1; height: 30px; padding: 0 9px; border: 1px solid var(--line-strong); border-radius: 7px;
  background: var(--surface); color: var(--ink); font: 12.5px var(--mono); min-width: 0;
}
.term-input:focus { outline: 0; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-tint); }
.term-tabs { display: flex; align-items: center; gap: 2px; padding: 6px 10px 0; border-bottom: 1px solid var(--line); overflow-x: auto; }
.term-tab {
  display: inline-flex; align-items: center; gap: 6px; padding: 5px 8px 6px;
  border: 0; border-bottom: 2px solid transparent; background: none; color: var(--muted);
  font: 11.5px var(--mono); cursor: pointer; white-space: nowrap;
}
.term-tab.active { color: var(--ink); border-bottom-color: var(--accent); }
.term-tab.dead { color: var(--faint); text-decoration: line-through; }
.term-tab .x { border: 0; background: none; color: inherit; cursor: pointer; padding: 0 2px; font-size: 12px; line-height: 1; }
.term-tab .x:hover { color: var(--bad); }
.term-tab-add { border: 0; background: none; color: var(--muted); cursor: pointer; font-size: 14px; padding: 2px 7px 6px; }
.term-tab-add:hover { color: var(--ink); }
.only-mobile { display: none; }

/* ---- мобильные карточки таблиц ----------------------------------- */
@media (max-width: 720px) {
  .table-cards thead { display: none; }
  .table-cards, .table-cards tbody, .table-cards tr, .table-cards td { display: block; width: 100%; }
  .table-cards tr { padding: 10px 14px; border-bottom: 1px solid var(--line); }
  .table-cards tr:last-child { border-bottom: 0; }
  .table-cards td { border: 0; padding: 3px 0; display: flex; gap: 12px; justify-content: space-between; align-items: center; }
  .table-cards td::before { content: attr(data-label); color: var(--muted); font-size: 11.5px; flex: none; }
  .table-cards td:first-child { padding-bottom: 7px; }
  .table-cards td:first-child::before { display: none; }
  .table-cards td.actions-cell { justify-content: flex-start; padding-top: 7px; }
  .table-cards td.actions-cell::before { display: none; }
  .table-cards .actions { justify-content: flex-start; }
}

/* ---- GUI-настройка ---------------------------------------------- */
.gui-shell { display: grid; grid-template-columns: minmax(0, 1fr) 430px; gap: 14px; align-items: start; }
.gui-wrap { overflow: auto; max-height: 600px; padding: 6px 0; }
.gui-wrap svg { display: block; }
.gui-machine rect { fill: var(--surface); stroke: var(--line-strong); stroke-width: 1; cursor: pointer; transition: fill .13s, stroke .13s; }
.gui-machine:hover rect { fill: var(--accent-tint); stroke: var(--accent); }
.gui-machine.selected rect { fill: var(--accent-tint); stroke: var(--accent); stroke-width: 1.6; }
.gui-machine text { font: 10.5px var(--sans); fill: var(--ink); pointer-events: none; }
.gui-machine .machine-name { font-weight: 620; font-size: 12px; }
.gui-machine .sub { fill: var(--muted); font-size: 9.5px; }
.gui-machine .mono-line { fill: var(--muted); font: 9.5px var(--mono); }
.gui-machine .kind { fill: var(--faint); font: 9px var(--mono); }
.gui-edge { stroke: var(--line-strong); fill: none; opacity: .65; }
.gui-config { position: sticky; top: 58px; }
.gui-form { display: grid; gap: 10px; padding: 14px 16px; }
.gui-form h2 { margin: 0; font-size: 15px; font-weight: 620; }
.gui-form .sub { margin: -5px 0 0; color: var(--muted); font-size: 12px; }
.gui-form label { display: grid; gap: 5px; font-size: 12px; color: var(--muted); }
.gui-form .kv { display: flex; justify-content: space-between; gap: 10px; font-size: 12.5px; color: var(--muted); align-items: center; }
.gui-form .kv b { color: var(--ink); font-weight: 560; }
.gui-form .row { margin-top: 2px; }
.gui-form .row .btn { flex: 1; }

/* ---- панель устройства (стиль Packet Tracer) -------------------- */
.pt-tabs { display: flex; gap: 2px; border-bottom: 1px solid var(--line); padding: 8px 10px 0; overflow-x: auto; }
.pt-tab {
  border: 0; background: none; padding: 7px 10px; border-bottom: 2px solid transparent;
  color: var(--muted); font: 12.5px var(--sans); cursor: pointer; white-space: nowrap;
}
.pt-tab:hover { color: var(--ink); }
.pt-tab.active { color: var(--ink); border-bottom-color: var(--accent); font-weight: 560; }
.pt-body { display: grid; grid-template-columns: 150px minmax(0, 1fr); min-height: 320px; }
.pt-tree {
  border-right: 1px solid var(--line); padding: 10px 8px; display: grid; gap: 2px;
  align-content: start; background: var(--surface-2);
}
.pt-tree-head { font: 10.5px var(--mono); color: var(--faint); padding: 9px 8px 3px; letter-spacing: .03em; }
.pt-tree button {
  text-align: left; border: 0; background: none; padding: 5px 8px; border-radius: 5px;
  color: var(--muted); font: 12px var(--sans); cursor: pointer;
}
.pt-tree button:hover { background: var(--surface); color: var(--ink); }
.pt-tree button.active { background: var(--accent-tint); color: var(--accent); font-weight: 560; }
.pt-props { padding: 14px 16px; display: grid; gap: 10px; align-content: start; overflow-wrap: break-word; }
.pt-group-title { font: 600 13px var(--sans); padding-bottom: 6px; border-bottom: 1px solid var(--line); margin-bottom: 2px; }
.pt-row { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 4px 10px; font-size: 12.5px; color: var(--muted); padding: 3px 0; align-items: center; }
.pt-row > span:first-child { flex: 0 1 auto; }
.pt-row > span:last-child, .pt-row > b { flex: 0 0 auto; margin-left: auto; text-align: right; color: var(--ink); }
.pt-row .mono { white-space: nowrap; }
.pt-fieldset { border: 1px solid var(--line); border-radius: 7px; padding: 10px 12px; margin: 4px 0 0; display: grid; gap: 8px; }
.pt-fieldset legend { font-size: 11.5px; color: var(--muted); padding: 0 5px; }
.pt-fieldset label { display: grid; gap: 4px; font-size: 12px; color: var(--muted); }
@media (max-width: 700px) {
  .pt-body { grid-template-columns: 1fr; }
  .pt-tree { border-right: 0; border-bottom: 1px solid var(--line); grid-auto-flow: column; overflow-x: auto; }
  .pt-tree-head { display: none; }
}
@media (max-width: 1000px) { .gui-shell { grid-template-columns: 1fr; } .gui-config { position: static; } }

/* ---- тосты ------------------------------------------------------ */
.toasts { position: fixed; left: 18px; bottom: 18px; z-index: 60; display: grid; gap: 8px; max-width: min(420px, calc(100vw - 36px)); }
.toast {
  display: flex; gap: 9px; align-items: start; padding: 10px 12px; border-radius: 8px;
  background: var(--surface); border: 1px solid var(--line); box-shadow: var(--shadow);
  font-size: 12.5px; animation: toast-in .2s ease-out;
}
.toast::before { content: ""; width: 7px; height: 7px; border-radius: 50%; margin-top: 5px; flex: none; background: var(--faint); }
.toast.ok::before { background: var(--ok-dot); }
.toast.err::before { background: var(--bad-dot); }
.toast.warn::before { background: var(--warn-dot); }
@keyframes toast-in { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }

@media (max-width: 900px) {
  .app { grid-template-columns: 1fr; }
  .sidebar { display: none; }
  .topbar { flex-wrap: wrap; padding: 10px 14px; gap: 8px; }
  .brand-mini { display: inline-flex; align-items: center; gap: 5px; }
  .nav-mobile { display: flex; gap: 2px; overflow-x: auto; width: 100%; order: 3; }
  .nav-mobile a { padding: 5px 9px; border-radius: 6px; color: var(--muted); text-decoration: none; font-size: 13px; white-space: nowrap; }
  .nav-mobile a[aria-current="page"] { background: var(--accent-tint); color: var(--accent); font-weight: 560; }
  .chips { margin-left: auto; }
  .chip { display: none; }
  .chip.is-warn { display: inline-flex; }
  .main { padding: 18px 14px 32px; }
  .topo-wrap { height: 360px; }
  .net-form { grid-template-columns: 1fr 1fr; }
  .net-form .btn { width: 100%; }
  .only-mobile { display: inline-grid; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .001ms !important; animation-iteration-count: 1 !important; transition-duration: .001ms !important; }
}
</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="brand">
      <span class="mark" aria-hidden="true">
        <svg width="19" height="19" viewBox="0 0 48 48" fill="none">
          <path d="M13 21c0-6.5 4.8-11.5 11-11.5S35 14.5 35 21v2.5c0 7.4-4.8 12.5-11 12.5s-11-5.1-11-12.5z" stroke="currentColor" stroke-width="3.4" stroke-linejoin="round"/>
          <path d="M14.5 14.5 L10.5 5.5 L21 10.5 Z" fill="currentColor"/>
          <path d="M33.5 14.5 L37.5 5.5 L27 10.5 Z" fill="currentColor"/>
          <circle cx="19.5" cy="23" r="1.9" fill="currentColor"/>
          <circle cx="28.5" cy="23" r="1.9" fill="currentColor"/>
          <path d="M24 29 l-2.4 -2.6 h4.8 z" fill="currentColor"/>
        </svg>
      </span>
      <span class="brand-text"><strong>ULIM</strong><small>Infrastructure Manager</small></span>
    </div>
    <nav class="nav" aria-label="Разделы">
      <a href="#overview" data-section="overview">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5"/></svg>
        Обзор
      </a>
      <a href="#modules" data-section="modules">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"/><path d="M4 7.5l8 4.5 8-4.5"/><path d="M12 12v9"/></svg>
        Модули
      </a>
      <a href="#health" data-section="health">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.5-6 4 12 2.5-6H21"/></svg>
        Проверка
      </a>
      <a href="#logs" data-section="logs">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7 9.5l3 2.5-3 2.5"/><path d="M12.5 15h4"/></svg>
        Логи
      </a>
      <a href="#journal" data-section="journal">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M8 6h12M8 12h12M8 18h12"/><circle cx="4" cy="6" r="1.1" fill="currentColor"/><circle cx="4" cy="12" r="1.1" fill="currentColor"/><circle cx="4" cy="18" r="1.1" fill="currentColor"/></svg>
        Журнал
      </a>
      <a href="#gui" data-section="gui">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="7" height="6" rx="1.5"/><rect x="14" y="4" width="7" height="6" rx="1.5"/><rect x="8.5" y="14" width="7" height="6" rx="1.5"/><path d="M6.5 10v2h11v-2M12 12v2"/></svg>
        GUI-настройка
      </a>
      <button type="button" id="terminal-toggle">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 7l4.5 5L5 17"/><path d="M12.5 17H19"/></svg>
        Терминал
      </button>
    </nav>
    <div class="sidebar-foot">
      <div class="node-line"><span class="dot" id="side-state"></span><span id="side-host">узел не обнаружен</span></div>
      <div class="foot-row">
        <span class="ver" id="version">ULIM</span>
        <button class="icon-btn" id="theme-toggle" type="button" aria-label="Переключить тему">
          <svg class="ic-moon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13.5A8 8 0 1 1 10.5 4a6.5 6.5 0 0 0 9.5 9.5z"/></svg>
          <svg class="ic-sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
        </button>
      </div>
    </div>
  </aside>

  <div class="content">
    <header class="topbar">
      <span class="brand-mini">
        <svg width="15" height="15" viewBox="0 0 48 48" fill="none" aria-hidden="true">
          <path d="M13 21c0-6.5 4.8-11.5 11-11.5S35 14.5 35 21v2.5c0 7.4-4.8 12.5-11 12.5s-11-5.1-11-12.5z" stroke="currentColor" stroke-width="3.4" stroke-linejoin="round"/>
          <path d="M14.5 14.5 L10.5 5.5 L21 10.5 Z" fill="currentColor"/>
          <path d="M33.5 14.5 L37.5 5.5 L27 10.5 Z" fill="currentColor"/>
          <circle cx="19.5" cy="23" r="1.9" fill="currentColor"/>
          <circle cx="28.5" cy="23" r="1.9" fill="currentColor"/>
          <path d="M24 29 l-2.4 -2.6 h4.8 z" fill="currentColor"/>
        </svg>
        ULIM
      </span>
      <span class="crumbs"><b id="section-title">Обзор</b></span>
      <div class="chips">
        <span class="chip" title="Шлюз по умолчанию"><span class="chip-k">шлюз</span><span class="chip-v mono" id="chip-gw">…</span></span>
        <span class="chip" id="chip-conflicts" title="Конфликты топологии"><span class="chip-k">конфликты</span><span class="chip-v" id="chip-conflicts-v">…</span></span>
        <button class="icon-btn bordered only-mobile" id="terminal-toggle-mobile" type="button" aria-label="Терминал">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 7l4.5 5L5 17"/><path d="M12.5 17H19"/></svg>
        </button>
        <button class="icon-btn bordered" id="refresh" type="button" aria-label="Обновить данные">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 5v5h-5"/><path d="M20 10a8 8 0 1 1-2.34-5.66L20 5"/></svg>
        </button>
      </div>
      <nav class="nav-mobile" aria-label="Разделы">
        <a href="#overview" data-section="overview">Обзор</a>
        <a href="#modules" data-section="modules">Модули</a>
        <a href="#health" data-section="health">Проверка</a>
        <a href="#logs" data-section="logs">Логи</a>
        <a href="#journal" data-section="journal">Журнал</a>
        <a href="#gui" data-section="gui">GUI</a>
      </nav>
    </header>

    <main class="main">
      <section class="view" id="view-overview" data-view="overview">
        <div class="page-head">
          <div>
            <div class="host-line"><h1 id="host">загрузка…</h1><span class="host-os" id="host-os"></span></div>
            <p>Состояние узла, интерфейсы и заданная сеть</p>
          </div>
        </div>
        <div class="grid">
          <div class="panel wide metrics" id="metrics">
            <div class="metric">
              <div class="metric-head"><span>CPU</span><b id="m-cpu">…</b></div>
              <div class="bar"><i id="m-cpu-bar"></i></div>
              <div class="metric-foot" id="m-load">load …</div>
            </div>
            <div class="metric">
              <div class="metric-head"><span>Память</span><b id="m-mem">…</b></div>
              <div class="bar"><i id="m-mem-bar"></i></div>
              <div class="metric-foot" id="m-mem-foot">…</div>
            </div>
            <div class="metric">
              <div class="metric-head"><span>Диск /</span><b id="m-disk">…</b></div>
              <div class="bar"><i id="m-disk-bar"></i></div>
              <div class="metric-foot" id="m-disk-foot">…</div>
            </div>
            <div class="metric">
              <div class="metric-head"><span>Система</span><b id="m-uptime">…</b></div>
              <div class="metric-foot" id="m-version">ULIM</div>
            </div>
          </div>

          <div class="panel wide">
            <div class="panel-head"><h2>Интерфейсы</h2><span class="hint" id="ifaces-hint"></span></div>
            <div class="table-wrap">
              <table class="table-cards">
                <thead><tr><th scope="col">Интерфейс</th><th scope="col">Состояние</th><th scope="col">Адреса</th></tr></thead>
                <tbody id="ifaces">
                  <tr class="skeleton"><td><div class="skel"></div></td><td><div class="skel"></div></td><td><div class="skel"></div></td></tr>
                </tbody>
              </table>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head"><h2>Заданная сеть</h2></div>
            <div class="panel-body">
              <div class="net-list" id="netlist"><span class="dim">загрузка…</span></div>
              <div class="net-form">
                <select class="field" id="iface" aria-label="Интерфейс"></select>
                <input class="field mono" id="cidr" placeholder="192.168.100.1/24" size="18" aria-label="Адрес с маской">
                <button class="btn" type="button" id="net-set">Задать</button>
                <button class="btn" type="button" id="net-clear">Сбросить</button>
              </div>
              <p class="net-path" id="net-path"></p>
            </div>
          </div>

          <div class="panel wide">
            <div class="panel-head"><h2>Топология</h2>
              <div class="topo-controls">
                <button class="icon-btn small" type="button" id="topo-zoom-out" aria-label="Отдалить">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 12h14"/></svg>
                </button>
                <span class="topo-zoom-level" id="topo-zoom-level">100%</span>
                <button class="icon-btn small" type="button" id="topo-zoom-in" aria-label="Приблизить">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 12h14M12 5v14"/></svg>
                </button>
                <button class="btn small" type="button" id="topo-fit">Вписать</button>
                <button class="btn small" type="button" id="topo-reset">Сбросить вид</button>
                <button class="icon-btn small" type="button" id="topo-refresh" aria-label="Обновить топологию">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 5v5h-5"/><path d="M20 10a8 8 0 1 1-2.34-5.66L20 5"/></svg>
                </button>
              </div>
            </div>
            <div class="topo-wrap" id="topo-wrap">
              <svg id="topo-graph" role="img" aria-label="Граф топологии" width="100" height="40"></svg>
            </div>
            <div class="topo-detail" id="topo-detail" hidden></div>
            <div class="topo-legend">
              <span><i></i>confirmed</span>
              <span><i class="assumed"></i>assumed</span>
              <span><i class="unknown"></i>unknown</span>
              <span class="dim" id="topo-line">не загружена</span>
            </div>
            <ul class="conflict-list" id="topo-conflicts" style="padding: 0 16px 12px"></ul>
          </div>
        </div>
      </section>

      <section class="view" id="view-modules" data-view="modules" hidden>
        <div class="page-head">
          <div><h1>Модули</h1><p>Состояние служб, установка и управление</p></div>
        </div>
        <div class="toolbar">
          <label class="search">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/></svg>
            <input id="module-search" type="search" placeholder="Поиск: имя, служба…" autocomplete="off">
          </label>
          <div class="segmented" role="group" aria-label="Фильтр модулей">
            <button type="button" data-filter="all" aria-pressed="true">Все</button>
            <button type="button" data-filter="active" aria-pressed="false">Активные</button>
            <button type="button" data-filter="inactive" aria-pressed="false">Неактивные</button>
            <button type="button" data-filter="missing" aria-pressed="false">Не установлены</button>
          </div>
          <span class="spacer"></span>
          <button class="btn" type="button" id="plan-all">Сводный план</button>
        </div>
        <div class="panel wide">
          <div class="table-wrap">
            <table class="table-cards">
              <thead><tr><th scope="col">Модуль</th><th scope="col">Служба</th><th scope="col">Состояние</th><th scope="col">Установлен</th><th scope="col" class="num">Действия</th></tr></thead>
              <tbody id="modules">
                <tr class="skeleton"><td><div class="skel"></div></td><td><div class="skel"></div></td><td><div class="skel"></div></td><td><div class="skel"></div></td><td><div class="skel"></div></td></tr>
              </tbody>
            </table>
          </div>
          <p class="empty" id="modules-empty" hidden>Ничего не найдено</p>
        </div>
      </section>

      <section class="view" id="view-health" data-view="health" hidden>
        <div class="page-head">
          <div><h1>Проверка инфраструктуры</h1><p>Health-проверки установленных модулей</p></div>
          <button class="btn" type="button" id="health-run">Запустить проверку</button>
        </div>
        <div class="panel wide">
          <div id="health" class="stack"><p class="empty">Проверка ещё не запускалась</p></div>
        </div>
      </section>

      <section class="view" id="view-logs" data-view="logs" hidden>
        <div class="page-head">
          <div><h1>Логи</h1><p>Последний журнал ULIM</p></div>
          <button class="btn" type="button" id="logs-show">Показать</button>
        </div>
        <div class="panel wide">
          <div class="log-head"><span class="dim" style="font-size:12.5px">Хвост журнала</span><span class="path" id="log-path"></span></div>
          <pre id="logs">нажмите «Показать»</pre>
        </div>
      </section>

      <section class="view" id="view-journal" data-view="journal" hidden>
        <div class="page-head">
          <div><h1>Журнал действий</h1><p>Что менялось из веб-панели: применение, службы, сеть</p></div>
          <button class="btn" type="button" id="actions-refresh">Обновить</button>
        </div>
        <div class="panel wide">
          <div class="table-wrap">
            <table class="table-cards">
              <thead><tr><th scope="col">Время</th><th scope="col">Действие</th><th scope="col">Объект</th><th scope="col">Итог</th><th scope="col">Подробности</th></tr></thead>
              <tbody id="actions"></tbody>
            </table>
          </div>
          <p class="empty" id="actions-empty" hidden>Действий пока нет</p>
        </div>
        <p class="net-path" id="actions-path"></p>
      </section>

      <section class="view" id="view-gui" data-view="gui" hidden>
        <div class="page-head">
          <div><h1>GUI-настройка</h1><p>Схема узла: нажмите на машину, службу или интерфейс и выберите действие</p></div>
          <button class="btn" type="button" id="gui-refresh">Обновить</button>
        </div>
        <div class="gui-shell">
          <div class="panel">
            <div class="panel-head"><h2>Схема</h2><span class="hint" id="gui-hint"></span></div>
            <div class="gui-wrap" id="gui-wrap">
              <svg id="gui-graph" role="img" aria-label="Схема узла и служб" width="100" height="40"></svg>
            </div>
          </div>
          <aside class="panel gui-config" aria-live="polite">
            <div class="panel-head"><h2>Конфигурация</h2></div>
            <p class="empty" id="gui-empty">Выберите узел на схеме</p>
            <div id="gui-detail" hidden></div>
          </aside>
        </div>
      </section>
    </main>
  </div>
</div>

<div class="scrim" id="plan-scrim"></div>
<aside class="drawer" id="plan-drawer" role="dialog" aria-modal="true" aria-labelledby="plan-title" aria-hidden="true">
  <header class="drawer-head">
    <div><span class="eyebrow">План изменений</span><h2 id="plan-title">модуль</h2></div>
    <button class="icon-btn" type="button" id="plan-close" aria-label="Закрыть план">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
    </button>
  </header>
  <pre id="plan">выберите «План» у модуля</pre>
  <div class="drawer-foot">
    <button class="btn" type="button" id="plan-copy">Скопировать</button>
    <button class="btn accent" type="button" id="plan-apply" disabled>Применить модуль</button>
  </div>
</aside>

<div class="scrim" id="term-scrim"></div>
<aside class="term-drawer" id="term-drawer" role="dialog" aria-modal="true" aria-labelledby="term-title" aria-hidden="true">
  <header class="drawer-head">
    <div><span class="eyebrow">Терминал</span><h2 id="term-title">shell</h2></div>
    <div class="term-actions">
      <button class="icon-btn" type="button" id="term-ctrl-c" title="Ctrl+C" aria-label="Прервать команду">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="6.5" y="6.5" width="11" height="11" rx="2"/></svg>
      </button>
      <button class="icon-btn" type="button" id="term-close" aria-label="Скрыть терминал">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
  </header>
  <div class="term-tabs" id="term-tabs" role="tablist" aria-label="Сессии терминала"></div>
  <pre class="term-output" id="term-output" aria-live="polite" aria-label="Вывод терминала"></pre>
  <form class="term-form" id="term-form">
    <span class="term-prompt" aria-hidden="true">$</span>
    <input class="term-input" id="term-input" autocomplete="off" spellcheck="false" placeholder="команда…" aria-label="Команда">
  </form>
</aside>

<div class="toasts" id="toasts" aria-live="polite" aria-atomic="false"></div>

<script nonce="__CSP_NONCE__">
"use strict";
const $ = id => document.getElementById(id);

const state = { status: null, modules: [], filter: "all", query: "", section: "overview" };

function esc(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function toast(text, kind) {
  const box = document.createElement("div");
  box.className = "toast " + (kind || "");
  box.textContent = text;
  $("toasts").appendChild(box);
  setTimeout(() => { box.remove(); }, 6500);
}

async function api(path, options, timeoutMs) {
  const controller = new AbortController();
  const limit = timeoutMs || 20000;
  const timer = setTimeout(() => controller.abort(), limit);
  let r;
  try {
    r = await fetch(path, Object.assign({signal: controller.signal}, options || {}));
  } catch (exc) {
    return {error: exc.name === "AbortError" ? "таймаут запроса (" + Math.round(limit / 1000) + " с)" : "нет связи с сервером"};
  } finally {
    clearTimeout(timer);
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.error) data.error = "ошибка " + r.status;
  return data;
}

/* ---- тема ------------------------------------------------------- */
function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem("ulim-theme", theme); } catch (e) {}
  const dark = theme === "dark";
  // у SVG нет HTML-свойства hidden — переключаем через стиль
  document.querySelector(".ic-moon").style.display = dark ? "none" : "";
  document.querySelector(".ic-sun").style.display = dark ? "" : "none";
  $("theme-toggle").setAttribute("aria-label", dark ? "Включить светлую тему" : "Включить тёмную тему");
}
$("theme-toggle").addEventListener("click", () =>
  setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
setTheme(document.documentElement.dataset.theme || "light");

/* ---- навигация -------------------------------------------------- */
const TITLES = {overview: "Обзор", modules: "Модули", health: "Проверка", logs: "Логи", journal: "Журнал", gui: "GUI-настройка"};
function route() {
  const name = (location.hash || "#overview").slice(1);
  const section = TITLES[name] ? name : "overview";
  state.section = section;
  document.querySelectorAll(".view").forEach(view => { view.hidden = view.dataset.view !== section; });
  document.querySelectorAll("[data-section]").forEach(link => {
    if (link.dataset.section === section) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  $("section-title").textContent = TITLES[section];
  window.scrollTo(0, 0);
  if (section === "modules" && !state.modules.length) loadModules();
  if (section === "overview") loadTopology();
  if (section === "journal") loadActions();
  if (section === "gui") loadGui();
}
window.addEventListener("hashchange", route);

/* ---- статус ----------------------------------------------------- */
function badge(stateName, installed) {
  if (stateName === "active") return '<span class="badge ok"><span class="dot"></span>active</span>';
  if (stateName === "inactive" || stateName === "not-configured")
    return '<span class="badge dim"><span class="dot"></span>' + esc(stateName) + "</span>";
  if (!stateName) return '<span class="badge dim"><span class="dot"></span>unknown</span>';
  return '<span class="badge bad"><span class="dot"></span>' + esc(stateName) + "</span>";
}

function renderStatus(d) {
  $("host").textContent = d.host || "узел";
  $("host-os").textContent = d.os || "";
  $("side-host").textContent = d.host || "узел";
  $("side-state").className = "dot ok";
  $("version").textContent = "ULIM " + (d.version || "");
  $("m-version").textContent = "ULIM " + (d.version || "");
  document.title = "ULIM · " + (d.host || "панель");
  $("chip-gw").textContent = d.gateways && d.gateways[0] ? d.gateways[0] : "нет";
  const conflicts = Number(d.conflicts || 0);
  $("chip-conflicts-v").textContent = conflicts;
  $("chip-conflicts").classList.toggle("is-warn", conflicts > 0);

  const rows = d.interfaces || [];
  $("ifaces").innerHTML = rows.length ? rows.map(i => {
    const up = i.state === "UP";
    const addr = (i.addresses || []).map(a => '<span class="addr">' + esc(a) + "</span>").join("") || '<span class="dim">—</span>';
    return "<tr><td data-label=\"Интерфейс\"><b>" + esc(i.name) + "</b></td><td data-label=\"Состояние\">" +
      '<span class="badge ' + (up ? "ok" : "dim") + '"><span class="dot"></span>' + esc(i.state || "unknown") + "</span></td><td data-label=\"Адреса\">" + addr + "</td></tr>";
  }).join("") : '<tr><td colspan="3" class="empty">интерфейсы не обнаружены</td></tr>';
  $("ifaces-hint").textContent = rows.length + " шт.";

  const sel = $("iface");
  const current = sel.value;
  sel.innerHTML = rows.map(i => '<option value="' + esc(i.name) + '">' + esc(i.name) + "</option>").join("");
  if (current) sel.value = current;

  state.modules = d.modules || [];
  renderModules();
}

async function load(showSpin) {
  const btn = $("refresh");
  if (showSpin) btn.querySelector("svg").classList.add("spin");
  const d = await api("/api/status");
  if (showSpin) btn.querySelector("svg").classList.remove("spin");
  if (d.error) {
    $("host").textContent = "нет данных";
    $("host-os").textContent = d.error;
    $("side-state").className = "dot bad";
    $("side-host").textContent = "сервер недоступен";
    return;
  }
  state.status = d;
  renderStatus(d);
}

function loadModules() { load(); }

/* ---- таблица модулей -------------------------------------------- */
function renderModules() {
  const query = state.query.trim().toLowerCase();
  const rows = state.modules.filter(m => {
    if (state.filter === "active" && m.state !== "active") return false;
    if (state.filter === "inactive" && !(m.state === "inactive" || m.state === "not-configured")) return false;
    if (state.filter === "missing" && m.installed) return false;
    if (!query) return true;
    return (m.id + " " + (m.title || "") + " " + (m.service || "")).toLowerCase().includes(query);
  });
  $("modules-empty").hidden = rows.length > 0;
  $("modules").innerHTML = rows.map(x => {
    const id = esc(x.id);
    const svc = x.service ? [
      '<button class="icon-btn small" type="button" data-action="svc" data-svc="start" data-id="' + id + '" title="Запустить службу" aria-label="Запустить ' + esc(x.service) + '">' +
        '<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor"><path d="M8 5.5v13l11-6.5z"/></svg></button>',
      '<button class="icon-btn small danger" type="button" data-action="svc" data-svc="stop" data-id="' + id + '" title="Остановить службу" aria-label="Остановить ' + esc(x.service) + '">' +
        '<svg width="11" height="11" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="1.5"/></svg></button>',
      '<button class="icon-btn small" type="button" data-action="svc" data-svc="restart" data-id="' + id + '" title="Перезапустить службу" aria-label="Перезапустить ' + esc(x.service) + '">' +
        '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 5v5h-5"/><path d="M20 10a8 8 0 1 1-2.34-5.66L20 5"/></svg></button>'
    ].join("") : '<span class="dim">—</span>';
    return "<tr>" +
      '<td class="mod-cell" data-label="Модуль"><div class="mod-name">' + id + '</div><div class="mod-title">' + esc(x.title || "") + "</div></td>" +
      '<td class="svc" data-label="Служба">' + esc(x.service || "—") + "</td>" +
      '<td data-label="Состояние">' + badge(x.state, x.installed) + "</td>" +
      '<td data-label="Установлен"><span class="badge ' + (x.installed ? "ok" : "dim") + '">' + (x.installed ? "да" : "нет") + "</span></td>" +
      '<td class="actions-cell" data-label="Действия"><div class="actions">' +
        '<button class="btn small accent" type="button" data-action="plan" data-id="' + id + '">План</button>' +
        svc +
      "</div></td></tr>";
  }).join("");
}

$("modules").addEventListener("click", ev => {
  const btn = ev.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.dataset.id || "";
  const action = btn.dataset.action;
  if (action === "plan") plan(id);
  else if (action === "apply") plan(id);   // применение — только через просмотр плана
  else if (action === "svc") svc(id, btn.dataset.svc);
});

$("module-search").addEventListener("input", ev => { state.query = ev.target.value; renderModules(); });
document.querySelectorAll(".segmented button").forEach(btn => {
  btn.addEventListener("click", () => {
    state.filter = btn.dataset.filter;
    document.querySelectorAll(".segmented button").forEach(b => b.setAttribute("aria-pressed", String(b === btn)));
    renderModules();
  });
});
/* ---- заданная сеть ---------------------------------------------- */
async function setNet() {
  const d = await api("/api/network", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({iface: $("iface").value, cidr: $("cidr").value})});
  if (d.error) toast(d.error, "err");
  else if (d.ok) { toast("Сеть сохранена: " + $("iface").value + " = " + $("cidr").value, "ok"); $("cidr").value = ""; }
  else toast("Не сохранено", "warn");
  loadNet(); load();
}
async function clearNet() {
  const iface = $("iface").value;
  if (!iface) return toast("Выберите интерфейс", "warn");
  const d = await api("/api/network", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({iface, cidr: ""})});
  toast(d.error || ("Сброшено: " + iface), d.error ? "err" : "ok");
  loadNet(); load();
}
async function loadNet() {
  const d = await api("/api/network");
  if (d.error) { $("netlist").innerHTML = '<span class="dim">' + esc(d.error) + "</span>"; return; }
  const entries = Object.entries(d.overrides || {});
  $("netlist").innerHTML = entries.length
    ? entries.map(([k, v]) => '<span class="net-chip"><b>' + esc(k) + "</b> " + esc(v) + "</span>").join("")
    : '<span class="dim">переопределений нет</span>';
  $("net-path").textContent = d.path || "";
}

/* ---- топология -------------------------------------------------- */
const TOPO_ORDER = ["interface", "address", "subnet", "gateway", "route", "dns",
  "vlan", "bridge", "vpn", "service", "listener", "component"];
const KIND_COLORS = {
  interface: "#5b8def", address: "#7aa7ff", subnet: "#3ec9b8", gateway: "#e8b23a",
  route: "#b58cff", dns: "#f27fa5", service: "#5fcf8a", listener: "#8fd3ff",
  vlan: "#c9a2ff", bridge: "#7fd1c1", vpn: "#ff9f6b", component: "#aab4c0",
};
const kindColor = kind => KIND_COLORS[kind] || "#98a1ab";

const TOPO_LAYOUT_KEY = "ulim-topo-layout";
const topoState = {
  info: new Map(), base: new Map(), pos: new Map(), offsets: {},
  kinds: [], colW: 176, rowH: 26, padX: 12, padY: 34, nodeW: 154, nodeH: 18,
  pairs: new Map(), perNode: new Map(), anchorIdx: new Map(),
};
function loadTopoLayout() {
  try { return JSON.parse(localStorage.getItem(TOPO_LAYOUT_KEY)) || {}; }
  catch (e) { return {}; }
}
function saveTopoLayout() {
  try { localStorage.setItem(TOPO_LAYOUT_KEY, JSON.stringify(topoState.offsets)); } catch (e) {}
}
function topoApplyOffsets() {
  const s = topoState;
  s.pos.clear();
  for (const [id, p] of s.base) {
    const off = s.offsets[id] || [0, 0];
    s.pos.set(id, {x: p.x + off[0], y: p.y + off[1], col: p.col});
  }
}
function topoAnchors() {
  const s = topoState;
  s.perNode.clear();
  for (const [a, b] of s.pairs.values()) {
    if (!s.perNode.has(a)) s.perNode.set(a, []);
    if (!s.perNode.has(b)) s.perNode.set(b, []);
    s.perNode.get(a).push(b);
    s.perNode.get(b).push(a);
  }
  s.anchorIdx.clear();
  for (const [id, list] of s.perNode) {
    list.sort((a, b) => s.pos.get(a).y - s.pos.get(b).y);
    list.forEach((other, i) => s.anchorIdx.set(id + "|" + other, i));
  }
}
function topoAnchor(id, other) {
  const s = topoState;
  const p = s.pos.get(id), q = s.pos.get(other);
  const list = s.perNode.get(id) || [];
  const i = s.anchorIdx.get(id + "|" + other) || 0;
  const y = p.y + s.nodeH * (i + 1) / (list.length + 1);
  return {x: q.x >= p.x ? p.x + s.nodeW : p.x, y};
}
function topoWiresHtml() {
  const s = topoState;
  let defs = "", wires = "";
  let e = 0;
  for (const [a, b] of s.pairs.values()) {
    const pa = s.pos.get(a), pb = s.pos.get(b);
    const A = topoAnchor(a, b), B = topoAnchor(b, a);
    const ca = kindColor((s.info.get(a) || {}).kind);
    const cb = kindColor((s.info.get(b) || {}).kind);
    const cols = Math.abs(pa.col - pb.col);
    const opacity = cols <= 1 ? .85 : cols === 2 ? .55 : .3;
    const width = cols <= 1 ? 1.2 : 1;
    const sag = Math.min(30, 8 + Math.abs(B.x - A.x) * 0.035);
    const midY = (A.y + B.y) / 2 + sag;
    const c1x = A.x + (B.x - A.x) * 0.33;
    const c2x = A.x + (B.x - A.x) * 0.67;
    defs += `<linearGradient id="tg${e}" gradientUnits="userSpaceOnUse" x1="${A.x}" y1="${A.y}" x2="${B.x}" y2="${B.y}">` +
      `<stop offset="0" stop-color="${ca}"/><stop offset="1" stop-color="${cb}"/></linearGradient>`;
    wires += `<path class="topo-edge" data-a="${esc(a)}" data-b="${esc(b)}" ` +
      `d="M${A.x} ${A.y} C${c1x} ${midY}, ${c2x} ${midY}, ${B.x} ${B.y}" ` +
      `stroke="url(#tg${e})" stroke-width="${width}" stroke-opacity="${opacity}" stroke-linecap="round"/>`;
    e += 1;
  }
  return {defs, wires};
}
function topoRenderWires() {
  const {defs, wires} = topoWiresHtml();
  const holder = document.getElementById("topo-wires");
  if (holder) holder.innerHTML = `<defs>${defs}</defs>` + wires;
}
function showTopoNode(id) {
  const node = topoState.info.get(id);
  if (!node) return;
  const level = node.confidence === "confirmed" ? "ok" : node.confidence === "assumed" ? "warn" : "dim";
  const box = $("topo-detail");
  box.hidden = false;
  box.innerHTML = `<div><b>${esc(node.label)}</b> ` +
    `<span class="badge ${level}">${esc(node.confidence)}</span> ` +
    `<span class="mono dim">${esc(node.kind)}</span></div>` +
    `<div class="links">${(node.edges || []).map(other =>
      `<span>${esc(other)}</span>`).join("") || "<span>связей нет</span>"}</div>`;
}
function renderTopoGraph(nodes) {
  const s = topoState;
  const byKind = new Map();
  for (const node of nodes) {
    if (!byKind.has(node.kind)) byKind.set(node.kind, []);
    byKind.get(node.kind).push(node);
  }
  s.info = new Map(nodes.map(n => [n.id, n]));
  s.kinds = [...byKind.keys()].sort((a, b) =>
    ((TOPO_ORDER.indexOf(a) + 1) || 99) - ((TOPO_ORDER.indexOf(b) + 1) || 99) || a.localeCompare(b));
  s.base.clear();
  let maxRows = 0;
  s.kinds.forEach((kind, ci) => {
    const list = byKind.get(kind);
    maxRows = Math.max(maxRows, list.length);
    list.forEach((node, ri) =>
      s.base.set(node.id, {x: s.padX + ci * s.colW, y: s.padY + ri * s.rowH, col: ci}));
  });
  s.pairs.clear();
  for (const node of nodes) {
    for (const other of node.edges || []) {
      if (!s.base.has(other) || other === node.id) continue;
      const key = node.id < other ? node.id + "|" + other : other + "|" + node.id;
      if (!s.pairs.has(key)) s.pairs.set(key, [node.id, other]);
    }
  }
  s.offsets = loadTopoLayout();
  topoApplyOffsets();
  topoAnchors();
  const {defs, wires} = topoWiresHtml();
  let body = "";
  s.kinds.forEach((kind) => {
    const list = byKind.get(kind);
    const x = s.padX + s.colW * s.kinds.indexOf(kind);
    body += `<text class="topo-kind" x="${x}" y="16" fill="${kindColor(kind)}">${esc(kind)}</text>`;
    list.forEach(node => {
      const off = s.offsets[node.id] || [0, 0];
      const p = s.base.get(node.id);
      const label = node.label.length > 21 ? node.label.slice(0, 20) + "…" : node.label;
      body += `<g class="topo-node ${esc(node.confidence)}" data-node="${esc(node.id)}" ` +
        `transform="translate(${off[0]} ${off[1]})">` +
        `<title>${esc(node.label)}</title>` +
        `<rect x="${p.x}" y="${p.y}" width="${s.nodeW}" height="${s.nodeH}" rx="4"/>` +
        `<circle cx="${p.x + 7}" cy="${p.y + s.nodeH / 2}" r="2.4" fill="${kindColor(node.kind)}"/>` +
        `<text x="${p.x + 13}" y="${p.y + 12.5}">${esc(label)}</text></g>`;
    });
  });
  const svg = $("topo-graph");
  svg.dataset.w = s.padX * 2 + s.kinds.length * s.colW - (s.colW - s.nodeW);
  svg.dataset.h = s.padY + maxRows * s.rowH + 8;
  svg.innerHTML = `<g id="topo-viewport"><g id="topo-wires"><defs>${defs}</defs>${wires}</g>` +
    `<g id="topo-nodes">${body}</g></g>`;
  if (!svg.dataset.init) {
    if (topoFit()) svg.dataset.init = "1";
  } else {
    topoApply();
  }
  svg.querySelectorAll(".topo-node").forEach(group => {
    group.addEventListener("mouseenter", () => {
      const id = group.dataset.node;
      svg.querySelectorAll(".topo-edge").forEach(path => {
        const hot = path.dataset.a === id || path.dataset.b === id;
        path.classList.toggle("hot", hot);
        path.classList.toggle("cold", !hot);
      });
    });
    group.addEventListener("mouseleave", () => {
      svg.querySelectorAll(".topo-edge").forEach(path => path.classList.remove("hot", "cold"));
    });
  });
}
async function loadTopology() {
  const d = await api("/api/topology");
  if (d.error) { $("topo-line").textContent = d.error; return; }
  const conflicts = d.conflicts || [];
  const nodes = d.node_list || [];
  const links = nodes.reduce((sum, node) => sum + (node.edges || []).length, 0);
  $("topo-line").textContent = nodes.length + " объектов · " + links + " связей · конфликтов: " + conflicts.length;
  renderTopoGraph(nodes);
  $("topo-conflicts").innerHTML = conflicts.map(c =>
    '<li><span class="sev">' + esc(c.severity) + "</span><span>" + esc(c.message) + "</span></li>").join("");
}

/* ---- зум и перетаскивание графа ---------------------------------- */
const topoView = {k: 1, x: 0, y: 0};
function topoApply() {
  const viewport = document.getElementById("topo-viewport");
  if (!viewport) return;
  viewport.setAttribute("transform",
    "translate(" + topoView.x + " " + topoView.y + ") scale(" + topoView.k + ")");
  $("topo-zoom-level").textContent = Math.round(topoView.k * 100) + "%";
}
function topoZoom(factor, cx, cy) {
  const k = Math.min(4, Math.max(0.15, topoView.k * factor));
  if (k === topoView.k) return;
  const px = (cx - topoView.x) / topoView.k;
  const py = (cy - topoView.y) / topoView.k;
  topoView.k = k;
  topoView.x = cx - k * px;
  topoView.y = cy - k * py;
  topoApply();
}
function topoFit() {
  const wrap = $("topo-wrap"), svg = $("topo-graph");
  const cw = wrap.clientWidth, ch = wrap.clientHeight;
  const w = Number(svg.dataset.w) || 0, h = Number(svg.dataset.h) || 0;
  if (!cw || !ch || !w || !h) return false;  // раздел скрыт: впишем при показе
  // вписываем по ширине: так подписи читаемее, а по высоте график двигается
  const k = Math.min(1.5, Math.max(0.15, (cw / w) * 0.97));
  topoView.k = k;
  topoView.x = (cw - w * k) / 2;
  topoView.y = 8;
  topoApply();
  return true;
}
$("topo-zoom-in").addEventListener("click", () => {
  const wrap = $("topo-wrap");
  topoZoom(1.25, wrap.clientWidth / 2, wrap.clientHeight / 2);
});
$("topo-zoom-out").addEventListener("click", () => {
  const wrap = $("topo-wrap");
  topoZoom(1 / 1.25, wrap.clientWidth / 2, wrap.clientHeight / 2);
});
$("topo-fit").addEventListener("click", topoFit);
$("topo-wrap").addEventListener("wheel", ev => {
  ev.preventDefault();
  const rect = ev.currentTarget.getBoundingClientRect();
  topoZoom(ev.deltaY < 0 ? 1.15 : 1 / 1.15, ev.clientX - rect.left, ev.clientY - rect.top);
}, {passive: false});
$("topo-wrap").addEventListener("dblclick", ev => {
  const rect = ev.currentTarget.getBoundingClientRect();
  topoZoom(1.4, ev.clientX - rect.left, ev.clientY - rect.top);
});
let topoDrag = null;
const topoWrap = $("topo-wrap");
topoWrap.addEventListener("pointerdown", ev => {
  if (ev.button !== 0) return;
  const nodeGroup = ev.target.closest && ev.target.closest(".topo-node");
  if (nodeGroup) {
    const id = nodeGroup.dataset.node;
    const off = topoState.offsets[id] || [0, 0];
    topoDrag = {mode: "node", id, group: nodeGroup, sx: ev.clientX, sy: ev.clientY,
                ox: off[0], oy: off[1], moved: false};
  } else {
    topoDrag = {mode: "pan", sx: ev.clientX, sy: ev.clientY,
                ox: topoView.x, oy: topoView.y, moved: false};
  }
  try { topoWrap.setPointerCapture(ev.pointerId); } catch (e) {}
  topoWrap.classList.add("grabbing");
});
topoWrap.addEventListener("pointermove", ev => {
  if (!topoDrag) return;
  const dx = ev.clientX - topoDrag.sx, dy = ev.clientY - topoDrag.sy;
  if (Math.abs(dx) + Math.abs(dy) > 4) topoDrag.moved = true;
  if (topoDrag.mode === "pan") {
    topoView.x = topoDrag.ox + dx;
    topoView.y = topoDrag.oy + dy;
    topoApply();
  } else {
    topoState.offsets[topoDrag.id] = [topoDrag.ox + dx / topoView.k,
                                     topoDrag.oy + dy / topoView.k];
    topoApplyOffsets();
    topoAnchors();
    topoRenderWires();
    const off = topoState.offsets[topoDrag.id];
    topoDrag.group.setAttribute("transform", `translate(${off[0]} ${off[1]})`);
  }
});
const topoEndDrag = () => {
  if (topoDrag && topoDrag.mode === "node") {
    if (topoDrag.moved) saveTopoLayout();
    else showTopoNode(topoDrag.id);
  }
  topoDrag = null;
  topoWrap.classList.remove("grabbing");
};
topoWrap.addEventListener("pointerup", topoEndDrag);
topoWrap.addEventListener("pointercancel", topoEndDrag);
$("topo-reset").addEventListener("click", () => {
  topoState.offsets = {};
  saveTopoLayout();
  $("topo-detail").hidden = true;
  loadTopology();
});
$("topo-refresh").addEventListener("click", loadTopology);

/* ---- план ------------------------------------------------------- */
let planModule = null;
function openPlan(id) {
  planModule = id;
  $("plan-apply").disabled = true;
  $("plan-apply").title = "";
  $("plan-title").textContent = id;
  $("plan").textContent = "строю план " + id + "…";
  $("plan-drawer").classList.add("open");
  $("plan-drawer").setAttribute("aria-hidden", "false");
  $("plan-scrim").classList.add("open");
  $("plan-close").focus();
}
function closePlan() {
  $("plan-drawer").classList.remove("open");
  $("plan-drawer").setAttribute("aria-hidden", "true");
  $("plan-scrim").classList.remove("open");
}
function formatPlans(plans) {
  return (plans || []).map(p =>
    "=== " + p.title + " (" + p.module + ") ===\n" +
    (p.notes.length ? p.notes.map(n => "• " + n).join("\n") + "\n\n" : "") +
    (p.warnings.length ? p.warnings.map(w => "! " + w).join("\n") + "\n\n" : "") +
    (p.conflicts.length ? "КОНФЛИКТЫ:\n" + p.conflicts.map(c => "[" + c.severity + "] " + c.message).join("\n") + "\n\n" : "") +
    "ФАЙЛЫ:\n" + (p.files.length ? p.files.map(f => f.path + "\n" + f.diff).join("\n") : "изменений нет") +
    "\n\nКОМАНДЫ:\n" + (p.commands.length ? p.commands.join("\n") : "—") +
    "\n\nСЛУЖБЫ: " + (p.services.join(", ") || "—")
  ).join("\n\n");
}
async function plan(id) {
  openPlan(id);
  const d = await api("/api/plan/" + encodeURIComponent(id));
  if (d.error) { $("plan").textContent = d.error; return; }
  $("plan").textContent = formatPlans(d.plans);
  const isRoot = !!(state.status && state.status.root);
  $("plan-apply").disabled = !isRoot;
  $("plan-apply").title = isRoot ? "" : "нужен root: запустите веб-панель через sudo";
}
async function planAll() {
  openPlan("все модули");
  $("plan").textContent = "строю сводный план по всем модулям… это может занять до минуты";
  const d = await api("/api/plan-all", null, 120000);
  if (d.error) { $("plan").textContent = d.error; return; }
  $("plan").textContent = formatPlans(d.plans);
  $("plan-apply").disabled = true;
  $("plan-apply").title = "сводный план только для просмотра";
}
$("plan-all").addEventListener("click", planAll);
$("plan-apply").addEventListener("click", () => {
  if (!planModule) return;
  const id = planModule;
  closePlan();
  apply(id);
});
$("plan-close").addEventListener("click", closePlan);
$("plan-scrim").addEventListener("click", closePlan);
document.addEventListener("keydown", ev => { if (ev.key === "Escape") closePlan(); });
$("plan-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("plan").textContent);
    toast("План скопирован", "ok");
  } catch (e) { toast("Браузер не дал доступ к буферу", "err"); }
});

/* ---- действия --------------------------------------------------- */
async function apply(id) {
  toast("Применяю " + id + "…", "");
  const d = await api("/api/apply/" + encodeURIComponent(id),
    {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
  if (d.error) toast(d.error, "err");
  else toast("Итог " + id + ": " + (d.ok ? "OK" : "FAIL") + (d.rolled_back ? " (откат)" : "") +
    (d.messages && d.messages.length ? " · " + d.messages.join("; ") : ""), d.ok ? "ok" : "err");
  load(); loadNet();
}
async function svc(id, action) {
  const d = await api("/api/service/" + encodeURIComponent(id) + "/" + encodeURIComponent(action),
    {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
  toast(d.error || (action + " " + (d.unit || id) + ": " + (d.ok ? "OK" : "FAIL") + (d.detail ? " · " + d.detail : "")),
    d.error || !d.ok ? "err" : "ok");
  load();
}

/* ---- проверка и логи -------------------------------------------- */
async function checkHealth() {
  const box = $("health");
  const btn = $("health-run");
  btn.disabled = true;
  box.innerHTML = '<p class="empty">проверяю… (на большом числе модулей занимает до минуты)</p>';
  // health обходит все установленные модули — ему нужен отдельный таймаут
  const d = await api("/api/health", null, 120000);
  btn.disabled = false;
  if (d.error) { box.innerHTML = '<p class="empty">' + esc(d.error) + "</p>"; return; }
  const mods = d.modules || [];
  box.innerHTML = mods.length ? mods.map(m =>
    '<div class="check-row"><span class="badge ' + (m.ok ? "ok" : "bad") + '"><span class="dot"></span>' +
      (m.ok ? "OK" : "FAIL") + "</span><span class=\"name\">" + esc(m.module) + "</span></div>" +
    (m.ok ? "" : '<ul class="check-detail">' + (m.checks || []).filter(c => c.ok === false)
      .map(c => "<li>" + esc(c.name) + ": " + esc(c.detail) + "</li>").join("") + "</ul>")
  ).join("") : '<p class="empty">Нет установленных модулей для проверки</p>';
  const failed = mods.filter(m => !m.ok).length;
  toast("Проверка: " + (mods.length - failed) + " OK, " + failed + " FAIL", failed ? "warn" : "ok");
}
async function showLogs() {
  const d = await api("/api/logs");
  $("log-path").textContent = d.file || "";
  $("logs").textContent = d.error ? d.error : (d.file ? d.lines.join("") : "логов нет");
}

/* ---- терминал --------------------------------------------------- */
const term = { sessions: [], active: -1, timer: null, history: [], hIndex: 0 };

function activeSession() { return term.sessions[term.active] || null; }

function renderTermTabs() {
  const box = $("term-tabs");
  const key = term.sessions.map(s => s.name + (s.dead ? "!" : "")).join(",") + "|" + term.active;
  if (box.dataset.key === key) return;
  box.dataset.key = key;
  box.innerHTML = term.sessions.map((s, i) =>
    '<button class="term-tab' + (i === term.active ? " active" : "") + (s.dead ? " dead" : "") +
    '" type="button" role="tab" aria-selected="' + (i === term.active) + '" data-tab="' + i + '">' +
    esc(s.name) + '<span class="x" data-close="' + i + '" role="button" title="Закрыть сессию">×</span></button>'
  ).join("") +
    (term.sessions.length < 2
      ? '<button class="term-tab-add" type="button" id="term-tab-add" aria-label="Новая сессия">+</button>'
      : "");
  box.querySelectorAll("[data-tab]").forEach(btn => btn.addEventListener("click", ev => {
    if (ev.target.dataset.close != null) return;
    switchTerm(Number(btn.dataset.tab));
  }));
  box.querySelectorAll("[data-close]").forEach(btn => btn.addEventListener("click", ev => {
    ev.stopPropagation();
    closeTermSession(Number(btn.dataset.close));
  }));
  const add = $("term-tab-add");
  if (add) add.addEventListener("click", () => termStart());
}

function termRender() {
  const session = activeSession();
  const out = $("term-output");
  out.textContent = session ? session.text : "";
  out.scrollTop = out.scrollHeight;
  $("term-title").textContent = session ? session.title : "shell";
  $("term-title").title = session ? session.cwd : "";
}

function switchTerm(index) {
  if (!term.sessions[index]) return;
  term.active = index;
  renderTermTabs();
  termRender();
  $("term-input").focus();
}

function termOpen() {
  const drawer = $("term-drawer");
  if (drawer.classList.contains("open")) { $("term-input").focus(); return; }
  if (state.status && state.status.allow_apply === false) {
    toast("Терминал доступен только с --allow-apply", "warn");
    return;
  }
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  $("term-scrim").classList.add("open");
  if (!term.sessions.length) {
    termStart();
  } else {
    termPoll();
    term.timer = setInterval(termPoll, 400);
    $("term-input").focus();
  }
}
function termHide() {
  $("term-drawer").classList.remove("open");
  $("term-drawer").setAttribute("aria-hidden", "true");
  $("term-scrim").classList.remove("open");
  clearInterval(term.timer); term.timer = null;
}
function termClean(text) {
  // CSI-последовательности, backspace-пары и прочие управляющие символы
  return text
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "")
    .replace(/.\x08/g, "")
    .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "");
}
async function termStart() {
  if (term.sessions.length >= 2) { toast("Открыто максимум 2 сессии", "warn"); return; }
  const d = await api("/api/terminal/start", {method: "POST",
    headers: {"Content-Type": "application/json"}, body: "{}"});
  if (d.error) { toast(d.error, "err"); return; }
  const parts = String(d.cwd || "").split("/").filter(Boolean);
  term.sessions.push({
    id: d.id, since: 0, text: "", dead: false,
    name: "shell " + (term.sessions.length + 1),
    title: "shell · " + (parts.pop() || d.cwd || ""), cwd: d.cwd || "",
  });
  term.active = term.sessions.length - 1;
  renderTermTabs();
  termRender();
  if (!term.timer) term.timer = setInterval(termPoll, 400);
  termPoll();
  $("term-input").focus();
}
async function closeTermSession(index) {
  const session = term.sessions[index];
  if (!session) return;
  await api("/api/terminal/close", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({id: session.id})});
  term.sessions.splice(index, 1);
  if (!term.sessions.length) {
    term.active = -1;
    clearInterval(term.timer); term.timer = null;
  } else if (term.active >= term.sessions.length) {
    term.active = term.sessions.length - 1;
  }
  renderTermTabs();
  termRender();
}
async function termPoll() {
  for (const session of term.sessions) {
    if (session.dead) continue;
    const d = await api("/api/terminal/output?id=" + encodeURIComponent(session.id) + "&since=" + session.since);
    if (d.error) { session.text += d.error + "\n"; session.dead = true; continue; }
    session.since = d.next;
    if (d.dropped) session.text += "… (старый вывод отброшен)\n";
    if (d.data) session.text += termClean(d.data);
    if (!d.alive) { session.dead = true; session.text += "\n[сессия завершена]\n"; }
    if (term.sessions[term.active] === session) termRender();
  }
  renderTermTabs();
}
async function termSend(data) {
  const session = activeSession();
  if (!session || session.dead) { toast("Терминал не запущен", "warn"); return; }
  const d = await api("/api/terminal/input", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({id: session.id, data})});
  if (d.error) toast(d.error, "err");
}
$("term-form").addEventListener("submit", ev => {
  ev.preventDefault();
  const value = $("term-input").value;
  $("term-input").value = "";
  if (value.trim()) { term.history.push(value); term.hIndex = term.history.length; }
  termSend(value + "\n");
});
$("term-input").addEventListener("keydown", ev => {
  if (ev.key === "ArrowUp") {
    if (term.hIndex > 0) { term.hIndex -= 1; $("term-input").value = term.history[term.hIndex] || ""; }
    ev.preventDefault();
  } else if (ev.key === "ArrowDown") {
    if (term.hIndex < term.history.length - 1) { term.hIndex += 1; $("term-input").value = term.history[term.hIndex] || ""; }
    else { term.hIndex = term.history.length; $("term-input").value = ""; }
    ev.preventDefault();
  } else if (ev.key === "Escape") {
    termHide();
  }
});
$("term-ctrl-c").addEventListener("click", () => termSend("\x03"));
$("term-close").addEventListener("click", termHide);
$("term-scrim").addEventListener("click", termHide);
$("terminal-toggle").addEventListener("click", termOpen);
$("terminal-toggle-mobile").addEventListener("click", termOpen);

/* ---- метрики ---------------------------------------------------- */
function barClass(value) { return value >= 92 ? "bad" : value >= 80 ? "warn" : ""; }
function gib(value) { return (value / 1073741824).toFixed(1) + " ГБ"; }
function uptimeText(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  return (days ? days + " д " : "") + (days || hours ? hours + " ч " : "") + mins + " мин";
}
async function loadMetrics() {
  const d = await api("/api/metrics");
  if (d.error) return;
  if (d.cpu != null) {
    $("m-cpu").textContent = d.cpu + "%";
    $("m-cpu-bar").style.width = Math.min(100, d.cpu) + "%";
    $("m-cpu-bar").className = barClass(d.cpu);
  }
  $("m-load").textContent = d.load && d.load.length
    ? "load " + d.load.map(v => v.toFixed(2)).join(" · ") : "load —";
  if (d.memory && d.memory.percent != null) {
    $("m-mem").textContent = d.memory.percent + "%";
    $("m-mem-bar").style.width = d.memory.percent + "%";
    $("m-mem-bar").className = barClass(d.memory.percent);
    $("m-mem-foot").textContent = gib((d.memory.total_kb - d.memory.available_kb) * 1024) +
      " из " + gib(d.memory.total_kb * 1024);
  }
  if (d.disk && d.disk.percent != null) {
    $("m-disk").textContent = d.disk.percent + "%";
    $("m-disk-bar").style.width = d.disk.percent + "%";
    $("m-disk-bar").className = barClass(d.disk.percent);
    $("m-disk-foot").textContent = "свободно " + gib(d.disk.free);
  }
  if (d.uptime != null) $("m-uptime").textContent = uptimeText(d.uptime);
}

/* ---- журнал действий -------------------------------------------- */
async function loadActions() {
  const d = await api("/api/actions");
  if (d.error) { toast(d.error, "err"); return; }
  const entries = d.entries || [];
  $("actions-empty").hidden = entries.length > 0;
  $("actions-path").textContent = d.path || "";
  $("actions").innerHTML = entries.map(e => {
    const ok = e.ok
      ? '<span class="badge ok"><span class="dot"></span>OK</span>'
      : '<span class="badge bad"><span class="dot"></span>FAIL</span>';
    return "<tr>" +
      '<td data-label="Время" class="mono dim">' + esc((e.ts || "").replace("T", " ")) + "</td>" +
      '<td data-label="Действие">' + esc(e.action || "") + "</td>" +
      '<td data-label="Объект">' + esc(e.target || "") + "</td>" +
      '<td data-label="Итог">' + ok + "</td>" +
      '<td data-label="Подробности" class="dim">' + esc(e.detail || "") + "</td></tr>";
  }).join("");
}

/* ---- клавиатура -------------------------------------------------- */
let gPending = false, gTimer = null;
document.addEventListener("keydown", ev => {
  const tag = (ev.target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select" || ev.target.isContentEditable) return;
  if (ev.key === "/") {
    ev.preventDefault();
    location.hash = "#modules";
    route();
    $("module-search").focus();
    return;
  }
  if (ev.key === "?") {
    toast("/ поиск · g o обзор · g m модули · g t терминал · g h проверка · g l логи · g j журнал", "");
    return;
  }
  if (ev.key === "g") {
    gPending = true;
    clearTimeout(gTimer);
    gTimer = setTimeout(() => { gPending = false; }, 1200);
    return;
  }
  if (!gPending) return;
  gPending = false;
  const map = {o: "overview", m: "modules", h: "health", l: "logs", j: "journal"};
  if (ev.key === "t") termOpen();
  else if (map[ev.key]) location.hash = "#" + map[ev.key];
});

/* ---- GUI-настройка ---------------------------------------------- */
const guiState = {machines: [], selected: null, status: null, net: null};
async function loadGui() {
  const [machines, status, net] = await Promise.all([
    api("/api/machines"), api("/api/status"), api("/api/network")]);
  if (machines.error) { $("gui-hint").textContent = machines.error; return; }
  guiState.machines = machines.machines || [];
  guiState.status = status.error ? null : status;
  guiState.net = net.error ? {overrides: {}} : net;
  drawGui();
  const selected = guiState.machines.find(m => m.id === guiState.selected);
  if (selected) renderGuiDetail(selected);
}
function drawGui() {
  const machines = guiState.machines;
  const w = 230, h = 96, gap = 18;
  const avail = ($("gui-wrap").clientWidth || 720) - gap;
  const cols = Math.max(1, Math.min(3, Math.floor(avail / (w + gap))));
  const width = cols * (w + gap) + gap;
  const rows = Math.max(1, Math.ceil(machines.length / cols));
  const height = rows * (h + gap) + gap;
  let body = "";
  machines.forEach((m, idx) => {
    const x = gap + (idx % cols) * (w + gap);
    const y = gap + Math.floor(idx / cols) * (h + gap);
    const selected = guiState.selected === m.id;
    body += `<g class="gui-machine${selected ? " selected" : ""}" data-id="${esc(m.id)}">` +
      `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/>` +
      `<circle cx="${x + 16}" cy="${y + 18}" r="3.5" fill="${m.kind === "local" ? "var(--accent)" : "var(--ok-dot)"}"/>` +
      `<text class="machine-name" x="${x + 26}" y="${y + 22}">${esc(m.name)}</text>` +
      `<text class="sub" x="${x + 16}" y="${y + 44}">${m.kind === "local" ? "эта машина" : "узел стенда"}</text>` +
      `<text class="mono-line" x="${x + 16}" y="${y + 62}">${esc(m.kind === "local" ? m.detail : m.user + "@" + m.host + ":" + m.port)}</text>` +
      `<text class="kind" x="${x + 16}" y="${y + 80}">${m.kind === "local" ? "localhost" : "ssh"}</text></g>`;
  });
  const svg = $("gui-graph");
  svg.setAttribute("width", width);
  svg.setAttribute("height", height);
  svg.innerHTML = body;
  $("gui-hint").textContent = machines.length + " машин(ы) на схеме";
  svg.querySelectorAll(".gui-machine").forEach(g =>
    g.addEventListener("click", () => selectGuiMachine(g.dataset.id)));
}
function selectGuiMachine(id) {
  guiState.selected = id;
  document.querySelectorAll(".gui-machine").forEach(g =>
    g.classList.toggle("selected", g.dataset.id === id));
  const machine = guiState.machines.find(m => m.id === id);
  if (machine) renderGuiDetail(machine);
}
const EXAM_TASKS = [
  {g: "Модуль 1 · Сетевая инфраструктура", items: [
    {t: "Имена устройств (FQDN)", a: "terminal", hint: "hostnamectl set-hostname hq-srv.au-team.irpo"},
    {t: "IPv4, подсети, шлюзы", a: "network"},
    {t: "ISP: адресация, маршруты, NAT", m: "nat"},
    {t: "ISP: DHCP для внешнего интерфейса", m: "dhcpd"},
    {t: "Учётные записи и sudo без пароля", m: "users"},
    {t: "VLAN 100/200/999 и маршрутизация", m: "vlan"},
    {t: "SSH: порт 2026, баннер, лимит попыток", m: "sshd"},
    {t: "GRE / IP-in-IP туннель", m: "gre"},
    {t: "OSPF на туннеле с паролем", m: "frr"},
    {t: "NAT на HQ-RTR и BR-RTR", m: "nat"},
    {t: "DHCP для HQ-CLI", m: "dhcpd"},
    {t: "DNS au-team.irpo (A/PTR)", m: "bind"},
    {t: "NTP и часовой пояс", m: "chrony"},
  ]},
  {g: "Модуль 2 · Сетевое администрирование", items: [
    {t: "Samba DC, домен, пользователи hq", m: "samba-dc"},
    {t: "RAID0 md0, ext4, /raid", m: "raid"},
    {t: "NFS-сервер /raid/nfs", m: "nfs-server"},
    {t: "NFS-клиент и автомонтирование", m: "nfs-client"},
    {t: "Ansible на BR-SRV", m: "ansible"},
    {t: "Docker-стек testapp + db", m: "docker"},
    {t: "Apache", m: "httpd"},
    {t: "MariaDB webdb", m: "mariadb"},
    {t: "PHP-FPM", m: "php-fpm"},
    {t: "Nginx reverse proxy и web-auth", m: "nginx"},
    {t: "Статические NAT-пробросы 8080/2026", m: "nat"},
    {t: "Яндекс Браузер на HQ-CLI", m: "yandex-browser"},
  ]},
  {g: "Модуль 3 · Эксплуатация объектов инфраструктуры", items: [
    {t: "Импорт пользователей в домен", m: "domain-users"},
    {t: "Центр сертификации и HTTPS", m: "ca"},
    {t: "Шифрованный туннель", m: "wireguard"},
    {t: "Межсетевой экран на маршрутизаторах", m: "firewalld"},
    {t: "Принт-сервер CUPS (pdf)", m: "cups"},
    {t: "Сбор логов и ротация", m: "rsyslog"},
    {t: "Мониторинг: Prometheus", m: "prometheus"},
    {t: "Агент мониторинга", m: "node-exporter"},
    {t: "Grafana", m: "grafana"},
    {t: "Fail2ban для SSH", m: "fail2ban"},
    {t: "Резервное копирование", m: "borg"},
  ]},
];

let guiTab = "config";
let guiNode = "global";

function renderGuiDetail(machine) {
  $("gui-empty").hidden = true;
  const box = $("gui-detail");
  box.hidden = false;
  const tabs = machine.kind === "local"
    ? [["config", "Конфигурация"], ["services", "Службы"], ["exam", "Задания КОД"], ["terminal", "Терминал"]]
    : [["config", "Конфигурация"]];
  box.innerHTML = `<div class="pt-tabs" role="tablist">
      ${tabs.map(([id, title]) => `<button class="pt-tab${guiTab === id ? " active" : ""}" type="button" role="tab"
        aria-selected="${guiTab === id}" data-tab="${id}">${title}</button>`).join("")}
    </div><div id="gui-tab-content"></div>`;
  box.querySelectorAll(".pt-tab").forEach(btn => btn.addEventListener("click", () => {
    guiTab = btn.dataset.tab;
    renderGuiDetail(machine);
  }));
  if (!tabs.some(([id]) => id === guiTab)) guiTab = "config";
  renderGuiTab(machine);
}
function renderGuiTab(machine) {
  const content = $("gui-tab-content");
  if (guiTab === "config") renderConfigTab(machine, content);
  else if (guiTab === "services") renderServicesTab(content);
  else if (guiTab === "exam") renderExamTab(content);
  else if (guiTab === "terminal") renderTerminalTab(content);
}
function renderConfigTab(machine, content) {
  if (machine.kind === "remote") {
    content.innerHTML = `<div class="pt-props">
      <div class="pt-group-title">${esc(machine.name)}</div>
      <div class="pt-row"><span>Адрес</span><span class="mono">${esc(machine.host + ":" + machine.port)}</span></div>
      <div class="pt-row"><span>Пользователь</span><span class="mono">${esc(machine.user)}</span></div>
      <div class="pt-row"><span>Вход</span><span>${esc(machine.detail)}</span></div>
      <div class="row"><button class="btn accent" type="button" id="pt-probe">Проверить SSH</button>
        <button class="btn" type="button" id="pt-copy">Скопировать адрес</button></div></div>`;
    $("pt-probe").addEventListener("click", () => runRemoteGui(machine, "probe"));
    $("pt-copy").addEventListener("click", () => runRemoteGui(machine, "copy"));
    return;
  }
  const d = guiState.status || {};
  const ifaces = d.interfaces || [];
  const overrides = (guiState.net && guiState.net.overrides) || {};
  if (guiNode !== "global" && guiNode !== "autoconfig" && !ifaces.some((_i, idx) => guiNode === "if:" + idx)) guiNode = "global";
  content.innerHTML = `<div class="pt-body">
    <div class="pt-tree" role="tree">
      <div class="pt-tree-head">ГЛОБАЛЬНО</div>
      <button type="button" data-node="global" class="${guiNode === "global" ? "active" : ""}">Настройки узла</button>
      <div class="pt-tree-head">АВТОМАТИЗАЦИЯ</div>
      <button type="button" data-node="autoconfig" class="${guiNode === "autoconfig" ? "active" : ""}">Автонастройка по КОД</button>
      <div class="pt-tree-head">ИНТЕРФЕЙСЫ</div>
      ${ifaces.map((iface, idx) => `<button type="button" data-node="if:${idx}"
        class="${guiNode === "if:" + idx ? "active" : ""}">${esc(iface.name)}</button>`).join("")}
    </div>
    <div class="pt-props" id="pt-props"></div>
  </div>`;
  content.querySelectorAll("[data-node]").forEach(btn => btn.addEventListener("click", () => {
    guiNode = btn.dataset.node;
    renderConfigTab(machine, content);
  }));
  const props = $("pt-props");
  if (guiNode === "autoconfig") {
    props.innerHTML = `<div class="pt-group-title">Автонастройка по КОД</div>
      <p class="sub">ULIM пройдёт по темам КОД 09.02.06 (модули 1–3) и соберёт сводный план изменений по всем модулям.
      Ничего не применится само: каждый шаг запускается отдельно и с подтверждением.</p>
      <div class="row"><button class="btn accent" type="button" id="pt-autoplan">Собрать сводный план</button>
        <button class="btn" type="button" id="pt-autolist">Открыть задания КОД</button></div>`;
    $("pt-autoplan").addEventListener("click", planAll);
    $("pt-autolist").addEventListener("click", () => { guiTab = "exam"; renderGuiDetail(machine); });
    return;
  }
  if (guiNode === "global") {
    props.innerHTML = `<div class="pt-group-title">${esc(d.host || machine.name)}</div>
      <div class="pt-row"><span>Операционная система</span><span>${esc(d.os || machine.detail || "")}</span></div>
      <div class="pt-row"><span>Шлюз по умолчанию</span><span class="mono">${esc((d.gateways || [])[0] || "нет")}</span></div>
      <div class="pt-row"><span>Конфликты топологии</span><span>${Number(d.conflicts || 0)}</span></div>
      <div class="pt-row"><span>Версия ULIM</span><span class="mono">${esc(d.version || "")}</span></div>
      <div class="pt-row"><span>Интерфейсов</span><span>${ifaces.length}</span></div>
      <div class="row"><button class="btn" type="button" id="pt-overview">Открыть обзор</button></div>`;
    $("pt-overview").addEventListener("click", () => { location.hash = "#overview"; });
    return;
  }
  const idx = Number(guiNode.split(":")[1]);
  const iface = ifaces[idx];
  const override = overrides[iface.name] || "";
  const stateClass = iface.state === "UP" ? "ok" : "dim";
  props.innerHTML = `<div class="pt-group-title">${esc(iface.name)}</div>
    <div class="pt-row"><span>Port Status</span><span class="badge ${stateClass}"><span class="dot"></span>${esc(iface.state || "unknown")}</span></div>
    <div class="pt-row"><span>Тип</span><span>${esc(iface.kind || "unknown")}</span></div>
    <div class="pt-row"><span>MAC Address</span><span class="mono">${esc(iface.mac || "—")}</span></div>
    <div class="pt-row"><span>MTU</span><span class="mono">${iface.mtu || "—"}</span></div>
    <div class="pt-row"><span>Speed</span><span class="mono">${esc(iface.speed || "—")}</span></div>
    <fieldset class="pt-fieldset"><legend>IP Configuration</legend>
      <div class="pt-row"><span>DHCP</span><b>${iface.dhcp ? "да" : "нет"}</b></div>
      <div class="pt-row"><span>IPv4 Address</span><span class="mono">${esc((iface.addresses || []).join(", ") || "нет")}</span></div>
      <label>Заданная сеть (override)
        <input id="pt-cidr" class="field mono" placeholder="192.168.100.1/24" value="${esc(override)}">
      </label>
      <div class="row"><button class="btn accent" type="button" id="pt-set">Задать</button>
        <button class="btn" type="button" id="pt-clear">Сбросить</button></div>
      <p class="sub">Запись в conf/network.json: модули строят план по этой сети; сам интерфейс в системе не меняется.</p>
    </fieldset>`;
  $("pt-set").addEventListener("click", () => guiSetNetwork(iface.name, $("pt-cidr").value.trim()));
  $("pt-clear").addEventListener("click", () => guiSetNetwork(iface.name, ""));
}
async function guiSetNetwork(iface, cidr) {
  if (!cidr && !iface) { toast("Выберите интерфейс", "warn"); return; }
  const d = await api("/api/network", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({iface, cidr})});
  toast(d.error || (cidr ? "Сохранено: " + iface + " = " + cidr : "Сброшено: " + iface), d.error ? "err" : "ok");
  loadNet(); loadGui(); load();
}
function renderServicesTab(content) {
  const d = guiState.status || {};
  const mods = d.modules || [];
  content.innerHTML = `<div class="pt-props">
    <label>Модуль<select id="gui-module" class="field">
      ${mods.map(m => `<option value="${esc(m.id)}">${esc(m.id)} · ${esc(m.state)}</option>`).join("")}
    </select></label>
    <label>Действие<select id="gui-svc-action" class="field">
      <option value="install">Установить</option>
      <option value="start">Запустить</option>
      <option value="reinstall">Переустановить</option>
      <option value="restart">Перезапустить службу</option>
    </select></label>
    <div class="row"><button class="btn accent" type="button" id="gui-svc-run">Выполнить</button></div>
  </div>`;
  $("gui-svc-run").addEventListener("click", () =>
    runModuleAction($("gui-module").value, $("gui-svc-action").value));
}
function renderExamTab(content) {
  content.innerHTML = `<div class="pt-props">
    <label>Модуль КОД<select id="gui-exam-group" class="field">
      ${EXAM_TASKS.map((group, gi) => `<option value="${gi}">${esc(group.g)}</option>`).join("")}
    </select></label>
    <label>Задание<select id="gui-task" class="field"></select></label>
    <div id="gui-task-panel"></div>
  </div>`;
  $("gui-exam-group").addEventListener("change", renderTaskSelects);
  $("gui-task").addEventListener("change", renderTaskPanel);
  renderTaskSelects();
}
function renderTerminalTab(content) {
  content.innerHTML = `<div class="pt-props">
    <p class="sub">Интерактивный shell на этом узле (вкладка «Терминал» в левом меню).</p>
    <div class="row"><button class="btn accent" type="button" id="pt-term">Открыть терминал</button></div>
    <p class="sub">Клавиши: <b>?</b> — подсказка по разделам, <b>/</b> — поиск по модулям, <b>Esc</b> — закрыть панель.</p>
  </div>`;
  $("pt-term").addEventListener("click", termOpen);
}
function renderTaskSelects() {
  const groupIndex = Number($("gui-exam-group").value) || 0;
  $("gui-task").innerHTML = EXAM_TASKS[groupIndex].items.map((item, ii) =>
    `<option value="${groupIndex}:${ii}">${esc(item.t)}</option>`).join("");
  renderTaskPanel();
}
function currentTask() {
  const parts = ($("gui-task").value || "0:0").split(":").map(Number);
  const group = EXAM_TASKS[parts[0]];
  return group ? group.items[parts[1]] : null;
}
function renderTaskPanel() {
  const item = currentTask();
  const box = $("gui-task-panel");
  if (!item) { box.innerHTML = ""; return; }
  if (item.a === "network") {
    const ifaces = (guiState.status && guiState.status.interfaces) || [];
    const overrides = (guiState.net && guiState.net.overrides) || {};
    box.innerHTML = `<div class="kv">Инструмент<b>заданная сеть</b></div>
      <label>Интерфейс<select id="gui-iface" class="field">
        ${ifaces.map(i => `<option value="${esc(i.name)}">${esc(i.name)} · ${esc(i.state)}` +
          (overrides[i.name] ? " · задано " + esc(overrides[i.name]) : "") + "</option>").join("")}
      </select></label>
      <label>Действие<select id="gui-iface-action" class="field">
        <option value="addr">Задать адрес</option><option value="clear">Сбросить заданную сеть</option>
      </select></label>
      <label id="gui-cidr-row">Адрес с маской<input id="gui-cidr" class="field mono" placeholder="192.168.100.1/24"></label>
      <div class="row"><button class="btn accent" type="button" id="gui-run">Выполнить</button></div>`;
    $("gui-iface-action").addEventListener("change", ev => {
      $("gui-cidr-row").hidden = ev.target.value !== "addr";
    });
    $("gui-run").addEventListener("click", runNetworkGui);
    return;
  }
  if (item.a === "terminal") {
    box.innerHTML = `<div class="kv">Инструмент<b class="mono">терминал</b></div>
      ${item.hint ? `<p class="sub mono">${esc(item.hint)}</p>` : ""}
      <div class="row"><button class="btn accent" type="button" id="gui-run">Открыть терминал</button></div>`;
    $("gui-run").addEventListener("click", termOpen);
    return;
  }
  const mod = item.m;
  box.innerHTML = `<div class="kv">Модуль ULIM<b class="mono">${esc(mod)}</b></div>
    <label>Действие<select id="gui-module-action" class="field">
      <option value="install">Установить</option>
      <option value="start">Запустить</option>
      <option value="reinstall">Переустановить</option>
      <option value="restart">Перезапустить службу</option>
    </select></label>
    <div class="row"><button class="btn accent" type="button" id="gui-run">Выполнить</button></div>`;
  $("gui-run").addEventListener("click", () =>
    runModuleAction(mod, $("gui-module-action").value));
}
async function runModuleAction(id, action) {
  if (action === "install" || action === "reinstall") {
    const mod = ((guiState.status || {}).modules || []).find(m => m.id === id);
    if (action === "install" && mod && mod.installed) {
      toast("Уже установлен; для повторной настройки выберите «Переустановить»", "warn");
      return;
    }
    if (action === "reinstall" && !confirm("Переустановить " + id + "? Конфигурация будет применена заново.")) return;
    await apply(id);
    loadGui();
    return;
  }
  await svc(id, action === "start" ? "start" : "restart");
  loadGui();
}
async function runNetworkGui() {
  const iface = $("gui-iface").value;
  const action = $("gui-iface-action").value;
  const cidr = action === "clear" ? "" : $("gui-cidr").value.trim();
  if (action === "addr" && !cidr) { toast("Введите адрес с маской", "warn"); return; }
  await guiSetNetwork(iface, cidr);
}
async function runRemoteGui(machine, kind) {
  if (kind === "copy") {
    try { await navigator.clipboard.writeText(machine.host + ":" + machine.port); toast("Адрес скопирован", "ok"); }
    catch (e) { toast("Браузер не дал доступ к буферу", "err"); }
    return;
  }
  toast("Проверяю SSH " + machine.name + "…", "");
  const d = await api("/api/machine/probe?name=" + encodeURIComponent(machine.id), null, 30000);
  toast(d.error || ("SSH " + machine.name + ": " + (d.ok ? "OK" : "FAIL") + " · " + (d.detail || "")),
    d.error || !d.ok ? "err" : "ok");
}
$("gui-refresh").addEventListener("click", loadGui);

/* ---- запуск ----------------------------------------------------- */
$("net-set").addEventListener("click", setNet);
$("net-clear").addEventListener("click", clearNet);
$("health-run").addEventListener("click", checkHealth);
$("logs-show").addEventListener("click", showLogs);
$("actions-refresh").addEventListener("click", loadActions);
$("refresh").addEventListener("click", () => { load(true); loadNet(); loadTopology(); loadMetrics(); });
route();
load();
loadNet();
loadMetrics();
setInterval(() => load(), 15000);
setInterval(loadMetrics, 5000);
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
    stored = ""
    try:
        st = os.lstat(str(PASSWORD_FILE))
    except OSError:
        st = None
    if st is not None and stat.S_ISREG(st.st_mode):
        # Не читаем через symlink и не оставляем файл с широкими правами.
        if st.st_mode & 0o077:
            try:
                os.chmod(str(PASSWORD_FILE), 0o600)
            except OSError:
                pass
        try:
            fd = os.open(str(PASSWORD_FILE), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                stored = handle.read().strip()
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
    from core import __version__
    from core.context import load_context
    from core.system import is_root

    snapshot, topology, modules, _view = load_context()
    module_rows = []
    for module in modules.all():
        state = module.status()
        module_rows.append({
            "id": module.id,
            "title": module.title,
            "service": module.service or "",
            "state": state.service,
            "installed": state.installed,
            "version": state.version,
            "config_state": state.config_state,
        })
    return {
        "version": __version__,
        "root": is_root(),
        "host": snapshot.system.hostname,
        "os": snapshot.system.label,
        "gateways": snapshot.gateways(),
        "conflicts": len(topology.conflicts),
        "interfaces": [
            {
                "name": iface.name,
                "kind": iface.kind,
                "state": iface.state,
                "mac": iface.mac,
                "mtu": iface.mtu,
                "speed": iface.speed,
                "dhcp": iface.dhcp,
                "addresses": [a.cidr for a in iface.ipv4() if a.scope == "global"],
            }
            for iface in sorted(snapshot.interfaces.values(), key=lambda item: item.name)
        ],
        "modules": module_rows,
    }


def topology_payload() -> dict:
    """Модель топологии: объекты и конфликты."""
    from core.context import load_context

    _snapshot, topology, _modules, _view = load_context()
    return {
        "nodes": len(topology.nodes),
        "node_list": [
            {"id": n.id, "kind": n.kind, "label": n.label,
             "confidence": n.confidence, "edges": list(n.edges)}
            for n in topology.node_list()
        ],
        "conflicts": [
            {"severity": getattr(c, "severity", "?"), "message": c.message}
            for c in topology.conflicts
        ],
    }


def _cpu_percent(interval: float = 0.15) -> float | None:
    """Загрузка CPU из /proc/stat (два замера подряд)."""
    def sample():
        try:
            fields = Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:]
            values = [int(v) for v in fields]
        except (OSError, ValueError, IndexError):
            return None
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return sum(values), idle

    first = sample()
    if not first:
        return None
    time.sleep(interval)
    second = sample()
    if not second:
        return None
    total = second[0] - first[0]
    idle = second[1] - first[1]
    if total <= 0:
        return None
    return round(100 * (total - idle) / total, 1)


def metrics_payload() -> dict:
    """Метрики узла из /proc и statvfs, без внешних команд."""
    payload: dict = {"cpu": _cpu_percent()}
    try:
        payload["load"] = [float(x) for x in Path("/proc/loadavg").read_text().split()[:3]]
    except (OSError, ValueError):
        payload["load"] = []
    try:
        meminfo = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            meminfo[key] = int(rest.split()[0])
        total = meminfo.get("MemTotal", 0)
        available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        payload["memory"] = {
            "total_kb": total, "available_kb": available,
            "percent": round(100 * (total - available) / total, 1) if total else None,
        }
    except (OSError, ValueError, IndexError):
        payload["memory"] = {}
    try:
        stats = os.statvfs("/")
        total = stats.f_blocks * stats.f_frsize
        free = stats.f_bavail * stats.f_frsize
        payload["disk"] = {
            "total": total, "free": free,
            "percent": round(100 * (total - free) / total, 1) if total else None,
        }
    except OSError:
        payload["disk"] = {}
    try:
        payload["uptime"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        payload["uptime"] = None
    return payload


# Журнал действий из веба: JSON Lines в XDG-каталоге состояния.
ACTION_LOG = (Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
              / "ulim" / "web-actions.jsonl")
ACTION_LOCK = threading.Lock()


def log_action(action: str, target: str, ok: bool, detail: str = "") -> None:
    """Записать действие из веба в журнал (без секретов и ввода терминала)."""
    entry = {"ts": datetime.now().isoformat(timespec="seconds"), "action": action,
             "target": target[:100], "ok": bool(ok), "detail": detail[:300]}
    try:
        with ACTION_LOCK:
            ACTION_LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(str(ACTION_LOG.parent), 0o700)
            except OSError:
                pass
            flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NOFOLLOW", 0))
            fd = os.open(str(ACTION_LOG), flags, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
    except OSError:
        pass  # журнал вспомогательный: ошибка записи не ломает действие


def actions_payload(limit: int = 50) -> dict:
    """Последние действия из веба, новые сверху."""
    entries = []
    try:
        with ACTION_LOCK:
            # Читаем только хвост файла, чтобы журнал не разрастался в память.
            raw = b""
            try:
                with ACTION_LOG.open("rb") as handle:
                    handle.seek(0, os.SEEK_END)
                    size = handle.tell()
                    handle.seek(max(0, size - 256 * 1024))
                    raw = handle.read()
            except OSError:
                raw = b""
        lines = raw.decode("utf-8", "replace").splitlines()
        for line in lines[-max(1, min(limit, 200)):]:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                entries.append(item)
    except OSError:
        pass
    entries.reverse()
    return {"path": str(ACTION_LOG), "entries": entries}


def machines_payload() -> dict:
    """Машины для схемы GUI-настройки: этот узел и узлы стенда из инвентаря."""
    from core.cli import DEFAULT_INVENTORY
    from core.inventory import load_inventory
    from core.system import detect_system

    system = detect_system()
    machines = [{
        "id": "local", "name": system.hostname, "kind": "local",
        "host": "127.0.0.1", "user": "", "port": 0, "detail": system.label,
    }]
    for node in load_inventory(DEFAULT_INVENTORY):
        machines.append({
            "id": node.name, "name": node.name, "kind": "remote",
            "host": node.host, "user": node.user, "port": node.port,
            "detail": "ключ" if node.key else ("пароль" if node.password else "без входа"),
        })
    return {"machines": machines}


def machine_probe(name: str) -> dict:
    """Доступность узла стенда по SSH (только чтение, ничего не меняет)."""
    from core.cli import DEFAULT_INVENTORY
    from core.inventory import load_inventory
    from core.remote import RemoteHost

    node = next((item for item in load_inventory(DEFAULT_INVENTORY) if item.name == name), None)
    if node is None:
        return {"error": f"узел {name!r} не найден в инвентаре"}
    ok, detail = RemoteHost(node).probe()
    log_action("probe", name, ok, detail)
    return {"ok": ok, "detail": detail}


def _plan_dict(changeset) -> dict:
    """Один ChangeSet в JSON для панели (заметки, diff, команды, службы)."""
    plan = changeset.plan
    return {
        "module": changeset.module_id,
        "title": plan.title,
        "notes": list(plan.notes),
        "warnings": list(plan.warnings),
        "conflicts": [
            {"severity": getattr(c, "severity", "?"), "message": c.message}
            for c in plan.conflicts
        ],
        "files": [
            {"path": change.path, "diff": change.diff()[:6000]}
            for change in changeset.files
        ],
        "commands": [command.description for command in changeset.commands],
        "services": list(plan.service_actions),
    }


def plan_payload(module_id: str) -> dict:
    """План модуля: заметки, файлы (с diff), команды, службы."""
    from core.configuration_engine import ConfigurationEngine
    from core.context import load_context

    _snapshot, _topology, modules, view = load_context()
    if modules.get(module_id) is None:
        return {"error": f"модуль {module_id!r} не найден"}
    changesets = ConfigurationEngine(modules, view).build([module_id])
    return {"plans": [_plan_dict(cs) for cs in changesets]}


def plan_all_payload() -> dict:
    """Сводный план по всем модулям (только просмотр, ничего не меняет)."""
    from core.configuration_engine import ConfigurationEngine
    from core.context import load_context

    _snapshot, _topology, modules, view = load_context()
    ids = [module.id for module in modules.all()]
    changesets = ConfigurationEngine(modules, view).build(ids)
    return {"plans": [_plan_dict(cs) for cs in changesets]}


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
    log_action("network", iface, True, cidr or "сброшено")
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
    """start/stop/restart службы модуля (требует root)."""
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
    detail = (out.stdout + out.stderr).strip()[:300]
    log_action("service:" + action, module_id, out.returncode == 0, detail)
    return {"ok": out.returncode == 0, "unit": unit, "detail": detail}


def apply_module(module_id: str) -> dict:
    """Применить модуль (требует root)."""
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
        engine = DeploymentEngine(BackupManager(), ValidationEngine(), StateStore().load(),
                                  dry_run=False)
        result = engine.apply(changesets, confirm=lambda _text: True)
    log_action("apply", module_id, result.ok,
               ("откат; " if result.rolled_back else "") + "; ".join(result.messages)[:300])
    return {"ok": result.ok, "rolled_back": result.rolled_back,
            "messages": list(result.messages)}


# --- терминал (только при --allow-apply) ------------------------------
# Интерактивный shell в псевдотерминале. Вывод копится в кольцевом буфере,
# читается по смещению в байтах (клиент опрашивает раз в ~0.4 с).
TERMINAL_LOCK = threading.Lock()
TERMINALS: dict[str, "TerminalSession"] = {}
TERMINAL_MAX = 2
TERMINAL_BUFFER = 256 * 1024
TERMINAL_IDLE = 30 * 60  # секунд без обращений до закрытия
TERMINAL_INPUT_MAX = 2048
TERMINAL_SHELL = "/bin/bash"


class TerminalSession:
    """Shell в PTY: запись в master, накопление вывода в буфере."""

    def __init__(self, cwd: str | None = None) -> None:
        self.id = secrets.token_hex(8)
        self.cwd = cwd or os.getcwd()
        self.created = time.time()
        self.used = self.created
        self.lock = threading.Lock()
        self.buffer = bytearray()
        self.total = 0
        self.eof = False
        self._closed = False
        self.master, slave = pty.openpty()
        env = dict(os.environ)
        # Не отдаём интерактивному shell секреты самого веб-процесса.
        for secret_name in ("ULIM_WEB_PASSWORD", "SSHPASS", "ULIM_PROXMOX_TOKEN_SECRET"):
            env.pop(secret_name, None)
        env.update({"TERM": "dumb", "PS1": "\\w $ ", "PROMPT_COMMAND": ""})
        self.proc = subprocess.Popen(
            [TERMINAL_SHELL, "--noprofile", "--norc", "--noediting", "-i"],
            stdin=slave, stdout=slave, stderr=slave,
            cwd=self.cwd, env=env, close_fds=True, start_new_session=True,
        )
        os.close(slave)
        self.reader = threading.Thread(target=self._read_loop, daemon=True,
                                       name=f"ulim-term-{self.id}")
        self.reader.start()

    def _read_loop(self) -> None:
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                break
            if not data:
                break
            with self.lock:
                self.buffer += data
                self.total += len(data)
                if len(self.buffer) > TERMINAL_BUFFER:
                    del self.buffer[:len(self.buffer) - TERMINAL_BUFFER]
        with self.lock:
            self.eof = True

    def write(self, data: str) -> None:
        self.used = time.time()
        if self._closed:
            return
        try:
            os.write(self.master, data.encode("utf-8"))
        except OSError:
            pass

    def read(self, since: int) -> dict:
        """Вывод с байтового смещения since; next — новое смещение."""
        self.used = time.time()
        with self.lock:
            base = self.total - len(self.buffer)
            start = max(base, max(0, since))
            dropped = max(0, base - since)
            chunk = bytes(self.buffer[start - base:])
            return {
                "data": chunk.decode("utf-8", "replace"),
                "next": self.total,
                "dropped": dropped,
                "alive": not self.eof and self.proc.poll() is None,
            }

    def close(self) -> None:
        if getattr(self, "_closed", False):
            return
        self._closed = True
        pid = self.proc.pid
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                self.proc.terminate()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=1.0)
        except Exception:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    self.proc.kill()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=1.0)
            except Exception:
                pass
        try:
            os.close(self.master)
        except OSError:
            pass


def _terminals_prune() -> None:
    """Закрыть завершённые и просроченные сессии (вызывается под TERMINAL_LOCK)."""
    now = time.time()
    for sid, term in list(TERMINALS.items()):
        if term.eof or term.proc.poll() is not None or now - term.used > TERMINAL_IDLE:
            term.close()
            del TERMINALS[sid]


def terminal_start() -> dict:
    with TERMINAL_LOCK:
        _terminals_prune()
        if len(TERMINALS) >= TERMINAL_MAX:
            return {"error": f"уже открыто сессий: {len(TERMINALS)}; закройте старую"}
        term = TerminalSession()
        TERMINALS[term.id] = term
    return {"id": term.id, "cwd": term.cwd}


def _terminal_get(sid: str) -> "TerminalSession | None":
    with TERMINAL_LOCK:
        return TERMINALS.get(sid)


def terminal_input(sid: str, data: str) -> dict:
    if len(data) > TERMINAL_INPUT_MAX:
        return {"error": "слишком длинный ввод"}
    term = _terminal_get(sid)
    if term is None:
        return {"error": "сессия не найдена"}
    term.write(data)
    return {"ok": True}


def terminal_output(sid: str, since: int) -> dict:
    term = _terminal_get(sid)
    if term is None:
        return {"error": "сессия не найдена"}
    return term.read(since)


def terminal_close(sid: str) -> dict:
    with TERMINAL_LOCK:
        term = TERMINALS.pop(sid, None)
    if term is not None:
        term.close()
    return {"ok": True}


def _terminals_shutdown() -> None:
    with TERMINAL_LOCK:
        for term in TERMINALS.values():
            term.close()
        TERMINALS.clear()


atexit.register(_terminals_shutdown)


class Handler(BaseHTTPRequestHandler):
    server_version = "ULIM-Web"
    password: str = ""
    allow_apply: bool = False
    # None — ограничение Host не задано (сервер слушает сеть);
    # иначе разрешены только перечисленные имена (защита от DNS rebinding).
    allowed_hosts: set[str] | None = None
    timeout = 30

    # -- служебное ----------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:  # тише в консоли
        if os.environ.get("ULIM_WEB_DEBUG"):
            super().log_message(fmt, *args)

    def _host_ok(self) -> bool:
        allowed = getattr(self, "allowed_hosts", None)
        if allowed is None:
            return True
        host = self.headers.get("Host", "").strip()
        if not host:
            return False
        try:
            parsed = urlparse("http://" + host)
        except ValueError:
            return False
        if (parsed.username or parsed.password or parsed.path not in ("", "/")
                or parsed.params or parsed.query or parsed.fragment):
            return False
        name = (parsed.hostname or "").rstrip(".").lower()
        return name in allowed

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

    def _auth_state(self) -> str:
        """ok | bad | blocked: неудачные входы считаются по IP."""
        ip = str(self.client_address[0]) if self.client_address else "?"
        now = time.time()
        if not self.headers.get("Authorization"):
            # без заголовка это не попытка подбора: не копим неудачи
            return "bad"
        with AUTH_LOCK:
            fails = [t for t in AUTH_FAILURES.get(ip, []) if now - t < AUTH_WINDOW]
            if fails:
                AUTH_FAILURES[ip] = fails
            else:
                AUTH_FAILURES.pop(ip, None)
            if len(fails) >= AUTH_MAX_FAILS and now - fails[-1] < AUTH_BLOCK:
                return "blocked"
        if self._auth_ok():
            with AUTH_LOCK:
                AUTH_FAILURES.pop(ip, None)
            return "ok"
        with AUTH_LOCK:
            AUTH_FAILURES.setdefault(ip, []).append(now)
            if len(AUTH_FAILURES) > 1000:  # не растим память от множества IP
                stale = [k for k, v in AUTH_FAILURES.items()
                         if not v or now - v[-1] > AUTH_WINDOW]
                for key in stale[:500]:
                    AUTH_FAILURES.pop(key, None)
        return "bad"

    def _check_auth(self) -> bool:
        """True, если запрос можно обрабатывать; иначе ответ уже отправлен."""
        if not self._host_ok():
            self._json({"error": "недопустимый заголовок Host"}, 403)
            return False
        auth_state = self._auth_state()
        if auth_state == "ok":
            return True
        if auth_state == "blocked":
            self._json({"error": "слишком много неудачных попыток входа; подождите 30 секунд"}, 429)
        else:
            self._unauthorized()
        return False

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

    def _send(self, code: int, body: str, ctype: str = "application/json; charset=utf-8",
              nonce: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if ctype.startswith("text/html"):
            # Вся панель — один самодостаточный документ: внешние ресурсы
            # запрещены, скрипты только с nonce, запросы к API — к этому же
            # источнику.
            script_rules = f"'nonce-{nonce}'" if nonce else "'none'"
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                f"script-src {script_rules}; connect-src 'self'; "
                "img-src 'self' data:; base-uri 'none'; form-action 'none'; "
                "frame-ancestors 'none'",
            )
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
        if not self._check_auth():
            return
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(16)
            return self._send(200, HTML.replace("__CSP_NONCE__", nonce),
                              "text/html; charset=utf-8", nonce=nonce)
        if path == "/api/status":
            return self._safe(lambda: {**status_payload(), "allow_apply": self.allow_apply})
        if path == "/api/topology":
            return self._safe(topology_payload)
        if path == "/api/network":
            return self._safe(network_payload)
        if path == "/api/logs":
            return self._safe(logs_payload)
        if path == "/api/health":
            return self._heavy(health_payload)
        if path == "/api/metrics":
            return self._safe(metrics_payload)
        if path == "/api/actions":
            return self._safe(actions_payload)
        if path == "/api/machines":
            return self._safe(machines_payload)
        if path == "/api/machine/probe":
            query = parse_qs(urlparse(self.path).query)
            name = (query.get("name") or [""])[0]
            return self._safe(lambda: machine_probe(name), error_code=400)
        if path == "/api/plan-all":
            return self._heavy(plan_all_payload)
        if path == "/api/terminal/output":
            if not self.allow_apply:
                return self._json({"error": "терминал из веба запрещён: запустите с --allow-apply"}, 403)
            query = parse_qs(urlparse(self.path).query)
            sid = (query.get("id") or [""])[0]
            try:
                since = max(0, int((query.get("since") or ["0"])[0]))
            except ValueError:
                since = 0
            return self._safe(lambda: terminal_output(sid, since))
        if path.startswith("/api/plan/"):
            module_id = unquote(path.rsplit("/", 1)[-1])
            return self._safe(lambda: plan_payload(module_id))
        return self._json({"error": "not found"}, 404)

    def _safe(self, builder, error_code: int = 404) -> None:
        """Ошибка обнаружения не роняет сервер, а уходит в JSON."""
        try:
            payload = builder()
        except Exception:
            log.exception("ошибка обработки запроса %s", self.path)
            return self._json({"error": "внутренняя ошибка сервера"}, 500)
        if isinstance(payload, dict) and payload.get("error"):
            return self._json(payload, error_code)
        return self._json(payload, 200)

    def _heavy(self, builder) -> None:
        """Тяжёлая операция: не больше одной одновременно (иначе 429)."""
        if not HEAVY_LOCK.acquire(blocking=False):
            return self._json({"error": "операция уже выполняется, подождите"}, 429)
        try:
            payload = builder()
        except Exception:
            log.exception("ошибка тяжёлой операции %s", self.path)
            return self._json({"error": "внутренняя ошибка сервера"}, 500)
        finally:
            HEAVY_LOCK.release()
        return self._json(payload, 200)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_auth():
            return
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
            if not self._csrf_ok():
                return self._csrf_error()
        elif path.startswith("/api/service/"):
            if not self._csrf_ok():
                return self._csrf_error()
        elif path.startswith("/api/terminal/"):
            if not self.allow_apply:
                return self._json({"error": "терминал из веба запрещён: запустите с --allow-apply"}, 403)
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
            return self._safe(lambda: apply_module(module_id), error_code=403)
        if path.startswith("/api/service/"):
            rest = path[len("/api/service/"):]
            parts = rest.split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                return self._json({"error": "формат: /api/service/<модуль>/<действие>"}, 400)
            module_id, action = unquote(parts[0]), unquote(parts[1])
            return self._safe(lambda: service_action(module_id, action), error_code=403)
        if path == "/api/terminal/start":
            return self._safe(terminal_start)
        if path == "/api/terminal/input":
            return self._safe(lambda: terminal_input(str(body.get("id") or ""),
                                                     str(body.get("data") or "")))
        if path == "/api/terminal/close":
            return self._safe(lambda: terminal_close(str(body.get("id") or "")))
        return self._json({"error": "not found"}, 404)


def _allowed_hosts_for(host: str) -> set[str] | None:
    """Для loopback-сервера разрешаем только локальные имена (анти-rebinding)."""
    value = (host or "").strip().lower()
    if value in ("127.0.0.1", "localhost", "::1") or value.startswith("127."):
        allowed = {"127.0.0.1", "localhost", "::1"}
        for name in (socket.gethostname(), socket.getfqdn()):
            if name:
                allowed.add(name.strip().rstrip(".").lower())
        return allowed
    return None


def start_background(host: str = "127.0.0.1", port: int = 9090, *,
                     allow_apply: bool = False, password: str = "") -> ThreadingHTTPServer:
    """Запустить веб-интерфейс в фоновом потоке (для TUI).

    Возвращает сервер: его можно остановить через shutdown()/server_close().
    """
    Handler.password = load_password(password)
    Handler.allow_apply = allow_apply
    Handler.allowed_hosts = _allowed_hosts_for(host)
    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True,
                              name="ulim-web")
    thread.start()
    return server


def make_tls_context(cert: str, key: str) -> ssl.SSLContext:
    """SSL-контекст сервера из PEM-сертификата и ключа."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def serve(host: str = "127.0.0.1", port: int = 9090, *,
          allow_apply: bool = False, password: str = "",
          tls_cert: str = "", tls_key: str = "") -> int:
    """Запустить веб-интерфейс. Возвращает код выхода."""
    Handler.password = load_password(password)
    Handler.allow_apply = allow_apply
    Handler.allowed_hosts = _allowed_hosts_for(host)
    server = ThreadingHTTPServer((host, port), Handler)
    scheme = "http"
    if tls_cert or tls_key:
        if not (tls_cert and tls_key):
            print("нужны оба файла: --tls-cert и --tls-key")
            server.server_close()
            return 2
        try:
            server.socket = make_tls_context(tls_cert, tls_key).wrap_socket(
                server.socket, server_side=True)
        except (OSError, ssl.SSLError) as exc:
            print(f"не удалось включить HTTPS: {exc}")
            server.server_close()
            return 2
        scheme = "https"
    print(f"ULIM web: {scheme}://{host}:{port}/  (пользователь {USER})")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("ВНИМАНИЕ: сервер доступен из сети; применение модулей доступно "
              "при запуске от root, терминал — только с --allow-apply осознанно")
        if scheme == "http":
            print("ВНИМАНИЕ: пароль и данные идут открытым текстом; для сети используйте --tls-cert/--tls-key")
    if allow_apply:
        print("Терминал из веба разрешён (--allow-apply): shell от имени пользователя ULIM")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nостановлено")
    finally:
        server.server_close()
    return 0
