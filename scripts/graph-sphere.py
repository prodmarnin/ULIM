#!/usr/bin/env python3
"""Собрать автономный 3D-глобус графа Graphify для ULIM.

Читает graphify-out/graph.json, раскладывает узлы по сфере (кластеры сообществ
на сферических шапках) и пишет один HTML без внешних зависимостей:
    graphify-out/graph-sphere.html

Запуск:
    python3 scripts/graph-sphere.py [graph.json] [out.html]
"""
from __future__ import annotations

import json
import math
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GRAPH = ROOT / "graphify-out" / "graph.json"
DEFAULT_OUT = ROOT / "graphify-out" / "graph-sphere.html"
GOLDEN = math.pi * (3.0 - math.sqrt(5.0))


def norm(v):
    x, y, z = v
    length = math.sqrt(x * x + y * y + z * z) or 1.0
    return (x / length, y / length, z / length)


def cross(a, b):
    return (a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0])


def fib_sphere(n):
    pts = []
    for i in range(n):
        y = 1.0 - 2.0 * (i + 0.5) / n
        r = math.sqrt(max(0.0, 1.0 - y * y))
        th = i * GOLDEN
        pts.append((math.cos(th) * r, y, math.sin(th) * r))
    return pts


def layout_on_sphere(groups, community_count):
    """Разложить узлы по сферическим шапкам сообществ."""
    centers = fib_sphere(max(1, community_count))
    rng = random.Random(103)
    rng.shuffle(centers)
    positions = {}
    for cid, ids in sorted(groups.items()):
        center = centers[cid % len(centers)]
        u = norm(cross(center, (0.0, 1.0, 0.0))) if abs(center[1]) < 0.96 else (1.0, 0.0, 0.0)
        v = cross(center, u)
        n = len(ids)
        cap = min(0.54, 0.085 + 0.042 * math.sqrt(n))
        for j, node_id in enumerate(ids):
            if n == 1:
                rho = 0.0
            else:
                rho = cap * math.sqrt((j + 0.35) / n)
            phi = j * GOLDEN + cid * 1.618
            px = center[0] * math.cos(rho) + (u[0] * math.cos(phi) + v[0] * math.sin(phi)) * math.sin(rho)
            py = center[1] * math.cos(rho) + (u[1] * math.cos(phi) + v[1] * math.sin(phi)) * math.sin(rho)
            pz = center[2] * math.cos(rho) + (u[2] * math.cos(phi) + v[2] * math.sin(phi)) * math.sin(rho)
            positions[node_id] = norm((px, py, pz))
    return positions


def build_payload(graph_path: Path, labels_path: Path):
    raw = json.loads(graph_path.read_text(encoding="utf-8"))
    labels = {}
    if labels_path.exists():
        try:
            labels = json.loads(labels_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            labels = {}

    raw_nodes = raw.get("nodes", [])
    raw_links = raw.get("links", raw.get("edges", []))
    # graphify пишет links; поддержим и edges
    id_to_idx = {}
    degrees = Counter()
    parsed_links = []
    for e in raw_links:
        s = e.get("source")
        t = e.get("target")
        if isinstance(s, dict):
            s = s.get("id")
        if isinstance(t, dict):
            t = t.get("id")
        if s is None or t is None:
            continue
        parsed_links.append((s, t, e.get("relation", "related")))
        degrees[s] += 1
        degrees[t] += 1

    comm_ids = sorted({int(n.get("community", 0)) for n in raw_nodes})
    comm_index = {cid: i for i, cid in enumerate(comm_ids)}
    comm_labels = []
    for cid in comm_ids:
        comm_labels.append(labels.get(str(cid)) or next(
            (n.get("community_name") for n in raw_nodes if int(n.get("community", 0)) == cid), None
        ) or f"Сообщество {cid}")
    comm_count = len(comm_labels)

    groups = defaultdict(list)
    for n in raw_nodes:
        cidx = comm_index.get(int(n.get("community", 0)), 0)
        groups[cidx].append(n)

    # внутри сообщества сначала хабы, потом остальные — детерминированно
    for cidx, lst in groups.items():
        lst.sort(key=lambda n: (-degrees.get(n["id"], 0), n.get("label", ""), n["id"]))
    positions = layout_on_sphere({c: [n["id"] for n in lst] for c, lst in groups.items()}, comm_count)

    types = ["code", "document", "rationale", "concept", "image", "paper"]
    type_index = {t: i for i, t in enumerate(types)}
    rel_counter = Counter(rel for _, _, rel in parsed_links)
    relations = [r for r, _ in rel_counter.most_common()]
    rel_index = {r: i for i, r in enumerate(relations)}

    nodes_out = []
    for n in raw_nodes:
        nid = n["id"]
        x, y, z = positions.get(nid, (0.0, 0.0, 1.0))
        rationale = " ".join(str(n.get("rationale") or "").split())[:600]
        item = {
            "id": nid,
            "l": n.get("label") or nid,
            "c": comm_index.get(int(n.get("community", 0)), 0),
            "f": type_index.get(n.get("file_type", "code"), 0),
            "s": n.get("source_file") or "",
            "o": n.get("source_location") or "",
            "d": degrees.get(nid, 0),
            "x": round(x, 4), "y": round(y, 4), "z": round(z, 4),
        }
        if rationale:
            item["r"] = rationale
        id_to_idx[nid] = len(nodes_out)
        nodes_out.append(item)

    links_out = []
    dropped = 0
    for s, t, rel in parsed_links:
        a = id_to_idx.get(s)
        b = id_to_idx.get(t)
        if a is None or b is None or a == b:
            dropped += 1
            continue
        links_out.append([a, b, rel_index.get(rel, 0)])

    hubs = sorted(range(len(nodes_out)), key=lambda i: (-nodes_out[i]["d"], nodes_out[i]["l"]))[:14]

    payload = {
        "meta": {
            "commit": raw.get("built_at_commit") or "",
            "count": len(nodes_out),
            "links": len(links_out),
            "communities": comm_count,
        },
        "communities": comm_labels,
        "types": types[:max(type_index.values(), default=0) + 1],
        "relations": relations,
        "hubs": hubs,
        "nodes": nodes_out,
        "links": links_out,
    }
    return payload, dropped


HTML_TEMPLATE = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>ULIM · Граф-сфера</title>
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<style>
:root {
  --ink: #f5f5f7;
  --muted: #a1a1a6;
  --faint: #8e8e93;
  --glass: rgba(20, 22, 30, .86);
  --glass-strong: rgba(22, 24, 33, .94);
  --line: rgba(255, 255, 255, .10);
  --line-strong: rgba(255, 255, 255, .16);
  --accent: #4da3ff;
  --accent-fill: #0a6ed1;
  --fill: rgba(118, 118, 128, .22);
  --fill-hover: rgba(118, 118, 128, .32);
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Inter", "Segoe UI", "Noto Sans", sans-serif;
  --mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}
*, *::before, *::after { box-sizing: border-box; min-width: 0; }
[hidden] { display: none !important; }
html, body { margin: 0; inline-size: 100%; block-size: 100%; overflow: hidden; }
body {
  background:
    radial-gradient(circle at 50% 44%, #112341 0%, #0a1222 38%, #04070f 72%, #020308 100%);
  color: var(--ink);
  font: 14px/1.45 var(--sans);
  -webkit-font-smoothing: antialiased;
  -webkit-tap-highlight-color: transparent;
}
canvas#c {
  position: fixed; inset: 0; inline-size: 100%; block-size: 100%; display: block;
  touch-action: none; cursor: grab; outline: none;
}
canvas#c.dragging { cursor: grabbing; }
canvas#c.pointer { cursor: pointer; }
canvas#c:focus-visible { outline: 2px solid var(--accent); outline-offset: -4px; }

.hud {
  position: fixed; z-index: 10;
  background: var(--glass);
  border: 1px solid var(--line); border-radius: 18px;
  box-shadow: 0 18px 48px rgba(0, 0, 0, .34), inset 0 1px 0 rgba(255, 255, 255, .06);
}
.brand { inset-block-start: 18px; inset-inline-start: 18px; inline-size: min(340px, calc(100vw - 36px)); padding: 14px 14px 12px; }
.brand-row { display: flex; align-items: center; gap: 11px; margin-block-end: 11px; }
.mark {
  inline-size: 34px; block-size: 34px; border-radius: 10px; flex: none; display: grid; place-items: center;
  color: #fff; background: linear-gradient(180deg, #2b8cff 0%, #0071e3 100%);
  box-shadow: 0 1px 2px rgba(0, 0, 0, .16), inset 0 1px 0 rgba(255, 255, 255, .28);
}
.brand h1 { margin: 0; font-size: 16px; line-height: 1.15; font-weight: 700; letter-spacing: .01em; }
.brand .stats { margin: 2px 0 0; color: var(--muted); font-size: 11.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.search { display: flex; align-items: center; gap: 8px; block-size: 36px; padding: 0 11px; border-radius: 10px; background: var(--fill); border: 1px solid transparent; color: var(--muted); transition: background .16s, border-color .16s, box-shadow .16s; }
.search:focus-within { background: rgba(10, 14, 24, .72); border-color: var(--accent); box-shadow: 0 0 0 3px rgba(10, 132, 255, .28); }
.search input { inline-size: 100%; border: 0; outline: 2px solid transparent; background: transparent; color: var(--ink); font: 13px var(--sans); }
.search input::placeholder { color: var(--muted); opacity: 1; }
.results { margin-block-start: 6px; display: grid; gap: 2px; max-block-size: 280px; overflow: auto; }
.results button { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; inline-size: 100%; padding: 7px 9px; border: 0; border-radius: 8px; background: transparent; color: var(--ink); text-align: start; font: 12.5px var(--sans); cursor: pointer; }
.results button:hover, .results button:focus-visible { background: var(--fill); outline: none; }
.results button span { color: var(--muted); font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-inline-size: 44%; }
.results .none { padding: 7px 9px; color: var(--muted); font-size: 12.5px; }

.toolbar { inset-block-start: 18px; inset-inline-end: 18px; display: flex; align-items: center; gap: 6px; padding: 5px; border-radius: 999px; }
.tbtn {
  display: inline-grid; place-items: center; inline-size: 36px; block-size: 36px; padding: 0;
  border: 0; border-radius: 50%; background: transparent; color: var(--ink); cursor: pointer;
  transition: background .16s, color .16s, transform .16s;
}
.tbtn:hover { background: var(--fill-hover); }
.tbtn:active { transform: scale(.94); }
.tbtn[aria-pressed="true"] { background: var(--accent-fill); color: #fff; box-shadow: 0 1px 2px rgba(0, 0, 0, .14), 0 6px 16px -6px rgba(0, 113, 227, .45); }
.tbtn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.tbtn svg { inline-size: 17px; block-size: 17px; }
.tbtn .ic-play { display: none; }
.tbtn.paused .ic-play { display: block; }
.tbtn.paused .ic-pause { display: none; }

.hint {
  position: fixed;
  inset-block-end: 18px; inset-inline-start: 18px; z-index: 8;
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 8px 13px; border-radius: 999px; color: var(--muted); font-size: 12px;
  background: rgba(14, 17, 26, .78);
  border: 1px solid var(--line); pointer-events: none; max-inline-size: calc(100vw - 36px);
}
.hint b { color: var(--ink); font-weight: 600; }
.leg { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.leg i { inline-size: 8px; block-size: 8px; border-radius: 50%; background: conic-gradient(#4da3ff, #34c759, #ff9f0a, #bf5af2, #ff375f, #4da3ff); }

.card {
  position: fixed; inset-block-start: 82px; inset-inline-end: 18px; z-index: 12;
  inline-size: min(340px, calc(100vw - 36px)); max-block-size: calc(100vh - 112px);
  background: var(--glass-strong);
  display: flex; flex-direction: column; gap: 10px; padding: 16px 16px 14px;
  overflow: auto; overscroll-behavior: contain;
}
.card-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.badge { display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px; background: var(--fill); color: var(--muted); font-size: 11px; font-weight: 600; letter-spacing: .01em; }
.icon {
  inline-size: 28px; block-size: 28px; border-radius: 50%; border: 0; background: transparent;
  color: var(--muted); cursor: pointer; display: inline-grid; place-items: center; font-size: 18px; line-height: 1;
  transition: background .16s, color .16s;
}
.icon:hover { background: var(--fill); color: var(--ink); }
.icon:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.card h2 { margin: 0; font-size: 19px; line-height: 1.2; font-weight: 700; letter-spacing: -.025em; overflow-wrap: anywhere; }
.c-comm { display: flex; align-items: center; gap: 7px; margin: 0; color: var(--muted); font-size: 12.5px; }
.c-comm i { inline-size: 8px; block-size: 8px; border-radius: 50%; flex: none; }
.c-file { margin: 0; color: var(--muted); font: 11.5px/1.5 var(--mono); overflow-wrap: anywhere; }
.rationale { margin: 0; padding: 10px 12px; border-radius: 10px; background: rgba(118, 118, 128, .14); color: #d8d8de; font-size: 12.5px; line-height: 1.5; }
.c-meta { display: flex; gap: 12px; color: var(--muted); font-size: 12px; }
.c-meta b { color: var(--ink); font-weight: 600; font-variant-numeric: tabular-nums; }
.card h3 { margin: 4px 0 0; padding-block-start: 10px; border-block-start: 1px solid var(--line); font-size: 12.5px; font-weight: 650; color: var(--muted); letter-spacing: .01em; }
.links { display: grid; gap: 2px; }
.links button {
  display: flex; align-items: flex-start; gap: 8px; inline-size: 100%; padding: 7px 8px;
  border: 0; border-radius: 9px; background: transparent; color: var(--ink); text-align: start;
  font: 12.5px/1.35 var(--sans); cursor: pointer;
}
.links button:hover, .links button:focus-visible { background: var(--fill); outline: none; }
.links button i { inline-size: 7px; block-size: 7px; border-radius: 50%; margin-block-start: 5px; flex: none; }
.links button span { display: grid; gap: 1px; min-inline-size: 0; }
.links button small { color: var(--muted); font-size: 11px; overflow-wrap: anywhere; }

.tip {
  position: fixed; z-index: 20; pointer-events: none; padding: 7px 10px; border-radius: 10px;
  background: var(--glass-strong); border: 1px solid var(--line-strong); color: var(--ink);
  font-size: 12px; font-weight: 550; box-shadow: 0 10px 28px rgba(0, 0, 0, .4);
  max-inline-size: 280px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}

@media (max-width: 720px) {
  .brand { inset: 10px 10px auto 10px; inline-size: auto; padding: 12px; border-radius: 16px; }
  .toolbar { inset: auto 12px 96px auto; }
  .hint { inset: auto 12px 10px 12px; border-radius: 14px; font-size: 11.5px; justify-content: center; }
  .desk-only { display: none; }
  .card { inset: auto 10px 156px 10px; inline-size: auto; max-block-size: 44vh; border-radius: 18px; }
  .results { max-block-size: 180px; }
}
@media (prefers-reduced-motion: reduce) {
  .btn, .tbtn, .search { transition: none; }
}
</style>
</head>
<body>
<canvas id="c" tabindex="0" role="img" aria-label="Интерактивный граф ULIM в виде сферы: узлы и связи кодовой базы"></canvas>

<section class="hud brand" aria-label="Поиск по графу">
  <div class="brand-row">
    <span class="mark" aria-hidden="true">
      <svg width="30" height="30" viewBox="0 0 48 48" aria-hidden="true">
        <ellipse cx="13" cy="24" rx="4.2" ry="10.4" transform="rotate(17 13 24)" fill="currentColor"/>
        <ellipse cx="35" cy="24" rx="4.2" ry="10.4" transform="rotate(-17 35 24)" fill="currentColor"/>
        <ellipse cx="24" cy="25.3" rx="11.4" ry="11.9" fill="currentColor" stroke="#1282ec" stroke-width="1.5"/>
        <circle cx="19.2" cy="24.2" r="2" fill="#0c7fe9"/>
        <circle cx="28.8" cy="24.2" r="2" fill="#0c7fe9"/>
        <path d="M21.5 28.5c0-1.1 1.1-2 2.5-2s2.5.9 2.5 2c0 1.3-1.2 2.2-2.5 2.2s-2.5-.9-2.5-2.2z" fill="#0c7fe9"/>
        <path d="M24 30.5v1.5c0 1.2-1 2-2.4 2-1 0-1.8-.3-2.3-.9M24 32c0 1.2 1 2 2.4 2 1 0 1.8-.3 2.3-.9" fill="none" stroke="#0c7fe9" stroke-width="1.3" stroke-linecap="round"/>
      </svg>
    </span>
    <div>
      <h1>ULIM · Граф-сфера</h1>
      <p class="stats" id="stats">загрузка…</p>
    </div>
  </div>
  <label class="search">
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/></svg>
    <input id="q" type="search" placeholder="Найти узел: DeploymentEngine…" autocomplete="off" spellcheck="false" aria-label="Поиск узла в графе">
  </label>
  <div id="results" class="results" hidden></div>
</section>

<div class="hud toolbar" role="toolbar" aria-label="Управление глобусом">
  <button class="tbtn" id="pause" type="button" aria-label="Пауза вращения" aria-pressed="false" title="Пауза вращения (Пробел)">
    <svg class="ic-pause" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6.3" y="5" width="4" height="14" rx="1.3"/><rect x="13.7" y="5" width="4" height="14" rx="1.3"/></svg>
    <svg class="ic-play" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5.3v13.4c0 .8.9 1.3 1.6.9l10-6.7c.6-.4.6-1.3 0-1.7l-10-6.7c-.7-.5-1.6 0-1.6.8z"/></svg>
  </button>
  <button class="tbtn" id="edgesBtn" type="button" aria-label="Показать или скрыть связи" aria-pressed="true" title="Связи">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="6.5" cy="7" r="2.2"/><circle cx="17.5" cy="17" r="2.2"/><path d="M8.6 14.8l6.8-6.1M9.8 18.1l4.6-1.4"/><circle cx="16.5" cy="8" r="1.6" fill="currentColor" stroke="none"/><circle cx="6" cy="17" r="1.6" fill="currentColor" stroke="none"/></svg>
  </button>
  <button class="tbtn" id="reset" type="button" aria-label="Сбросить вид" title="Сбросить вид (R)">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 12a7.5 7.5 0 1 0 2.2-5.3L4.5 9"/><path d="M4.5 4.5V9H9"/></svg>
  </button>
</div>

<div class="hint" aria-hidden="true">
  <span><b>Тяни</b> — вращать и колыхать</span>
  <span class="desk-only"><b>Колесо</b> — масштаб</span>
  <span><b>Клик</b> — узел</span>
  <span class="desk-only"><b>Двойной клик</b> — в центр</span>
  <span class="leg"><i></i>цвет — сообщество · размер — связи</span>
</div>

<aside class="hud card" id="card" hidden aria-live="polite">
  <div class="card-top">
    <span class="badge" id="c-type">узел</span>
    <button class="icon" id="c-close" type="button" aria-label="Закрыть карточку" title="Закрыть (Esc)">×</button>
  </div>
  <h2 id="c-title"></h2>
  <p class="c-comm"><i id="c-dot"></i><span id="c-comm"></span></p>
  <p class="c-file" id="c-file"></p>
  <p class="rationale" id="c-rationale" hidden></p>
  <div class="c-meta"><span>Связей: <b id="c-deg">0</b></span><span>Сообщество: <b id="c-csize">0</b></span></div>
  <h3>Связи</h3>
  <div class="links" id="c-links"></div>
</aside>

<div class="tip" id="tip" hidden></div>

<script>
"use strict";
const DATA = __GRAPH_DATA__;
const $ = id => document.getElementById(id);
const canvas = $("c");
const ctx = canvas.getContext("2d", {alpha: true});
const reduceMotion = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

const TYPES_RU = {code: "код", document: "документ", rationale: "обоснование", concept: "концепт", image: "изображение", paper: "статья"};
const COMM = DATA.communities.map((name, i) => ({name, hue: (i * 137.508 + 205) % 360, size: 0}));
const COMMUNITY_TYPE = DATA.types;
const N = DATA.nodes.map((n, idx) => ({
  idx, id: n.id, label: n.l, c: n.c, f: n.f, file: n.s, loc: n.o, degree: n.d,
  x: n.x, y: n.y, z: n.z, rationale: n.r || "",
  hue: COMM[n.c].hue, phase: ((idx * 67) % 360) * Math.PI / 180,
  color: `hsl(${COMM[n.c].hue.toFixed(1)} 82% 63%)`,
  colorDim: `hsl(${COMM[n.c].hue.toFixed(1)} 70% 58%)`,
  search: ((n.l || "") + " " + n.id + " " + (n.s || "")).toLowerCase(),
}));
N.forEach(n => { COMM[n.c].size += 1; });
const E = DATA.links.map(([a, b, r], idx) => ({idx, a, b, rel: DATA.relations[r] || "related", hue: 0}));
const ADJ = Array.from({length: N.length}, () => []);
const DEG = new Int32Array(N.length);
for (const e of E) {
  ADJ[e.a].push({to: e.b, rel: e.rel, ei: e.idx});
  ADJ[e.b].push({to: e.a, rel: e.rel, ei: e.idx});
  DEG[e.a] += 1; DEG[e.b] += 1;
  let dh = N[e.b].hue - N[e.a].hue;
  if (dh > 180) dh -= 360; else if (dh < -180) dh += 360;
  e.hue = (N[e.a].hue + dh / 2 + 360) % 360;
}
const HUBS = DATA.hubs.slice().sort((a, b) => DEG[b] - DEG[a]);
// для базового полотна рисуем самое связное ядро связей; все связи доступны
// при наведении/выборе узла и в его карточке
const RENDER_EDGES = E.slice().sort((a, b) => {
  const sa = DEG[a.a] + DEG[a.b], sb = DEG[b.a] + DEG[b.b];
  return sb - sa || a.idx - b.idx;
}).slice(0, 2600);
const MAX_DEG = Math.max(1, ...DEG);
// соседи без дублей (для карточки)
const NEIGH = N.map((_, i) => {
  const seen = new Map();
  for (const link of ADJ[i]) {
    if (!seen.has(link.to)) seen.set(link.to, {to: link.to, rels: new Set()});
    seen.get(link.to).rels.add(link.rel);
  }
  return [...seen.values()].sort((x, y) => DEG[y.to] - DEG[x.to] || N[x.to].label.localeCompare(N[y.to].label, "ru"));
});
const SEARCH_INDEX = N.map(n => ({idx: n.idx, text: n.search, label: n.label}));
const shortLabel = (s, max = 30) => (s.length > max ? s.slice(0, max - 1) + "…" : s);
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

// ---- состояние камеры и пружины (колыхание) ------------------------------
const BASE_DIST = 3.6;
const INITIAL = {yaw: 0.72, pitch: -0.16};
const target = {yaw: INITIAL.yaw, pitch: INITIAL.pitch};
const spring = {yaw: INITIAL.yaw, pitch: INITIAL.pitch, vyaw: 0, vpitch: 0};
const inertia = {yaw: 0, pitch: 0};
const zoom = {now: BASE_DIST, to: BASE_DIST};
let paused = reduceMotion;
let showEdges = true;
let selected = -1, hovered = -1;
let focusSet = null, focusEdges = null, focusChanged = true;
let wobble = 0;
let dragging = null;
let pointer = {x: 0, y: 0, inside: false};
let cardOpen = false, cardShift = 0;
let lastTime = performance.now();
let time = 0;
let W = 0, H = 0, DPR = 1, focal = 900, baseR = 320;
let cx = 0, cy = 0, floatY = 0, rollNow = 0;

// ---- проекции и буферы ---------------------------------------------------
const px = new Float32Array(N.length), py = new Float32Array(N.length);
const pz = new Float32Array(N.length), ps = new Float32Array(N.length), pr = new Float32Array(N.length);
const order = Array.from({length: N.length}, (_, i) => i);
const edgeBins = [[], [], [], []];
const EDGE_ALPHA = [0.055, 0.085, 0.13, 0.21];
const EDGE_WIDTH = [0.65, 0.8, 0.95, 1.15];

function resize() {
  W = innerWidth; H = innerHeight;
  DPR = Math.min(2, window.devicePixelRatio || 1);
  canvas.width = Math.round(W * DPR);
  canvas.height = Math.round(H * DPR);
  ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  baseR = Math.min(W, H) * (W < 700 ? 0.37 : 0.36);
  focal = baseR * Math.sqrt(BASE_DIST * BASE_DIST - 1);
  cx = W / 2; cy = H / 2;
}
addEventListener("resize", resize);
resize();

// ---- выбор узла и подсветка ---------------------------------------------
function setFocus() {
  focusChanged = true;
}
function refreshFocus() {
  if (!focusChanged) return;
  focusChanged = false;
  const f = selected >= 0 ? selected : hovered;
  if (f < 0) { focusSet = null; focusEdges = null; return; }
  focusSet = new Set([f]);
  focusEdges = new Set();
  for (const link of ADJ[f]) { focusSet.add(link.to); focusEdges.add(link.ei); }
}

// ---- проекция кадра ------------------------------------------------------
function projectFrame() {
  const cyaw = Math.cos(spring.yaw), syaw = Math.sin(spring.yaw);
  const cp = Math.cos(spring.pitch), sp = Math.sin(spring.pitch);
  const cr = Math.cos(rollNow), sr = Math.sin(rollNow);
  const dist = zoom.now;
  const energy = clamp(wobble + Math.min(0.35, (Math.abs(spring.vyaw) + Math.abs(spring.vpitch)) * 0.015), 0, 1);
  // лёгкое «дыхание» сферы: при движении узлы колышутся по радиусу
  const breathAmp = reduceMotion ? 0 : (0.006 + 0.036 * energy);
  const breathSpeed = 8.5;
  for (let i = 0; i < N.length; i++) {
    const n = N[i];
    const rad = 1 + breathAmp * Math.sin(time * breathSpeed + n.phase) + 0.004 * Math.sin(time * 1.1 + n.phase * 0.5);
    const x = n.x * rad, y = n.y * rad, z = n.z * rad;
    const x1 = x * cyaw + z * syaw;
    const z1 = -x * syaw + z * cyaw;
    const y2 = y * cp - z1 * sp;
    const z2 = y * sp + z1 * cp;
    const x3 = x1 * cr - y2 * sr;
    const y3 = x1 * sr + y2 * cr;
    const persp = focal / (dist - z2);
    px[i] = cx + cardShift + x3 * persp;
    py[i] = cy + floatY + y3 * persp;
    pz[i] = z2;
    ps[i] = persp;
  }
  order.sort((a, b) => pz[a] - pz[b]);
}

function nodeRadius(i) {
  const n = N[i];
  const zoomK = clamp(BASE_DIST / zoom.now, 0.72, 1.65);
  const depthK = 0.68 + 0.42 * clamp((pz[i] + 1) / 2, 0, 1);
  return (1.45 + Math.min(5.4, Math.sqrt(DEG[i]) * 0.46)) * zoomK * depthK;
}

function drawEdges() {
  if (!showEdges) return;
  for (let b = 0; b < 4; b++) edgeBins[b].length = 0;
  for (const e of RENDER_EDGES) {
    const az = (pz[e.a] + pz[e.b]) * 0.5;
    if (az < -0.55) continue;
    const band = clamp(Math.floor((az + 1) * 2), 0, 3);
    edgeBins[band].push(e.idx);
  }
  const dim = selected >= 0 ? 0.24 : (hovered >= 0 ? 0.62 : 1);
  for (let b = 0; b < 4; b++) {
    const list = edgeBins[b];
    if (!list.length) continue;
    ctx.beginPath();
    for (let k = 0; k < list.length; k++) {
      const e = E[list[k]];
      if (focusSet && focusEdges.has(e.idx)) continue;
      ctx.moveTo(px[e.a], py[e.a]);
      ctx.lineTo(px[e.b], py[e.b]);
    }
    ctx.strokeStyle = `hsla(210, 88%, 76%, ${(EDGE_ALPHA[b] * dim).toFixed(3)})`;
    ctx.lineWidth = EDGE_WIDTH[b];
    ctx.stroke();
  }
  if (focusSet) {
    ctx.beginPath();
    for (const ei of focusEdges) {
      const e = E[ei];
      ctx.moveTo(px[e.a], py[e.a]);
      ctx.lineTo(px[e.b], py[e.b]);
    }
    ctx.strokeStyle = "rgba(125, 195, 255, .76)";
    ctx.lineWidth = 1.35;
    ctx.stroke();
  }
}

function drawNodes() {
  ctx.globalCompositeOperation = "source-over";
  for (let k = 0; k < order.length; k++) {
    const i = order[k];
    const n = N[i];
    const z = pz[i];
    const t = clamp((z + 1) / 2, 0, 1);
    const isFocus = i === selected || i === hovered;
    const inFocus = !focusSet || focusSet.has(i);
    let alpha = (0.24 + 0.76 * t * t) * (inFocus ? 1 : (selected >= 0 ? 0.16 : 0.48));
    if (isFocus) alpha = 1;
    const r = nodeRadius(i) * (isFocus ? 1.28 : 1);
    if (r <= 0.2) continue;
    // мягкое гало у хабов и выбранного узла
    if ((DEG[i] >= 45 || isFocus) && t > 0.18) {
      const haloR = r * (isFocus ? 3.5 : 2.8);
      ctx.globalAlpha = (isFocus ? 0.28 : 0.12) * alpha;
      ctx.fillStyle = n.color;
      ctx.beginPath();
      ctx.arc(px[i], py[i], haloR, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = alpha;
    ctx.fillStyle = inFocus ? n.color : n.colorDim;
    ctx.beginPath();
    ctx.arc(px[i], py[i], r, 0, Math.PI * 2);
    ctx.fill();
    if (isFocus) {
      ctx.globalAlpha = 1;
      ctx.strokeStyle = "rgba(255, 255, 255, .95)";
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(px[i], py[i], r + 3.2, 0, Math.PI * 2);
      ctx.stroke();
    }
  }
  ctx.globalAlpha = 1;
}

function drawLabel(i, alpha, strong) {
  const n = N[i];
  const x = px[i], y = py[i];
  if (x < -40 || x > W + 40 || y < -20 || y > H + 20) return;
  const text = shortLabel(n.label, strong ? 34 : 27);
  const r = nodeRadius(i) + 5;
  let align = "left", tx = x + r;
  if (tx + ctx.measureText(text).width > W - 18) { align = "right"; tx = x - r; }
  ctx.textAlign = align;
  ctx.textBaseline = "middle";
  ctx.font = strong ? "600 13px -apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif"
                    : "600 11.5px -apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif";
  ctx.lineJoin = "round";
  ctx.lineWidth = 3;
  ctx.strokeStyle = `rgba(4, 7, 14, ${(0.82 * alpha).toFixed(2)})`;
  ctx.strokeText(text, tx, y + 0.5);
  ctx.fillStyle = strong ? `rgba(255, 255, 255, ${alpha.toFixed(2)})` : `rgba(235, 238, 246, ${(0.88 * alpha).toFixed(2)})`;
  ctx.fillText(text, tx, y + 0.5);
}

function drawLabels() {
  for (let k = 0; k < HUBS.length; k++) {
    const i = HUBS[k];
    if (i === selected || i === hovered) continue;
    if (pz[i] < 0.08) continue;
    const alpha = clamp((pz[i] - 0.05) * 2.2, 0, 0.86);
    if (alpha > 0.12) drawLabel(i, alpha, false);
  }
  if (hovered >= 0) drawLabel(hovered, 1, false);
  if (selected >= 0) drawLabel(selected, 1, true);
}

// ---- карточка узла -------------------------------------------------------
function typeName(idx) { return TYPES_RU[COMMUNITY_TYPE[idx]] || COMMUNITY_TYPE[idx] || "узел"; }

function select(idx, opts = {}) {
  selected = idx;
  setFocus();
  if (idx < 0) {
    cardOpen = false;
    $("card").hidden = true;
    return;
  }
  const n = N[idx], c = COMM[n.c];
  cardOpen = W > 720;
  $("c-type").textContent = typeName(n.f);
  $("c-title").textContent = n.label;
  $("c-comm").textContent = c.name;
  $("c-dot").style.background = `hsl(${c.hue.toFixed(1)} 82% 63%)`;
  $("c-file").textContent = n.file ? (n.file + (n.loc ? ":" + n.loc : "")) : "без файла";
  const rat = $("c-rationale");
  if (n.rationale) { rat.textContent = n.rationale; rat.hidden = false; } else { rat.hidden = true; }
  $("c-deg").textContent = String(DEG[idx]);
  $("c-csize").textContent = String(c.size);
  const box = $("c-links");
  box.innerHTML = "";
  const list = NEIGH[idx].slice(0, 18);
  if (!list.length) {
    const p = document.createElement("p");
    p.className = "c-file"; p.textContent = "связей нет";
    box.appendChild(p);
  }
  for (const nb of list) {
    const b = document.createElement("button");
    b.type = "button";
    const dot = document.createElement("i");
    dot.style.background = `hsl(${COMM[N[nb.to].c].hue.toFixed(1)} 82% 63%)`;
    const span = document.createElement("span");
    const strong = document.createElement("b");
    strong.style.fontWeight = "550";
    strong.textContent = N[nb.to].label;
    const small = document.createElement("small");
    small.textContent = [...nb.rels].join(", ");
    span.appendChild(strong); span.appendChild(small);
    b.appendChild(dot); b.appendChild(span);
    b.addEventListener("click", () => { select(nb.to); focusNode(nb.to); });
    box.appendChild(b);
  }
  $("card").hidden = false;
  if (opts.focus) focusNode(idx);
}

function focusNode(idx) {
  const n = N[idx];
  let yaw = Math.atan2(-n.x, n.z);
  const k = Math.round((target.yaw - yaw) / (Math.PI * 2));
  yaw += k * Math.PI * 2;
  target.yaw = yaw;
  target.pitch = clamp(Math.atan2(n.y, Math.hypot(n.x, n.z)), -1.38, 1.38);
  inertia.yaw = 0; inertia.pitch = 0;
  wobble = Math.min(1, wobble + 0.45);
}

$("c-close").addEventListener("click", () => select(-1));

// ---- поиск ---------------------------------------------------------------
const q = $("q"), results = $("results");
let searchItems = [];
function renderResults() {
  const query = q.value.trim().toLowerCase();
  if (!query) { results.hidden = true; results.innerHTML = ""; searchItems = []; return; }
  const parts = query.split(/\s+/).filter(Boolean);
  const found = SEARCH_INDEX.filter(it => parts.every(p => it.text.includes(p)))
    .sort((a, b) => {
      const al = a.label.toLowerCase().startsWith(query) ? 0 : 1;
      const bl = b.label.toLowerCase().startsWith(query) ? 0 : 1;
      return al - bl || DEG[b.idx] - DEG[a.idx] || a.label.localeCompare(b.label, "ru");
    }).slice(0, 8);
  searchItems = found.map(x => x.idx);
  results.innerHTML = "";
  if (!found.length) {
    const p = document.createElement("div"); p.className = "none"; p.textContent = "Ничего не найдено";
    results.appendChild(p); results.hidden = false; return;
  }
  for (const it of found) {
    const n = N[it.idx];
    const b = document.createElement("button");
    b.type = "button";
    const name = document.createElement("b");
    name.style.fontWeight = "550"; name.textContent = shortLabel(n.label, 34);
    const meta = document.createElement("span");
    meta.textContent = COMM[n.c].name;
    b.appendChild(name); b.appendChild(meta);
    b.addEventListener("click", () => {
      select(it.idx); focusNode(it.idx);
      q.value = n.label;
      results.hidden = true;
    });
    results.appendChild(b);
  }
  results.hidden = false;
}
q.addEventListener("input", renderResults);
q.addEventListener("focus", renderResults);
q.addEventListener("keydown", ev => {
  if (ev.key === "Enter" && searchItems.length) {
    ev.preventDefault();
    const idx = searchItems[0];
    select(idx); focusNode(idx);
    q.value = N[idx].label; results.hidden = true; q.blur();
  } else if (ev.key === "Escape") {
    results.hidden = true; q.blur();
  }
});
document.addEventListener("pointerdown", ev => {
  if (!results.hidden && !ev.target.closest(".brand")) results.hidden = true;
});

// ---- подсказка при наведении --------------------------------------------
const tip = $("tip");
let tipText = "";
function updateTip() {
  if (hovered < 0 || dragging) { tip.hidden = true; return; }
  const n = N[hovered];
  const text = n.label + " · " + COMM[n.c].name;
  if (text !== tipText) { tipText = text; tip.textContent = text; }
  tip.hidden = false;
  const tw = tip.offsetWidth || 180;
  let tx = pointer.x + 14, ty = pointer.y + 16;
  if (tx + tw > W - 10) tx = pointer.x - tw - 12;
  if (ty + 36 > H - 10) ty = pointer.y - 38;
  tip.style.transform = `translate(${Math.max(8, tx)}px, ${Math.max(8, ty)}px)`;
}

// ---- ввод: перетаскивание, колесо, клик ----------------------------------
function pickAt(x, y) {
  let best = -1, bestD = Infinity;
  for (let i = 0; i < N.length; i++) {
    if (pz[i] < -0.25) continue;
    const dx = x - px[i], dy = y - py[i];
    const rr = Math.max(6, pr[i] + 6);
    const d = dx * dx + dy * dy;
    if (d <= rr * rr && d < bestD) { bestD = d; best = i; }
  }
  return best;
}

canvas.addEventListener("pointerdown", ev => {
  if (dragging) return;
  if (ev.button !== undefined && ev.button !== 0 && ev.pointerType === "mouse") return;
  const now = performance.now();
  dragging = {id: ev.pointerId, sx: ev.clientX, sy: ev.clientY, lx: ev.clientX, ly: ev.clientY, lt: now, vx: 0, vy: 0, moved: false};
  inertia.yaw = 0; inertia.pitch = 0;
  try { canvas.setPointerCapture(ev.pointerId); } catch (e) {}
  canvas.classList.add("dragging");
  pointer.x = ev.clientX; pointer.y = ev.clientY;
});
canvas.addEventListener("pointermove", ev => {
  pointer.x = ev.clientX; pointer.y = ev.clientY; pointer.inside = true;
  if (!dragging || dragging.id !== ev.pointerId) return;
  const dx = ev.clientX - dragging.lx, dy = ev.clientY - dragging.ly;
  const now = performance.now();
  const dt = Math.max(4, now - dragging.lt) / 1000;
  const dist = Math.hypot(ev.clientX - dragging.sx, ev.clientY - dragging.sy);
  if (dist > 4) dragging.moved = true;
  if (dragging.moved) {
    target.yaw += dx * 0.0074;
    target.pitch = clamp(target.pitch + dy * 0.0070, -1.38, 1.38);
    dragging.vx = dragging.vx * 0.55 + (dx / dt) * 0.45;
    dragging.vy = dragging.vy * 0.55 + (dy / dt) * 0.45;
    wobble = Math.min(1, wobble + Math.min(0.16, Math.hypot(dx, dy) * 0.0045));
  }
  dragging.lx = ev.clientX; dragging.ly = ev.clientY; dragging.lt = now;
  pointer.x = ev.clientX; pointer.y = ev.clientY;
});
function endDrag(ev) {
  if (!dragging || (ev.pointerId !== undefined && dragging.id !== ev.pointerId)) return;
  const wasMoved = dragging.moved;
  if (wasMoved) {
    inertia.yaw = clamp(dragging.vx * 0.0074 * 0.6, -7.5, 7.5);
    inertia.pitch = clamp(dragging.vy * 0.0070 * 0.45, -4, 4);
  } else {
    const idx = pickAt(ev.clientX !== undefined ? ev.clientX : pointer.x, ev.clientY !== undefined ? ev.clientY : pointer.y);
    if (idx >= 0) select(idx); else select(-1);
  }
  dragging = null;
  canvas.classList.remove("dragging");
  try { canvas.releasePointerCapture(ev.pointerId); } catch (e) {}
}
canvas.addEventListener("pointerup", endDrag);
canvas.addEventListener("pointercancel", () => { dragging = null; canvas.classList.remove("dragging"); });
canvas.addEventListener("pointerleave", () => { pointer.inside = false; pointer.x = -999; pointer.y = -999; });
canvas.addEventListener("dblclick", ev => {
  const idx = pickAt(ev.clientX, ev.clientY);
  if (idx >= 0) { select(idx); focusNode(idx); }
});
canvas.addEventListener("wheel", ev => {
  ev.preventDefault();
  zoom.to = clamp(zoom.to * Math.exp(ev.deltaY * 0.0011), 2.25, 6.8);
}, {passive: false});

// ---- кнопки и клавиатура -------------------------------------------------
const pauseBtn = $("pause"), edgesBtn = $("edgesBtn");
function syncPause() {
  pauseBtn.classList.toggle("paused", paused);
  pauseBtn.setAttribute("aria-pressed", String(paused));
  pauseBtn.setAttribute("aria-label", paused ? "Запустить вращение" : "Пауза вращения");
  pauseBtn.title = paused ? "Запустить вращение (Пробел)" : "Пауза вращения (Пробел)";
}
pauseBtn.addEventListener("click", () => { paused = !paused; syncPause(); });
syncPause();
edgesBtn.addEventListener("click", () => {
  showEdges = !showEdges;
  edgesBtn.setAttribute("aria-pressed", String(showEdges));
});
function resetView() {
  target.yaw = INITIAL.yaw; target.pitch = INITIAL.pitch;
  spring.yaw = INITIAL.yaw; spring.pitch = INITIAL.pitch;
  spring.vyaw = 0; spring.vpitch = 0; inertia.yaw = 0; inertia.pitch = 0;
  zoom.now = zoom.to = BASE_DIST;
  wobble = 0; q.value = ""; results.hidden = true;
  select(-1);
}
$("reset").addEventListener("click", resetView);
document.addEventListener("keydown", ev => {
  const tag = (ev.target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") return;
  if (ev.key === "Escape") { if (selected >= 0) select(-1); else if (!results.hidden) results.hidden = true; }
  else if (ev.key === " ") { ev.preventDefault(); paused = !paused; syncPause(); }
  else if (ev.key === "r" || ev.key === "R" || ev.key === "к" || ev.key === "К") resetView();
  else if (ev.key === "ArrowLeft") { target.yaw -= 0.12; wobble = Math.min(1, wobble + 0.25); }
  else if (ev.key === "ArrowRight") { target.yaw += 0.12; wobble = Math.min(1, wobble + 0.25); }
  else if (ev.key === "ArrowUp") { target.pitch = clamp(target.pitch - 0.1, -1.38, 1.38); wobble = Math.min(1, wobble + 0.25); }
  else if (ev.key === "ArrowDown") { target.pitch = clamp(target.pitch + 0.1, -1.38, 1.38); wobble = Math.min(1, wobble + 0.25); }
  else if (ev.key === "+" || ev.key === "=") zoom.to = clamp(zoom.to * 0.88, 2.25, 6.8);
  else if (ev.key === "-" || ev.key === "_") zoom.to = clamp(zoom.to * 1.14, 2.25, 6.8);
});

// ---- основной цикл -------------------------------------------------------
let fps = 60;
const prof = {frame: 16, edges: 0, nodes: 0, labels: 0, clear: 0, other: 0};
function frame(now) {
  const rawDt = Math.max(0.001, now - lastTime);
  const dt = Math.min(0.05, rawDt / 1000);
  lastTime = now; time += dt;
  fps = fps * 0.9 + (1000 / rawDt) * 0.1;
  prof.frame = prof.frame * 0.9 + rawDt * 0.1;

  // цель вращения: авто-вращение + инерция после броска
  if (!paused && !reduceMotion) target.yaw += 0.085 * dt;
  if (!dragging) {
    target.yaw += inertia.yaw * dt;
    target.pitch = clamp(target.pitch + inertia.pitch * dt, -1.38, 1.38);
    const d = Math.exp(-1.15 * dt);
    inertia.yaw *= d; inertia.pitch *= d;
  }
  // пружина: фактический поворот догоняет цель с перелётом (колыхание)
  const K = 78, C = 8.6;
  spring.vyaw += (K * (target.yaw - spring.yaw) - C * spring.vyaw) * dt;
  spring.vpitch += (K * (target.pitch - spring.pitch) - C * spring.vpitch) * dt;
  spring.yaw += spring.vyaw * dt;
  spring.pitch += spring.vpitch * dt;
  wobble *= Math.exp(-2.2 * dt);
  const lag = Math.hypot(target.yaw - spring.yaw, target.pitch - spring.pitch);
  const energy = clamp(wobble + lag * 0.16 + (Math.abs(spring.vyaw) + Math.abs(spring.vpitch)) * 0.035, 0, 1);
  rollNow = reduceMotion ? 0 : 0.045 * energy * Math.sin(time * 6.2) + 0.008 * Math.sin(time * 0.55);
  floatY = reduceMotion ? 0 : Math.sin(time * 0.72) * Math.min(W, H) * 0.008;
  zoom.now += (zoom.to - zoom.now) * Math.min(1, dt * 8);
  cardShift += ((cardOpen && W > 720 ? -Math.min(165, W * 0.115) : 0) - cardShift) * Math.min(1, dt * 7);

  projectFrame();
  refreshFocus();
  if (!dragging) {
    const hit = pointer.inside ? pickAt(pointer.x, pointer.y) : -1;
    if (hit !== hovered) { hovered = hit; setFocus(); canvas.classList.toggle("pointer", hit >= 0); }
  } else if (hovered !== -1) { hovered = -1; setFocus(); }
  for (let i = 0; i < N.length; i++) pr[i] = nodeRadius(i);

  const t0 = performance.now();
  ctx.clearRect(0, 0, W, H);
  const t1 = performance.now();
  drawEdges();
  const t2 = performance.now();
  drawNodes();
  const t3 = performance.now();
  drawLabels();
  updateTip();
  const t4 = performance.now();
  prof.clear = prof.clear * 0.9 + (t1 - t0) * 0.1;
  prof.edges = prof.edges * 0.9 + (t2 - t1) * 0.1;
  prof.nodes = prof.nodes * 0.9 + (t3 - t2) * 0.1;
  prof.labels = prof.labels * 0.9 + (t4 - t3) * 0.1;
  prof.other = prof.other * 0.9 + Math.max(0, rawDt - (t4 - t0)) * 0.1;
  requestAnimationFrame(frame);
}

// стартовые значения
$("stats").textContent = `${DATA.meta.count} узлов · ${DATA.meta.links} связей · ${DATA.meta.communities} сообществ`;
setFocus();
requestAnimationFrame(frame);

// компактный отладочный интерфейс (для проверки и скриптов)
window.__ulimSphere = {
  data: DATA,
  state: () => ({
    target: {...target}, spring: {...spring}, inertia: {...inertia}, zoom: {...zoom},
    wobble, selected, hovered, paused, showEdges, cardOpen, fps,
    prof: {...prof},
    width: W, height: H, springLag: Math.hypot(target.yaw - spring.yaw, target.pitch - spring.pitch),
  }),
  select: idx => { select(idx); focusNode(idx); },
  pickAt, focusNode,
  project: i => ({x: px[i], y: py[i], z: pz[i], r: pr[i]}),
  reset: resetView,
};
</script>
</body>
</html>
"""


def main(argv):
    graph_path = Path(argv[1]) if len(argv) > 1 else DEFAULT_GRAPH
    out_path = Path(argv[2]) if len(argv) > 2 else DEFAULT_OUT
    labels_path = graph_path.with_name(".graphify_labels.json")
    payload, dropped = build_payload(graph_path, labels_path)
    data_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    html = HTML_TEMPLATE.replace("__GRAPH_DATA__", data_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    print(f"Sphere graph: {out_path} ({out_path.stat().st_size / 1024:.0f} KB)")
    print(f"  nodes={payload['meta']['count']} links={payload['meta']['links']} "
          f"communities={payload['meta']['communities']} dropped_links={dropped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
