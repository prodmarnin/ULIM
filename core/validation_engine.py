"""Validation Engine: проверка реальной работоспособности, а не только systemd.

Каждая проверка возвращает CheckResult:
    ok=True  — работает;
    ok=False — не работает (это провал, а не догадка);
    ok=None  — проверить нельзя (нет инструмента/сети) с причиной.

DNS-запрос реализован вручную (UDP + разбор пакета), чтобы проверять
конкретный сервер без зависимости от dig/nslookup.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import random
import re
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from core.system import run, which
from modules.base import CheckResult

log = logging.getLogger("ulim.validate")

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_CNAME = 5


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _http_open(url: str, timeout: float):
    """HTTP-запрос без прокси из окружения и без редиректов."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
    )
    return opener.open(url, timeout=timeout)


def _valid_host(value: str) -> bool:
    if not value or any(ch.isspace() for ch in value) or value.startswith("-"):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", value))


def _valid_route_dst(value: str) -> bool:
    if not value or value.startswith("-") or any(ch.isspace() for ch in value):
        return False
    try:
        ipaddress.ip_interface(value)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------ DNS
def encode_name(name: str) -> bytes:
    parts = [p for p in name.rstrip(".").split(".") if p]
    if not parts:
        raise ValueError("пустое DNS-имя")
    encoded = []
    for part in parts:
        label = part.encode("idna")
        if not label or len(label) > 63:
            raise ValueError(f"метка DNS-имени длиннее 63 байт: {part!r}")
        encoded.append(bytes([len(label)]) + label)
    result = b"".join(encoded) + b"\x00"
    if len(result) > 255:
        raise ValueError("DNS-имя длиннее 255 байт")
    return result


def build_dns_query(name: str, qtype: int = QTYPE_A, qid: int | None = None) -> bytes:
    """Собрать DNS-запрос (recursion desired)."""
    qid = qid if qid is not None else random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", qtype, 1)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Разобрать имя с поддержкой сжатия указателями (0xC0)."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen = set()
    while True:
        if offset >= len(data):
            return ".".join(labels), next_offset
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                raise ValueError("усечённый указатель DNS-имени")
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                next_offset = offset + 2
            jumped = True
            if pointer in seen:
                return ".".join(labels), next_offset
            seen.add(pointer)
            offset = pointer
            continue
        if length & 0xC0:
            raise ValueError("неизвестный тип метки DNS-имени")
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            return ".".join(labels), next_offset
        offset += 1
        if offset + length > len(data):
            raise ValueError("усечённое DNS-имя")
        labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length


def parse_dns_response(data: bytes) -> dict:
    """Разобрать ответ DNS: rcode + записи (A/AAAA/CNAME)."""
    if len(data) < 12:
        raise ValueError("короткий DNS-ответ")
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        _name, offset = _decode_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("усечённая секция вопроса DNS")
        offset += 4
    answers = []
    for _ in range(ancount):
        name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            break
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        value: str | None = None
        if rtype == QTYPE_A and rdlen == 4:
            value = str(ipaddress.IPv4Address(rdata))
        elif rtype == QTYPE_AAAA and rdlen == 16:
            value = str(ipaddress.IPv6Address(rdata))
        elif rtype == QTYPE_CNAME:
            value, _ = _decode_name(data, offset - rdlen)
        if value:
            answers.append({"name": name, "type": rtype, "value": value})
    return {"rcode": rcode, "answers": answers}


def dns_query(server: str, name: str, qtype: int = QTYPE_A, timeout: float = 3.0) -> dict:
    """Отправить запрос конкретному DNS-серверу и разобрать ответ."""
    query = build_dns_query(name, qtype)
    qid = struct.unpack("!H", query[:2])[0]
    try:
        server_ip = ipaddress.ip_address(server)
        family = socket.AF_INET6 if server_ip.version == 6 else socket.AF_INET
        target = (server, 53)
    except ValueError:
        infos = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)
        if not infos:
            raise ValueError(f"не удалось разрешить DNS-сервер {server!r}") from None
        info = infos[0]
        family = info[0]
        target = info[4]
        server_ip = ipaddress.ip_address(target[0])
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.sendto(query, target)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("таймаут DNS-ответа")
            sock.settimeout(remaining)
            data, addr = sock.recvfrom(4096)
            try:
                if ipaddress.ip_address(addr[0]) != server_ip:
                    continue
            except ValueError:
                continue
            if len(data) < 2 or struct.unpack("!H", data[:2])[0] != qid:
                continue
            return parse_dns_response(data)


# ------------------------------------------------------------------ проверки
class ValidationEngine:
    def __init__(self, discovery=None):
        self.discovery = discovery

    # -- базовые проверки --
    def service(self, unit: str, wait: float = 5.0) -> CheckResult:
        """Служба активна? activating/deactivating ждём до wait секунд."""
        deadline = time.monotonic() + wait
        while True:
            out = run(["systemctl", "is-active", unit], timeout=5)
            state = out.stdout.strip() or out.stderr.strip() or "unknown"
            result = CheckResult(f"служба {unit}", out.returncode == 0 and state == "active", state)
            if result.ok or state not in ("activating", "deactivating") or time.monotonic() >= deadline:
                return result
            time.sleep(0.25)

    def _retry(self, attempt, wait: float, delay: float = 0.25) -> CheckResult:
        """Повторять проверку до успеха или истечения wait секунд.

        Служба после restart открывает сокет не мгновенно (chronyd на ALT
        слушает udp/123 через несколько секунд), поэтому одиночная проверка
        сразу после перезапуска давала ложный провал и откат транзакции.
        """
        deadline = time.monotonic() + wait
        result = attempt()
        # ok=None — проверить нельзя (нет инструмента): повтор не поможет
        while result.ok is False and time.monotonic() < deadline:
            time.sleep(delay)
            result = attempt()
        return result

    def tcp_port(self, port: int, host: str = "127.0.0.1", timeout: float = 2.0,
                 wait: float = 2.5) -> CheckResult:
        def attempt() -> CheckResult:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return CheckResult(f"tcp/{port} на {host}", True, "соединение установлено")
            except OSError as exc:
                return CheckResult(f"tcp/{port} на {host}", False, str(exc))

        return self._retry(attempt, wait)

    def udp_listener(self, port: int, wait: float = 2.5) -> CheckResult:
        def attempt() -> CheckResult:
            out = run(["ss", "-H", "-ulpn"], timeout=5)
            if out.returncode != 0:
                # ss нет (код 127) или команда не выполнилась — проверить нельзя
                return CheckResult(
                    f"udp/{port} слушается", None,
                    out.stderr.strip() or f"ss недоступен (код {out.returncode})",
                )
            for line in out.stdout.splitlines():
                parts = line.split()
                # формат iproute2: State Recv-Q Send-Q Local:Port Peer:Port Process
                # (с -u все строки и так UDP, слова «udp» в выводе нет)
                if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1] == str(port):
                    return CheckResult(f"udp/{port} слушается", True, line.strip())
            return CheckResult(f"udp/{port} слушается", False, "нет слушающего сокета")

        return self._retry(attempt, wait)

    def ping(self, host: str, count: int = 1, timeout: float = 3.0) -> CheckResult:
        if not which("ping"):
            return CheckResult(f"ping {host}", None, "ping не установлен")
        if not _valid_host(host):
            return CheckResult(f"ping {host}", None, "недопустимый адрес/имя узла")
        out = run(["ping", "-c", str(count), "-W", str(int(timeout)), host], timeout=timeout + 2)
        if out.returncode == 127:
            return CheckResult(f"ping {host}", None, "ping недоступен")
        text = (out.stdout or out.stderr).strip()
        lines = text.splitlines()
        return CheckResult(f"ping {host}", out.returncode == 0,
                           lines[-1] if lines else "")

    def route(self, dst: str) -> CheckResult:
        if not _valid_route_dst(dst):
            return CheckResult(f"маршрут к {dst}", None, "недопустимый адрес/подсеть")
        out = run(["ip", "route", "get", dst], timeout=5)
        if out.returncode == 127:
            return CheckResult(f"маршрут к {dst}", None, "ip недоступен")
        if out.returncode != 0:
            return CheckResult(f"маршрут к {dst}", False, out.stderr.strip())
        return CheckResult(f"маршрут к {dst}", True, out.stdout.strip())

    def http(self, url: str, timeout: float = 5.0, wait: float = 0.0,
             accept_any: bool = False) -> CheckResult:
        """Проверить HTTP. accept_any: любой ответ сервера считается успехом.

        wait > 0 повторяет запрос: служба может отвечать 503 сразу после
        старта (prometheus /-/ready), пока не готова. Прокси из окружения
        отключён, редиректы запрещены (health не должен уходить на чужой хост).
        """
        from urllib.parse import urlparse

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return CheckResult(f"HTTP {url}", None, "поддерживаются только http/https URL")

        def attempt() -> CheckResult:
            try:
                with _http_open(url, timeout) as resp:
                    body = resp.read(512)
                    ok = accept_any or 200 <= resp.status < 400
                    return CheckResult(f"HTTP {url}", ok, f"{resp.status}, {len(body)} байт")
            except urllib.error.HTTPError as exc:
                # сервер ответил: 404/503 значит «служба жива, но страницы нет»
                try:
                    return CheckResult(f"HTTP {url}", accept_any, f"{exc.code} {exc.reason}")
                finally:
                    # на 3.8 close() у HTTPError без fp падает KeyError
                    if getattr(exc, "fp", None) is not None:
                        exc.close()
            except (urllib.error.URLError, OSError) as exc:
                return CheckResult(f"HTTP {url}", False, str(exc))

        return self._retry(attempt, wait)

    def dns(
        self, server: str, name: str, qtype: int = QTYPE_A, allow_nxdomain: bool = False
    ) -> CheckResult:
        try:
            result = dns_query(server, name, qtype)
        except (OSError, ValueError, struct.error) as exc:
            return CheckResult(f"DNS {name} @ {server}", False, str(exc))
        values = [a["value"] for a in result["answers"]]
        if allow_nxdomain:
            ok = result["rcode"] in (0, 3)  # сервер ответил — уже работает
        else:
            ok = result["rcode"] == 0 and bool(values)
        detail = f"rcode={result['rcode']}" + (f", ответ: {', '.join(values)}" if values else "")
        return CheckResult(f"DNS {name} @ {server}", ok, detail)

    def interface_addr(self, iface: str, address: str) -> CheckResult:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface or ""):
            return CheckResult(f"адрес {address} на {iface}", None, "недопустимое имя интерфейса")
        out = run(["ip", "-j", "-4", "addr", "show", "dev", iface], timeout=5)
        if out.returncode == 127:
            return CheckResult(f"адрес {address} на {iface}", None, "ip недоступен")
        try:
            data = json.loads(out.stdout or "[]")
        except json.JSONDecodeError:
            data = []
        if not isinstance(data, list):
            data = []
        found = [a.get("local") for item in data if isinstance(item, dict)
                 for a in item.get("addr_info", []) if isinstance(a, dict)]
        found = [str(value) for value in found if value]
        return CheckResult(f"адрес {address} на {iface}", address in found, ", ".join(found))

    # -- проверки модуля --
    def module_health(self, module, plan=None) -> list[CheckResult]:
        results: list[CheckResult] = []
        try:
            results = list(module.health(plan))
        except Exception as exc:  # health не должен ронять систему
            results = [CheckResult(f"проверки {module.id}", False, f"{type(exc).__name__}: {exc}")]
        return results
