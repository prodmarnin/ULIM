"""Тесты веб-интерфейса ULIM (web/server.py) на локальном сервере."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from pathlib import Path
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch

from web.server import Handler, load_password, start_background

AUTH = "Basic " + base64.b64encode(b"admin:secret").decode()


class WebServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Handler.password = "secret"
        Handler.allow_apply = False
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _request(self, path: str, auth: str | None = None, method: str = "GET"):
        request = urllib.request.Request(self.base + path, method=method,
                                         data=b"" if method == "POST" else None)
        if auth:
            request.add_header("Authorization", auth)
        try:
            with urllib.request.urlopen(request, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_401_without_auth(self):
        self.assertEqual(self._request("/")[0], 401)

    def test_401_with_bad_password(self):
        bad = "Basic " + base64.b64encode(b"admin:wrong").decode()
        self.assertEqual(self._request("/", auth=bad)[0], 401)

    def test_index_html(self):
        code, body = self._request("/", auth=AUTH)
        self.assertEqual(code, 200)
        self.assertIn("ULIM", body)

    def test_index_accessibility_shell(self):
        from web.server import HTML

        self.assertIn('class="skip-link"', HTML)
        self.assertIn('aria-label="Поиск модулей"', HTML)
        self.assertIn('role="progressbar"', HTML)
        self.assertIn("[hidden] { display: none !important; }", HTML)
        self.assertIn('class="term-tab-wrap', HTML)
        self.assertIn("state.status.root", HTML)
        self.assertNotIn("onclick=", HTML)

    def test_index_dog_mark(self):
        from web.server import HTML

        self.assertIn('class="mark mark-mini"', HTML)
        self.assertIn('stroke="#0c7fe9"', HTML)
        self.assertIn('class="mark" aria-hidden="true"', HTML)
        self.assertNotIn("M13 21c0-6.5", HTML)

    def test_index_csp_nonce(self):
        request = urllib.request.Request(self.base + "/", headers={"Authorization": AUTH})
        with urllib.request.urlopen(request, timeout=5) as resp:
            csp = resp.headers.get("Content-Security-Policy", "")
            body = resp.read().decode()
        self.assertIn("script-src 'nonce-", csp)
        script_rules = csp.split("script-src", 1)[1].split(";", 1)[0]
        self.assertNotIn("'unsafe-inline'", script_rules)
        self.assertNotIn("__CSP_NONCE__", body)
        self.assertNotIn("onclick=", body)

    def test_auth_rate_limit(self):
        from web import server as web_server

        bad = "Basic " + base64.b64encode(b"admin:wrong").decode()
        with web_server.AUTH_LOCK:
            web_server.AUTH_FAILURES.clear()
        try:
            for _ in range(web_server.AUTH_MAX_FAILS):
                self.assertEqual(self._request("/", auth=bad)[0], 401)
            # даже верный пароль не проверяется, пока идёт блокировка
            self.assertEqual(self._request("/", auth=AUTH)[0], 429)
        finally:
            with web_server.AUTH_LOCK:
                web_server.AUTH_FAILURES.clear()
        self.assertEqual(self._request("/", auth=AUTH)[0], 200)

    def test_status_api(self):
        snapshot = SimpleNamespace(
            system=SimpleNamespace(hostname="test-host", label="TestOS"),
            gateways=lambda: ["192.168.1.1"],
            interfaces={},
        )
        topology = SimpleNamespace(conflicts=[])
        modules = SimpleNamespace(all=lambda: [])
        with patch("core.context.load_context",
                   return_value=(snapshot, topology, modules, None)):
            code, body = self._request("/api/status", auth=AUTH)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(data["host"], "test-host")
        self.assertEqual(data["gateways"], ["192.168.1.1"])

    def test_unknown_path_404(self):
        self.assertEqual(self._request("/nope", auth=AUTH)[0], 404)

    def test_service_requires_root(self):
        # --allow-apply для служб больше не требуется: отказ только по root
        code, body = self._post_json("/api/service/nginx/restart", {})
        self.assertEqual(code, 403)
        self.assertIn("root", body.get("error", ""))

    def test_network_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"ULIM_NETWORK_FILE": str(Path(tmp) / "n.json")}):
                code, body = self._request("/api/network", auth=AUTH)
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["overrides"], {})
                request = urllib.request.Request(
                    self.base + "/api/network",
                    data=json.dumps({"iface": "eth0", "cidr": "10.0.0.1/24"}).encode(),
                    method="POST",
                )
                request.add_header("Authorization", AUTH)
                request.add_header("Content-Type", "application/json")
                with urllib.request.urlopen(request, timeout=5) as resp:
                    data = json.loads(resp.read())
                self.assertEqual(data["overrides"], {"eth0": "10.0.0.1/24"})

    def test_apply_requires_root(self):
        code, body = self._post_json("/api/apply/nginx", {})
        self.assertEqual(code, 403)
        self.assertIn("root", body.get("error", ""))

    def _post_json(self, path: str, payload: dict):
        request = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(), method="POST")
        request.add_header("Authorization", AUTH)
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def _get_json(self, path: str):
        code, body = self._request(path, auth=AUTH)
        return code, json.loads(body or "{}")

    def test_terminal_forbidden_without_flag(self):
        code, _body = self._post_json("/api/terminal/start", {})
        self.assertEqual(code, 403)
        self.assertEqual(self._get_json("/api/terminal/output?id=x&since=0")[0], 403)

    def test_terminal_session(self):
        Handler.allow_apply = True
        try:
            code, data = self._post_json("/api/terminal/start", {})
            self.assertEqual(code, 200)
            sid = data["id"]
            code, out = self._post_json("/api/terminal/input",
                                        {"id": sid, "data": "echo ulim-term-ok\n"})
            self.assertEqual((code, out.get("ok")), (200, True))
            seen = ""
            for _ in range(40):
                time.sleep(0.15)
                _code, out = self._get_json(f"/api/terminal/output?id={sid}&since=0")
                seen = out.get("data", "")
                if "ulim-term-ok" in seen:
                    break
            self.assertIn("ulim-term-ok", seen)
            self.assertEqual(self._post_json("/api/terminal/close", {"id": sid})[0], 200)
            self.assertEqual(self._get_json(f"/api/terminal/output?id={sid}&since=0")[0], 404)
        finally:
            Handler.allow_apply = False


class BackgroundTest(unittest.TestCase):
    def test_start_background_serves(self):
        server = start_background("127.0.0.1", 0, password="secret")
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            request = urllib.request.Request(base + "/", headers={"Authorization": AUTH})
            with urllib.request.urlopen(request, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            server.shutdown()
            server.server_close()

    def test_tui_menu_has_web_item(self):
        from ui.app import MENU_ITEMS

        self.assertIn("Веб-версия", [title for _icon, title, _desc in MENU_ITEMS])


class PasswordTest(unittest.TestCase):
    def test_env_password(self):
        with patch.dict(os.environ, {"ULIM_WEB_PASSWORD": "from-env"}):
            self.assertEqual(load_password(), "from-env")

    def test_explicit_wins(self):
        self.assertEqual(load_password("direct"), "direct")


class TlsTest(unittest.TestCase):
    def test_missing_cert_files(self):
        from web.server import make_tls_context

        with self.assertRaises(OSError):
            make_tls_context("/nonexistent/cert.pem", "/nonexistent/key.pem")


if __name__ == "__main__":
    unittest.main()
