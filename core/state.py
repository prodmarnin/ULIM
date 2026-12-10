"""Состояние ULIM между запусками: что настроено и на какой топологии.

Файл /var/lib/ulim/state.json:
    {
      "components": {
        "dnsmasq": {"configured_at": "...", "topology_fingerprint": "...",
                    "files": ["/etc/dnsmasq.d/ulim.conf"]}
      }
    }

По сохранённому отпечатку топологии система понимает, какие компоненты
могли устареть после изменения сети, и предлагает их пересмотреть
(но не меняет ничего без согласования).
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path

log = logging.getLogger("ulim.state")

DEFAULT_STATE = Path(os.environ.get("ULIM_STATE_FILE", "/var/lib/ulim/state.json"))


class StateStore:
    def __init__(self, path: Path | None = None):
        self.path = path or DEFAULT_STATE
        self.data: dict = {"components": {}}

    def load(self) -> "StateStore":
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        if not isinstance(data, dict):
            # чужой/битый формат: не падаем на setdefault, начинаем с чистого
            log.warning("файл состояния %s не словарь: начинаем с пустого", self.path)
            data = {}
        self.data = data
        self.data.setdefault("components", {})
        return self

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            os.chmod(self.path, 0o600)
        except OSError as exc:
            # состояние — вспомогательное: применение из-за него не срываем,
            # но и не молчим (иначе «почему компонент не помечен» не отладить).
            log.warning("состояние не сохранено в %s: %s", self.path, exc)

    # -- компоненты ---------------------------------------------------
    def get(self, module_id: str) -> dict:
        return self.data["components"].get(module_id, {})

    def mark_configured(
        self, module_id: str, fingerprint: str, files: list[str]
    ) -> None:
        self.data["components"][module_id] = {
            "configured_at": datetime.now().isoformat(timespec="seconds"),
            "topology_fingerprint": fingerprint,
            "files": files,
        }
        self.save()

    def stale_components(self, current_fingerprint: str) -> list[str]:
        """Настроенные компоненты, чья топология изменилась."""
        result = []
        for module_id, entry in self.data["components"].items():
            saved = entry.get("topology_fingerprint", "")
            if saved and saved != current_fingerprint:
                result.append(module_id)
        return sorted(result)
