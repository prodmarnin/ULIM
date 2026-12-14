"""Тесты текстового интерфейса без curses (ui/simple.py)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.network_override import load_overrides
from ui.simple import run_simple


class SimpleUiTest(unittest.TestCase):
    def test_quit(self):
        with patch("builtins.input", return_value="0"):
            self.assertEqual(run_simple(), 0)

    def test_eof_exits(self):
        with patch("builtins.input", side_effect=EOFError):
            self.assertEqual(run_simple(), 0)

    def test_network_set_saves_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "network.json"
            with patch.dict(os.environ, {"ULIM_NETWORK_FILE": str(path)}), \
                    patch("core.context.load_context", return_value=(None, None, None, None)), \
                    patch("builtins.input", side_effect=["3", "eth0=192.168.1.1/24", "0"]):
                run_simple()
            self.assertEqual(load_overrides(path), {"eth0": "192.168.1.1/24"})

    def test_network_bad_value_not_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "network.json"
            with patch.dict(os.environ, {"ULIM_NETWORK_FILE": str(path)}), \
                    patch("core.context.load_context", return_value=(None, None, None, None)), \
                    patch("builtins.input", side_effect=["3", "eth0=бред", "0"]):
                run_simple()
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
