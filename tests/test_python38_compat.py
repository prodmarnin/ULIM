"""Регресс совместимости с Python 3.8 (минимальная поддерживаемая версия).

Полная матрица версий - scripts/test-matrix.sh; здесь текстовые маркеры
конструкций, которые уже один раз сломали прогон на 3.8.
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Python38CompatTest(unittest.TestCase):
    def _sources(self):
        for directory in ("core", "modules", "ui", "bin"):
            for path in (ROOT / directory).rglob("*.py"):
                if "__pycache__" in path.parts:
                    continue
                yield path

    def test_no_removeprefix_removesuffix(self):
        # str.removeprefix/removesuffix появились только в 3.9
        bad = []
        for path in self._sources():
            text = path.read_text(encoding="utf-8", errors="replace")
            for marker in (".removeprefix(", ".removesuffix("):
                if marker in text:
                    bad.append(f"{path.relative_to(ROOT)}: {marker}")
        self.assertEqual(bad, [], "3.8 не поддерживает: " + "; ".join(bad))

    def test_no_pep604_runtime_aliases(self):
        # `X = A | B` на уровне модуля вычисляется в рантайме (нужен 3.10)
        import ast

        bad = []
        for path in self._sources():
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
            except SyntaxError:
                continue
            for node in tree.body:
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr):
                        bad.append(str(path.relative_to(ROOT)))
        self.assertEqual(bad, [], "юнион типов в рантайме (нужен 3.10): " + "; ".join(bad))


if __name__ == "__main__":
    unittest.main()
