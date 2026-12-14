#!/usr/bin/env bash
# Прогон тестов на нескольких версиях Python (нужен uv).
# Минимальная поддерживаемая версия ULIM - 3.8.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null 2>&1; then
    echo "uv не установлен: https://docs.astral.sh/uv/" >&2
    exit 1
fi

for version in "${@:-3.8 3.12}"; do
    for v in $version; do
        echo "=== Python $v ==="
        uv run --no-project --python "$v" python -m unittest discover -s tests -t .
    done
done
