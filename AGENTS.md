# Локальные правила: linux-infra-manager

1. **Только реальные данные.** Запрещены заглушки, фейковые узлы и статусы
   «на будущее». Если данных нет — пусто/`unknown`, а не выдуманное значение.
   Предположение помечается `confidence=assumed` и объясняется.
2. **Никаких обязательных ролей** (hq-srv, router, client, gateway). Логика
   строится на обнаруженных интерфейсах, адресах, маршрутах, портах и службах.
   Один сервер может выполнять несколько функций.
3. **Python 3, только стандартная библиотека.** Никаких внешних зависимостей.
4. **Изменения системы** выполняются только через `DeploymentEngine`
   (`core/deployment_engine.py`): подтверждение → бэкап (`core/backup.py`) →
   атомарная запись → проверка → откат при ошибке.
5. **Новый компонент** = `modules/<id>/module.py` с наследником
   `modules.base.BaseModule` + тест. Ядро и TUI не переписываются под модуль.
6. Внешние команды — только через `core.system.run` (список аргументов, без
   shell), с таймаутом.
7. Конфиги, которыми управляет ULIM, начинаются со строки
   `# Управляется ULIM (linux-infra-manager)`.
8. Комментарии, документация и сообщения пользователю — по-русски; имена в
   коде — латиницей.
9. После изменений: `python3 -m unittest discover -s tests -t .` и проверка
   `./bin/ulim discover/topology/plan` на реальной машине.
10. Секреты (ключи WireGuard, пароли узлов) — только в файлах с правами 600,
    не в git и не в логах. `conf/inventory.conf` в .gitignore, в репозитории
    только `conf/inventory.example`.
11. Граф кодовой базы (Graphify): локальный `graphify-out/` (в git не
    коммитится). Для вопросов об архитектуре и связях сначала используй граф:
    `graphify query "..."`, `graphify def NAME`, `graphify callers NAME`,
    `graphify explain "..."`; обзор — `graphify-out/GRAPH_REPORT.md`,
    вики — `graphify-out/wiki/index.md`, интерактивный граф —
    `graphify-out/graph.html`; 3D-сфера — `graphify-out/graph-sphere.html`
    (пересборка: `python3 scripts/graph-sphere.py`), Obsidian-хранилище —
    `graphify-out/obsidian/` (`graphify export obsidian`). После правок кода
    обновляй граф: `graphify update .` (только AST, без LLM).
