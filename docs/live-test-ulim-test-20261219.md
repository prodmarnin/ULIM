# Живой тест ULIM на ВМ ULIM-TEST — 2026-12-19

- ВМ: VirtualBox `ULIM-TEST`, ALT Server 11.1.1, `root@127.0.0.1:2240`.
- Код: ветка `main`, коммиты `c4137e0` (аудит) и `703f11b` (фикс dnsmasq).
- Задача: поднять ВМ, настроить её через ULIM, проверить применение и
  идемпотентность, затем запушить результат на GitHub.

## Ход

1. ВМ запущена в headless-режиме, проверен SSH-доступ по инвентарю
   (`conf/inventory.conf` → `node:ULIM-TEST`, ключ `~/.ssh/ulim_test`).
2. Выполнен предпросмотр:
   ```sh
   ./bin/ulim deploy ULIM-TEST dnsmasq --dry-run
   ```
3. Реальное применение через ULIM (deploy копирует проект на ВМ и запускает
   `ulim apply dnsmasq --yes` под root):
   ```sh
   ./bin/ulim deploy ULIM-TEST dnsmasq --yes
   ```
4. Повторный `deploy dnsmasq --yes` — проверка идемпотентности.

## Результат

- Установлен пакет ALT `dnsmasq` версии **2.93** (`apt-get install -y dnsmasq`).
- Конфиг: `/etc/dnsmasq.d/ulim-dnsmasq.conf` → фактически
  `/etc/dnsmasq.conf.d/ulim-dnsmasq.conf` (на ALT `dnsmasq.d` — симлинк).
- Подсеть/интерфейс: `10.0.2.0/24` на `enp0s3`, адрес `10.0.2.15`.
- DHCP-диапазон: `10.0.2.155–10.0.2.254`.
- Слушатели: DNS `/udp 10.0.2.15:53` (и loopback), DHCP `/udp enp0s3:67`.
- Служба `dnsmasq`: `active`, `enabled`.
- Health-проверки ULIM: служба active, udp/53, адрес на интерфейсе,
  DNS-ответ `localhost @ 10.0.2.15`, udp/67 — все **OK**.
- Бэкап применённой транзакции: `/var/backups/ulim/20261219-221633-636654-25af14`.

## Найденный и исправленный при живом прогоне дефект

После первого применения дистрибутив ALT переключает `/etc/resolv.conf`
на `127.0.0.1` (сам dnsmasq). Повторный `ulim apply dnsmasq` видел только
loopback-DNS, терял внешний upstream и начинал зацикливать запросы на себя
(`dig example.com` → REFUSED).

Исправление (`703f11b`, `modules/dnsmasq/module.py`):
`analyze()` при отсутствии внешних DNS-серверов читает `server=...` из уже
управляемого конфига dnsmasq и сохраняет их (`saved_upstream_dns()`).
Добавлен тест `test_dnsmasq_keeps_upstream_after_resolv_switch`.

Проверено на ВМ после сброса состояния к первому применению:
- первый apply записал `no-resolv` + `server=10.0.2.3`;
- повторный apply: конфиг **без изменений**, служба не перезапускалась
  («уже активна и включена; действия не нужны»), оба apply — `Итог: OK`;
- `dig @10.0.2.15 example.com A` совпадает с `dig @10.0.2.3 example.com A`.

## Тесты на хосте

```sh
python3 -m unittest discover -s tests -t .
# Ran 305 tests ... OK
```

## GitHub

- `c4137e0` — аудит 2026-12-19 (безопасность, идемпотентность, откат, 304 теста).
- `703f11b` — фикс dnsmasq (305 тестов).
- Оба коммита в `origin/main`: `git@github.com:prodmarnin/ULIM.git`.
- Версия ULIM осталась `0.6.0` (бамп версии/релиза не делался).

## Состояние ВМ после теста

- ВМ выключена (`poweroff`), изменения сохранены на диске
  `~/Виртуальные машины/ULIM-TEST/ULIM-TEST.vdi`.
- Создан snapshot VirtualBox `after-audit-dnsmasq-20261219`.
- Для доступа по инвентарю в `/root/.ssh/authorized_keys` добавлен публичный
  ключ `~/.ssh/ulim_test.pub` (ранее файл содержал только комментарий).
