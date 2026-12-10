# Живой прогон всех модулей на ALT Linux 11.1.1

Машина: ВМ `ULIM-TEST` (ALT 11.1.1, SSH-ключ, порт 2240), код 0.2.2.
Скрипт: `scripts/live-test.sh` (apply → verify → повторный apply для идемпотентности).
Сырые отчёты и логи упавших модулей: каталоги `live-test-<дата>/` рядом.

## Итог

| | модулей |
|---|---|
| Первый полный прогон | 13 OK, **29 с проблемами** |
| После исправлений | **29 OK**, 13 остатков |

## Остатки (13) и причина

| Модуль | Причина | Категория |
|---|---|---|
| docker | пакета `docker.io` нет в репозиториях ALT (есть podman) | среда |
| podman | файл `podman-5.8.5-alt1.x86_64.rpm` отдаёт 404 на зеркале ALT | среда (зеркало) |
| php-fpm | нет метапакета `php-fpm`: в ALT только `php8.x-fpm-fcgi` | среда |
| postgresql | в пакете `postgresql18` ALT нет systemd-юнита | среда |
| nfs-client | по дизайну без `--set nfs-client:server=...` ничего не монтирует | по дизайну |
| samba-dc | по дизайну без `--set samba-dc:admin_password=...` ничего не делает | по дизайну |
| httpd | не может слушать tcp/80, пока работает nginx (одна машина на всё) | сосуществование |
| sssd | нужен домен (`--set`), конфиг ULIM сам домен не выдумывает | нужны параметры |
| keepalived | в дистрибутивном keepalived.conf ALT есть `interface eth0`, служба из-за него не стартует; модуль теперь предупреждает | чужой конфиг |
| fail2ban | jail `sshd` не существует (в пакете ALT другие jail-и) | требует разбора |
| firewalld | `firewall-cmd` не подключается к dbus в этой ВМ | требует разбора |
| postfix | служба active, но master не слушает tcp/25 | требует разбора |
| wireguard | в `wireguard-tools` ALT нет `wg-quick` (только `wg`) | требует своей unit |

## Найденные и исправленные корневые дефекты

Исправлены по TDD/прогоном (коммиты в истории после аудита):

- `udp_listener`: разбор `ss` был неверен (искали слово `udp` и порт в колонке
  peer) — UDP-проверки не проходили **никогда** (chrony, dnsmasq, dhcpd,
  rsyslog, openvpn, tftp).
- `ValidationEngine`: повтор `tcp/udp`-проверок и ожидание `activating` для
  служб (сокет открывается не мгновенно после restart).
- `DeploymentEngine`: SysV-службы ALT не включаются через `systemctl` —
  добавлен fallback через `start` с честным отчётом об автозапуске.
- `bind`: юнит `bind` (ALT), A-запись `ns1` обратной зоны, include зоны в
  `named.conf`, учёт chroot `/var/lib/bind`, DNS-проверка на 127.0.0.1.
- `mariadb`: проверка конфига без открытия настоящих сокетов, `skip-networking=0`
  (в ALT включён по умолчанию), ожидание инициализации, поиск реального
  адреса слушателя в verify.
- `node-exporter`: юнит `prometheus-node_exporter`, проверка метрик по `# HELP`.
- `zabbix-agent`: health по своему юниту, повторное определение после установки.
- `tftp`: юнит по факту (`tftp`, `tftp.socket`), остаток `self.pm` убран.
- `rsyslog`: каталог `/var/log/remote` создаётся транзакцией.
- `grafana`: собственный слушатель не считается конфликтом при повторе.
- `keepalived`: невалидные значения из чужого конфига не считаются провалом
  блока ULIM; предупреждение о несуществующем интерфейсе.
- `packages_for`: ключ `alt` для ALT Linux (apt-get есть, имена пакетов свои).

## Как повторить

```sh
cd linux-infra-manager
ULIM_HOST=root@127.0.0.1 ULIM_PORT=2240 ULIM_KEY=~/.ssh/ulim_test \
    bash scripts/live-test.sh            # все модули
ULIM_HOST=... bash scripts/live-test.sh nginx mariadb   # только эти
```
