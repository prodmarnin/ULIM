# Живой прогон всех модулей ULIM на ALT Linux 11.1.1

Машина: ВМ `ULIM-TEST` (ALT 11.1.1, SSH-ключ, порт 2240), код 0.2.2.
Скрипт: `scripts/live-test.sh` (apply → verify → повторный apply для
идемпотентности). Сырые отчёты и логи прогонов: каталоги `live-test-<дата>/`.

## Итог

| | модулей |
|---|---|
| Первый полный прогон | 13 OK, **29 с проблемами** |
| Финальный прогон | **42 OK** (apply и verify) |

## Финальная матрица (последний прогон каждого модуля)

| Модуль | Статус | Примечание |
|---|---|---|
| ansible, borg, chrony, cups, dhcpd, dnsmasq, fail2ban, firewalld, frr, grafana, haproxy, httpd, keepalived, lvm, mariadb, nat, nfs-server, nginx, node-exporter, openvpn, php-fpm, podman, postfix, postgresql, prometheus, raid, redis, restic, rsyslog, samba, samba-dc, squid, sshd, sssd, tftp, ufw, vsftpd, wireguard, zabbix-agent, bind, docker | OK | apply + verify + повтор |
| nfs-client | OK | с `--set nfs-client:server=...` (сервер по дизайну не угадывается) |

## Найденные и исправленные корневые дефекты

Все исправления проверены повторным прогоном на этой же ВМ:

- `udp_listener`: разбор `ss` был неверен (искали слово `udp` и порт в колонке
  peer) — UDP-проверки не проходили **никогда** (chrony, dnsmasq, dhcpd,
  rsyslog, openvpn, tftp).
- `ValidationEngine`: повтор `tcp/udp`-проверок, ожидание `activating` служб,
  HTTP с `accept_any` и повтором.
- `DeploymentEngine`: SysV-службы ALT не включаются через `systemctl` —
  fallback через `start` с честным отчётом об автозапуске.
- `bind`: юнит `bind`, A-запись `ns1` обратной зоны, include зоны в
  `named.conf`, chroot `/var/lib/bind`, DNS-проверка на 127.0.0.1.
- `mariadb`: проверка конфига без открытия сокетов, `skip-networking = 0`
  (в ALT включён по умолчанию), ожидание инициализации, адрес слушателя.
- `samba-dc`: пакет `samba-dc`, `samba-tool`/`samba-tool-plus`, уборка
  старого `smb.conf`, идемпотентность provision, ожидание LDAP.
- `wireguard`: своя unit и скрипт без `wg-quick` (ALT), `Address` через `ip`.
- `keepalived`: мёртвые чужие блоки отключаются, VIP ждётся до MASTER.
- `fail2ban`: backend systemd только при отсутствии файловых логов.
- `postfix`: включение `smtp inet` в `master.cf`.
- `node-exporter`, `zabbix-agent`, `tftp`, `php-fpm`, `postgresql`, `docker`,
  `httpd`, `rsyslog`, `grafana`, `sssd`: имена юнитов/пакетов ALT, повторное
  определение после установки, прочие найденные дефекты.
- `packages_for`: ключ `alt` для ALT Linux (apt-get есть, имена свои).

## Ограничения (не дефекты ULIM)

- `httpd` и `nginx` не живут вместе на одной машине (оба слушают 80 из своих
  дистрибутивных конфигов) — на экзамене одна роль на машину.
- `sssd` с реальным доменом требует вступления в домен (`keytab`); на ALT
  связка sssd+samba-dc упирается в битый ldb — без домена модуль работает.
- `samba-dc`, `nfs-client` по дизайну требуют `--set`-параметров.
- Порт 53 делят bind/dnsmasq/systemd-resolved: одновременно их не запустить.

## Как повторить

```sh
cd linux-infra-manager
ULIM_HOST=root@127.0.0.1 ULIM_PORT=2240 ULIM_KEY=~/.ssh/ulim_test \
    bash scripts/live-test.sh            # все модули
ULIM_HOST=... bash scripts/live-test.sh nginx mariadb   # только эти
ULIM_EXTRA_ARGS="nfs-client:--set nfs-client:server=192.168.50.2" \
    ULIM_HOST=... bash scripts/live-test.sh nfs-client
```
