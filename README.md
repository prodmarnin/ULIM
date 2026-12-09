# linux-infra-manager (ULIM)

Universal Linux Infrastructure Manager — система, которая исследует Linux-сервер,
строит модель его сети, адаптирует конфигурации выбранных компонентов под эту
модель, безопасно применяет изменения и проверяет результат. Есть TUI (curses)
и командная строка.

Главный принцип: **никаких предопределённых ролей**. ULIM не спрашивает
«это сервер или шлюз» — он смотрит на фактические интерфейсы, адреса, маршруты,
шлюзы, DNS, службы и порты, а затем предлагает настройки, объясняя их.

## Быстрый старт

```sh
sudo ./bin/ulim              # полноэкранный TUI
./bin/ulim discover          # что обнаружено в системе
./bin/ulim topology          # модель сети + конфликты
./bin/ulim modules           # модули и их состояние
./bin/ulim plan dnsmasq      # план без изменений (можно без root)
sudo ./bin/ulim apply dnsmasq        # применение (спросит подтверждение)
./bin/ulim verify dnsmasq    # проверка работоспособности
```

План и dry-run работают без root; применение требует root.

## Пакеты и локальные файлы

ULIM работает с любым пакетным менеджером: **apt, dnf, yum, pacman, zypper,
apk, xbps, eopkg, emerge**. Установка файлов: `.rpm`, `.deb`, `.apk`,
`.pkg.tar.*`, `.xbps`, `.eopkg` (для `.deb` на rpm-системе нужен dpkg или alien).

```sh
./bin/ulim pkg managers                    # что найдено в системе
./bin/ulim pkg install htop --dry-run      # показать команду
sudo ./bin/ulim pkg install htop           # установить
sudo ./bin/ulim pkg file /path/pkg.rpm      # локальный .rpm
sudo ./bin/ulim pkg file /path/pkg.deb      # локальный .deb
./bin/ulim pkg query htop                  # установлен ли
```

Проверка установленности пакета использует доступную базу (ALT Linux:
`apt-get` для установки, `rpm` для проверки).

## Архитектура

Пять слоёв, связанных единым API ядра:

1. **Network Discovery** (`core/network_discovery.py`) — `ip -j addr/link/route/neigh`,
   `ss`, `systemctl`, `resolvectl`, `/sys/class/net`. Только реальные данные.
2. **Topology Engine** (`core/topology.py`) — модель объектов (интерфейсы, адреса,
   подсети, шлюзы, маршруты, DNS, службы, слушатели, VLAN, мосты, VPN) с
   достоверностью `confirmed/assumed/unknown` и обнаружением конфликтов
   (пересечения подсетей, дубли IP, DHCP, VPN, маршруты).
3. **Configuration Engine** (`core/configuration_engine.py`) — из топологии и
   выбранных модулей собирает план: зависимости, порядок, порты, межмодульные
   конфликты.
4. **Deployment Engine** (`core/deployment_engine.py`) — транзакционное применение:
   подтверждение → статическая проверка конфигов → пакеты → бэкап и атомарная
   запись → команды → службы → проверки. При ошибке откатывает всё произведённое.
5. **Validation Engine** (`core/validation_engine.py`) — реальные проверки:
   службы, порты, DNS-запрос (собственный DNS-клиент), ping, маршруты, HTTP.

Подробнее — `docs/architecture.md`.

## Стенд из нескольких машин (SSH)

ULIM может управлять стендом (например, в Proxmox) с одной «главной» машины:

```sh
cp conf/inventory.example conf/inventory.conf   # вписать узлы (не коммитится)
./bin/ulim hosts                 # доступность узлов по SSH
./bin/ulim scan                  # общая картина: подсети, шлюзы, DNS, проблемы
./bin/ulim deploy DE-HQ-SRV dnsmasq --dry-run
sudo ./bin/ulim deploy DE-HQ-SRV dnsmasq
```

Схема: SSH на узел → те же команды discovery, что и локально → общая модель
стенда (общие подсети, дубли IP, разные маски, шлюз вне подсети). Применение
выполняется на самом узле: проект копируется в `/tmp`, там запускается
`ulim apply <модуль>` со своим бэкапом, проверками и откатом под его
собственную сеть. Агент на узлы не нужен: только SSH и python3.
Пароль (если нет ключа) передаётся через `sshpass -e` (переменная SSHPASS),
а не аргументом командной строки.

## Модули

| Модуль | Что настраивает |
|---|---|
| **Сеть и шлюз** | |
| `dnsmasq` | DNS + DHCP: LAN-интерфейс, подсеть, свободный диапазон, upstream DNS |
| `bind` | DNS-сервер named: прямая и обратная (/24) зоны |
| `dhcpd` | ISC DHCP: диапазон, шлюз, DNS клиентов |
| `frr` | маршрутизация: интерфейсы, OSPF только по подтверждению |
| `nat` | шлюз: `ip_forward` + masquerade (firewalld или nftables) |
| `ufw` | межсетевой экран: порты SSH и выбранных служб |
| `firewalld` | межсетевой экран Fedora/ALT: порты всех модулей плана |
| **Веб и прокси** | |
| `nginx` | веб-сервер: свободный порт, server_name, `nginx -t` |
| `httpd` | Apache: пути/служба по дистрибутиву |
| `squid` | прокси 3128: ACL только для локальных подсетей |
| `haproxy` | балансировщик: frontend на свободном порту → локальный веб |
| **Файлы и хранилище** | |
| `samba` | SMB-каталог: секция в smb.conf между маркерами |
| `samba-dc` | контроллер домена AD (provision только с паролем) |
| `nfs-server` | экспорт каталога подсетям |
| `nfs-client` | монтирование NFS через systemd mount unit |
| `lvm` | PV/VG/LV по явным параметрам |
| `raid` | RAID через mdadm по явным дискам |
| `borg`, `restic` | установка и проверка систем бэкапа |
| **VPN, SSH, отказоустойчивость** | |
| `wireguard` | VPN: свободная подсеть и UDP-порт, ключи |
| `openvpn` | VPN-сервер: свободная подсеть, PKI командами |
| `sshd` | SSH: реальный порт, ограничения, `sshd -t` |
| `keepalived` | VIP/VRRP на свободном адресе |
| **Службы** | |
| `chrony` | NTP: разрешение локальным сетям |
| `rsyslog` | приём логов udp/tcp 514 |
| `postfix` | SMTP: myhostname/mynetworks через postconf |
| `mariadb` | СУБД: bind-address по LAN |
| `postgresql` | СУБД: кластер и служба |
| `redis` | хранилище: localhost, лимит памяти |
| `php-fpm` | пул PHP: порт или сокет |
| `docker` | контейнеры: daemon.json с лимитом логов |
| `podman` | контейнеры: установка и проверка |
| `ansible` | автоматизация: блок в ansible.cfg |
| `tftp` | TFTP-сервер (PXE, образы) |
| `vsftpd` | FTP-сервер: chroot, пассивный диапазон |
| `cups` | система печати |
| **Мониторинг** | |
| `prometheus` | сбор метрик: цели node_exporter |
| `node-exporter` | метрики машины |
| `grafana` | визуализация |
| `zabbix-agent` | агент Zabbix |
| **Домен и защита** | |
| `sssd` | вход в домен AD/LDAP |
| `fail2ban` | защита SSH от перебора |

Новый компонент = каталог `modules/<id>/module.py` с классом-наследником
`BaseModule` (`modules/base.py`). Ядро и TUI при этом не меняются.

## Безопасность

- IP и маршруты существующих интерфейсов не меняются;
- конфиги перезаписываются только через `BackupManager` (копия + манифест);
- перед применением показывается план и diff, требуется подтверждение;
- конфликты (занятый порт, второй DHCP, пересечение подсетей) видны заранее,
  критические блокируют применение;
- при провале проверки выполняется откат файлов, команд и состояния служб;
- пакеты при откате не удаляются (это может снести чужие зависимости).

## Требования

- Linux с systemd (Fedora, ALT Linux, Debian/Ubuntu и т.п.);
- Python 3.10+ (только стандартная библиотека);
- `iproute2`; для проверки конкретных модулей нужны их пакеты
  (`dnsmasq`, `nginx`, `frr`, `wireguard-tools`, `fail2ban`, `ufw`) и root;
- для TUI: терминал UTF-8 и модуль curses (в Fedora входит в python3;
  в ALT/Debian ставится отдельно: python3-curses).

## Тесты

```sh
python3 -m unittest discover -s tests -t .
```

Покрыто: парсеры discovery на реальных форматах вывода, модель топологии и
конфликты, выбор DHCP-диапазона, планы dnsmasq/wireguard/nginx/ufw, порядок
зависимостей, бэкап/восстановление, транзакционный откат deployment, разбор
DNS-пакетов.

## Структура

```
bin/ulim                     точка входа CLI/TUI
core/                        system, discovery, topology, engines, backup, logger, state
modules/<id>/module.py       компоненты (dnsmasq, nginx, frr, wireguard, fail2ban, ufw)
ui/                          curses TUI: app, dashboard, topology, module menu, config
tests/                       unittest
docs/architecture.md         архитектура и модель данных
```
