# Список изменений

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии по [SemVer](https://semver.org/lang/ru/).

## [0.2.1] — 2026-12-10

Аудит кода и исправление найденных дефектов. Новых возможностей нет:
изменения не меняют контракт модулей и формат конфигов.

### Исправлено

- `core/backup.py`: путь копии строился как `directory / str(src)` — для
  абсолютного пути это давало сам оригинал (копия «в себя»), а `..` выводил
  копию за каталог бэкапа. Теперь путь нормализуется и проверяется тестом.
- `core/packaging.py`: составные расширения (`.pkg.tar.zst`) не распознавались,
  поэтому локальный пакет Arch установить было нельзя; цепочка замен
  (`dpkg -i` → `apt-get install -f`) обрывалась на первой ошибке; выполнение
  команд переведено на `core.system.run` (единая точка, логирование, таймаут).
- `core/system.py`: значения секретных аргументов (`--adminpass=...`) попадали
  в DEBUG-лог; теперь маскируются. Добавлен `is_debian_family()` — в ALT тоже
  есть `apt-get`, поэтому судить о дистрибутиве по менеджеру пакетов нельзя.
- `core/cli.py`: `ulim plan --json` печатал `plan.settings` целиком, включая
  `samba-dc:admin_password`; секреты маскируются.
- `core/deployment_engine.py`: служба включалась не всегда (активная, но не
  включённая служба пропускалась); ошибки `systemctl` при откате игнорировались
  и отчёт «откат выполнен» мог быть ложным.
- `core/fleet.py`: `tar` вызывался напрямую без таймаута; в архив для узла
  попадал `conf/inventory.conf` с паролями — исключён.
- `core/topology.py`: `free_udp_port` не проверял верхнюю границу диапазона и
  возвращал занятый порт, если свободных нет (теперь `None`).
- `modules/base.py`: `status()` падал на конфиге с правами 600 (OSError);
  `prepare_apply` пересобирает файлы после установки пакетов — иначе
  дистрибутивные конфиги (samba, sssd, chrony, zabbix-agent) затирались блоком
  ULIM без дефолтов.
- `modules/wireguard`: при повторном применении публичные ключи брались из
  секции `[Peer]` (ключ собеседника), из-за чего сервер и клиент обменивались
  ключами и туннель не поднимался. Теперь публичный ключ выводится из своего
  приватного, существующие ключи не перевыпускаются.
- `modules/raid`, `modules/lvm`: `free_disks()` считал свободным диск с
  разделами без точек монтирования; пути из `--set` не сверялись с этим
  списком (риск уничтожить системный диск); добавлена проверка имён VG/LV и
  уровня RAID.
- `modules/squid`: в правиле стоял необъявленный ACL `localnet` — `squid -k
  parse` падал всегда, модуль нельзя было применить; `http_port` больше не
  дублируется во фрагменте.
- `modules/haproxy`: backend мог совпасть с собственным frontend (петля);
  порт frontend теперь публикуется для firewall-модулей.
- `modules/redis`, `modules/node-exporter`, `modules/samba`, `modules/samba-dc`:
  имя systemd-юнита выбирается по факту (redis/redis-server, smb/smbd,
  samba/samba-ad-dc), а не по менеджеру пакетов.
- `modules/mariadb`: health проверял 127.0.0.1:3306, хотя конфиг слушает
  LAN-адрес — корректный деплой откатывался.
- `modules/postfix`: `mynetworks` включал подсеть внешнего интерфейса, что
  делало сервер открытым релеем.
- `modules/openvpn`: повторный план выбирал новую VPN-подсеть (своя tun-подсеть
  уже занята) и переписывал конфиг; частично созданная PKI пересоздавала CA.
  Каталог ключей получает 700.
- `modules/sssd`: секция `[sssd]` дублировалась в существующем конфиге.
- `ui/app.py`: исключение в `apply()` давало `UnboundLocalError` и прятало
  настоящую ошибку.

### Добавлено

- `tests/test_regressions.py` — 13 тестов на перечисленные дефекты.

### Проверено

- `python3 -m compileall core modules ui tests bin` — без ошибок.
- Тесты: **95** (было 82).

## [0.2.0] — 2026-12-09

### Добавлено

- **Стенд из нескольких машин по SSH** (`core/inventory.py`, `core/remote.py`,
  `core/fleet.py`): INI-инвентарь узлов, ssh/scp без агента (пароль через
  `sshpass -e`/SSHPASS, ключи предпочтительно), удалённый discovery теми же
  парсерами, анализ стенда (общие подсети, дубли IP, разные маски, шлюз вне
  подсети), `deploy` — копия проекта на узел и локальный `apply` там же.
- **CLI**: `hosts`, `scan [--json]`, `deploy УЗЕЛ МОДУЛЬ [--dry-run]`,
  `pkg managers|install|file|query`.
- **TUI**: экран «Узлы стенда (SSH)».
- **Универсальный пакетный слой** (`core/packaging.py`): apt, dnf, yum, pacman,
  zypper, apk, xbps, eopkg, emerge; установка по имени и из локальных файлов
  `.rpm`, `.deb`, `.apk`, `.pkg.tar.*`, `.xbps`, `.eopkg`.
- **Цветная тема TUI**: 256 цветов при поддержке, секции, статусы, цветной diff,
  ASCII-баннер ULIM.
- **Каталог модулей вырос с 6 до 42**: bind, dhcpd, httpd, squid, chrony,
  rsyslog, samba, sshd, nat, podman, nfs-server, mariadb, firewalld,
  keepalived, haproxy, vsftpd, nfs-client, php-fpm, prometheus, node-exporter,
  grafana, redis, postfix, tftp, zabbix-agent, postgresql, cups, docker,
  ansible, borg, restic, raid, lvm, openvpn, sssd, samba-dc.
- Опасные модули (`raid`, `lvm`, `samba-dc`, `openvpn`-PKI) без явных параметров
  (`--set`) только показывают найденное и точные команды.
- `--set МОДУЛЬ:КЛЮЧ=ЗНАЧЕНИЕ` для пересборки плана модуля.

### Исправлено

- `nginx`: каталог `include` выбирается из `http{}`-контекста `nginx.conf`
  (ALT: `sites-enabled.d`, Fedora: `conf.d`), health проверяет LAN-адрес.
- `DeploymentEngine`: служба не перезапускается, если ничего не изменилось.
- Устойчивое декодирование вывода `rpm` (`errors=replace`).
- `.deb` на rpm-системе без `dpkg`/`alien` честно отклоняется.
- `fleet`: link-local шлюз IPv6 (`fe80::`) не считается ошибкой.
- `TUI`: отсутствие модуля `curses` (ALT/Debian) даёт понятное сообщение вместо
  traceback.

### Проверено

- Тесты: **82** (unittest), включая парсеры discovery, топологию, планы
  модулей, зависимости, бэкап/откат, DNS-пакеты, стенд и пакетный слой.
- На ВМ ALT Linux 11.1.1 (VirtualBox, ULIM-TEST): discovery/topology/планы
  всех модулей; реальный `apply nginx` → HTTP 200 и идемпотентный повтор;
  автоматический откат при провале health; `deploy` по SSH с хоста; TUI.

## [0.1.0] — 2026-12-09

Первая версия: Network Discovery, Topology Engine, Configuration/Deployment/
Validation Engine, 6 модулей (dnsmasq, nginx, frr, wireguard, fail2ban, ufw),
TUI на curses и CLI.
