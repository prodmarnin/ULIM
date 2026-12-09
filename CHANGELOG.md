# Список изменений

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии по [SemVer](https://semver.org/lang/ru/).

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
