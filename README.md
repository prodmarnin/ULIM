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

## Модули

| Модуль | Что настраивает |
|---|---|
| `dnsmasq` | DNS + DHCP: LAN-интерфейс, подсеть, свободный диапазон, upstream DNS, конфликты с существующим DHCP/резолвером |
| `nginx` | веб-сервер: свободный порт, server_name, root, проверка `nginx -t` |
| `frr` | маршрутизация: интерфейсы, OSPF только по подтверждению (`--set frr:enable_ospf=true`) |
| `wireguard` | VPN: свободная подсеть и UDP-порт, ключи, серверный и клиентский конфиг |
| `fail2ban` | защита SSH: реальный порт sshd, jail с параметрами |
| `ufw` | межсетевой экран: порты SSH и выбранных служб, конфликт с firewalld |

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
- для TUI: терминал UTF-8 (curses из стандартной библиотеки).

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
