# VPN Orchestrator

VPN Orchestrator принимает IPv4-трафик клиентов на серверном интерфейсе WireGuard или AmneziaWG. Для выхода в интернет он выбирает первый рабочий VPN из списка и при отказе проверяет резервы. Поддерживаются WireGuard, AmneziaWG и Xray с TUN.

> **Клиенты могут выйти в интернет без VPN.** Если ни один туннель не отвечает или ни для одного не удалось настроить маршруты и NAT, сервис пытается использовать обычный маршрут из таблицы `main`. После восстановления VPN трафик возвращается в туннель.

[Исходный код](https://github.com/komsikov/vpn-orchestrator) · [Пример config.toml](https://github.com/komsikov/vpn-orchestrator/blob/master/config.example.toml) · [Документация](https://github.com/komsikov/vpn-orchestrator/tree/master/docs) · [Релизы](https://github.com/komsikov/vpn-orchestrator/releases)

## Выбор образа

Образ для `linux/amd64` на Alpine Linux содержит `wg`, `wg-quick`, `awg`, `awg-quick`, `xray`, `ip`, `nft`, `iptables`, `ping` и `curl`. Конфигурации и ключи монтируются с хоста.

| Тег | Что он обозначает |
| --- | --- |
| `sha-ad1bfda` | Сборка из коммита с поддержкой `proto 242`, используемая во всех примерах ниже |
| `master` | Сборка основной ветки |
| `nightly` | Ежедневная пересборка с обновлением внешних компонентов |
| `X.Y.Z` | Конкретная опубликованная версия |
| `latest` | Тег стабильного релиза, который может отставать от `master` |

Выберите один реестр. Для точного воспроизведения сборки закрепите образ по digest.

```bash
docker pull donakan/vpn-orchestrator:sha-ad1bfda
# Альтернатива в GitHub Container Registry
docker pull ghcr.io/komsikov/vpn-orchestrator:sha-ad1bfda
```

**При обновлении с `1.1.0`** сначала прочитайте раздел «Обновление и переход на proto 242» ниже. Старая версия при остановке могла очищать выделенные таблицы целиком.

## Подготовка хоста

Нужны Linux x86-64 и Docker. Контейнер управляет интерфейсами, маршрутами и NAT хоста через `--network host` и `NET_ADMIN`. Запускайте один экземпляр в сетевом пространстве имён.

Включите IPv4 forwarding на хосте и сохраните настройку после перезагрузки.

```bash
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-vpn-orchestrator.conf
sudo sysctl -p /etc/sysctl.d/99-vpn-orchestrator.conf
sysctl net.ipv4.ip_forward
```

Ожидаемое значение — `1`. В секции `[routing]` контейнера задайте `enable_ip_forward = false`. При `--network host` не передавайте `--sysctl net.ipv4.ip_forward=1`.

Подготовьте только используемые протоколы.

- **WireGuard.** Нужна поддержка WireGuard в ядре хоста. Если она собрана модулем, загрузите его командой `sudo modprobe wireguard`.
- **AmneziaWG.** Установите модуль ядра на хосте и выполните `sudo modprobe amneziawg`. Для загрузки при старте системы выполните `echo amneziawg | sudo tee /etc/modules-load.d/amneziawg.conf`. Проверьте модуль при ошибке `Unknown device type. Protocol not supported`.
- **Xray.** Для запуска Xray внутри контейнера проверьте `ls -l /dev/net/tun` и передайте устройство контейнеру. В конфиге Xray нужен TUN inbound с именем из `interface`. Одного SOCKS или HTTP inbound недостаточно. Сохраните обычный маршрут хоста по умолчанию для подключения к VPN-серверам.

## Минимальная конфигурация

В примере `wg0` уже поднят и виден на хосте. Клиенты используют подсеть `10.42.42.0/24`. Оркестратор поднимает исходящий `wg1` из файла `wireguard/wg1.conf`. Замените имена и подсеть на свои.

```text
vpn-orchestrator/
├── compose.yaml
├── config/
│   └── config.toml
├── wireguard/
│   └── wg1.conf
├── amnezia/           # при использовании AmneziaWG
│   └── awg0.conf
└── xray/              # при запуске Xray в контейнере
    └── config.json
```

Создайте `config/config.toml`.

```toml
[server]
interface = "wg0"
type = "wireguard"
subnet = "10.42.42.0/24"

[[upstream]]
name = "primary"
type = "wireguard"
interface = "wg1"
config_path = "/etc/wireguard/wg1.conf"
health_check_interval = 10
health_check_target = "1.1.1.1"
health_check_timeout = 3
failover_threshold = 3

[routing]
enable_ip_forward = false
route_table = 100

[nat]
masquerade = true
use_nftables = true
```

- Если оркестратор должен поднимать серверный `wg0`, добавьте `config_path = "/etc/wireguard/wg0.conf"` в `[server]` и положите файл в `wireguard/`. Без `config_path` серверный интерфейс должен быть поднят извне.
- Для серверного AmneziaWG задайте `type = "amneziawg"` и выберите свободное имя, например `awg10`. При управлении через оркестратор укажите `config_path = "/etc/amnezia/awg10.conf"` и смонтируйте каталог `amnezia/`.
- Для **каждого исходящего WG/AWG** укажите `Table = off` в секции `[Interface]` его файла `.conf`. Иначе quick может изменить основной маршрут хоста. Имя файла должно совпадать с именем интерфейса до расширения `.conf`.
- Образ использует заглушку `resolvconf`. Строки `DNS` в конфигурациях WG/AWG внутри контейнера не применяются. Настройте DNS на хосте или средствами Docker.
- Ограничьте доступ к файлам с приватными ключами. Все пути `config_path` указываются внутри контейнера.

### Резервные подключения

Добавьте в конец `config.toml` нужные блоки. Каждый блок `[[upstream]]` задаёт отдельный выход. Секция `[server]` остаётся одна.

```toml
[[upstream]]
name = "backup-awg"
type = "amneziawg"
interface = "awg0"
config_path = "/etc/amnezia/awg0.conf"
enabled = true

[[upstream]]
name = "backup-xray"
type = "xray"
interface = "tun0"
config_path = "/etc/xray/config.json"
health_check_target = "1.1.1.1"
enabled = true
```

Для 3x-ui сохраните клиентский JSON-профиль в `xray/config.json` и [настройте TUN по инструкции](https://github.com/komsikov/vpn-orchestrator/blob/master/docs/configuration.md#xray-и-3x-ui). Если Xray уже запущен на хосте, укажите имя его TUN в `interface` и пропустите `config_path`. В этом случае том `./xray` и устройство `/dev/net/tun` контейнеру не нужны.

Нужен хотя бы один включённый выход. Имена и интерфейсы включённых выходов должны быть уникальны. Не используйте интерфейс сервера как выход. `enabled = false` исключает выход из запуска, проверок, таблиц проб и метрик. Если поменялся только TOML, выполните `docker compose restart vpn-orchestrator`. Изменения томов или устройств в Compose применяйте через `docker compose up -d --no-deps vpn-orchestrator`.

## Маршрутизация и NAT

Выделите свободную таблицу `routing.route_table` для клиентов и следующие N таблиц для проб N включённых выходов. Для примера с `wg1` нужны таблицы 100 и 101, с обоими резервами — 100–103. Проверьте свой диапазон на хосте.

```bash
ip -4 rule show
for table in 100 101 102 103; do
  echo "Table $table"
  ip -4 -N route show table "$table"
done
```

Пустая таблица или сообщение `FIB table does not exist` допустимы. Таблицы 0 и 253–255 запрещены. Зарезервируйте приоритеты `ip rule` от 98 до 101.

| Приоритет | Назначение |
| --- | --- |
| 98 | Пробы через выходной интерфейс |
| 99 | Трафик с IP сервера через `main` |
| 100 | Трафик клиентов через выделенную таблицу |
| 101 | Блокировка обхода пустой клиентской таблицы |

Оркестратор помечает маршруты `proto 242`, правила — `protocol 242`. Зарезервируйте эту метку. При обнаружении чужих маршрутов в выделенном диапазоне запуск прерывается. Прямой выход при отказе VPN включается явным маршрутом в клиентской таблице.

Сервис управляет NAT и FORWARD через nftables. Он заменяет таблицу `ip vpn_orchestrator_nat` одной транзакцией. Одноимённая таблица без комментария `vpn-orchestrator` блокирует запуск в этом режиме. При `use_nftables = false` сервис создаёт правила iptables с `--comment vpn-orchestrator`. При `masquerade = false` настройте FORWARD и обратную маршрутизацию самостоятельно.

## Запуск через Docker Compose

Сохраните файл `compose.yaml` рядом с каталогами конфигурации. Для резервов, которые запускает оркестратор, раскомментируйте соответствующие тома. Для запуска Xray в контейнере также включите секцию `devices`.

```yaml
services:
  vpn-orchestrator:
    image: donakan/vpn-orchestrator:sha-ad1bfda
    network_mode: host
    cap_add:
      - NET_ADMIN
    # devices:
    #   - /dev/net/tun:/dev/net/tun
    volumes:
      - ./config:/etc/vpn-orchestrator:ro
      - ./wireguard:/etc/wireguard
      # - ./amnezia:/etc/amnezia
      # - ./xray:/etc/xray:ro
    environment:
      RUST_LOG: vpn_orchestrator=info
    restart: unless-stopped
    stop_grace_period: 2m
```

Запустите из каталога с `compose.yaml`.

```bash
docker compose config --quiet
docker compose pull vpn-orchestrator
docker compose up -d --no-deps vpn-orchestrator
docker compose ps
docker compose logs --tail=100 vpn-orchestrator
```

## Запуск через Docker CLI

Этот вариант заменяет Compose. Выполняйте команду из каталога с `config/` и `wireguard/`.

```bash
docker run -d \
  --name vpn-orchestrator \
  --network host \
  --cap-add NET_ADMIN \
  --restart unless-stopped \
  --stop-timeout 120 \
  -v "$PWD/config:/etc/vpn-orchestrator:ro" \
  -v "$PWD/wireguard:/etc/wireguard" \
  donakan/vpn-orchestrator:sha-ad1bfda
```

Для AmneziaWG добавьте перед именем образа `-v "$PWD/amnezia:/etc/amnezia"`. Для запуска Xray в контейнере добавьте `--device /dev/net/tun` и `-v "$PWD/xray:/etc/xray:ro"`. Чтобы выбрать другой конфиг, после имени образа укажите `-c /etc/vpn-orchestrator/custom.toml`.

```bash
docker logs --tail=100 vpn-orchestrator
```

## Проверка и диагностика

Найдите последнее событие выбора выхода и проверьте маршрут на хосте. При другом `route_table` замените `100` на свой номер.

```bash
ip -4 -N route show table 100
ip -4 rule show
ip -br addr
```

При выбранном `wg1` ожидается маршрут `default dev wg1 proto 242`. Если последним событием было `direct_fallback_enabled`, клиенты используют прямой выход. Проверьте доступ в интернет с клиентского устройства. Локальная проба через интерфейс не проверяет весь путь через FORWARD и NAT.

Для диагностики в Compose выберите команды, соответствующие вашим протоколам и настройкам NAT.

```bash
docker compose logs --tail=100 vpn-orchestrator
docker compose exec vpn-orchestrator wg show
docker compose exec vpn-orchestrator awg show
sudo nft list table ip vpn_orchestrator_nat
sudo iptables -S FORWARD
sudo iptables -t nat -S POSTROUTING
```

### Логи

По умолчанию логи идут в stdout. В `config.example.toml` задан `logging.file`. Уберите его для `docker logs` или смонтируйте `./logs:/var/log` для хранения файла на хосте. Ротацией управляют `max_size_mb` и `keep_mb`.

Для диагностики задайте `RUST_LOG: vpn_orchestrator=debug` в Compose и выполните `docker compose up -d --no-deps vpn-orchestrator`. `RUST_LOG` имеет приоритет над `logging.level`.

| Событие | Что произошло |
| --- | --- |
| `vpn_activated` | Выбран VPN для клиентского трафика |
| `vpn_failover_completed` | Подтверждена смена VPN или повторная активация |
| `vpn_verification_failed` | Проверка после применения маршрута не прошла |
| `vpn_backups_unreachable` | Два цикла без ответа резервов при доступном активном VPN |
| `direct_fallback_enabled` | Включён выход без VPN |
| `direct_fallback_failed` | Прямой выход не настроен, проверьте `routes_cleared` |
| `vpn_restored` | VPN восстановлен |
| `upstream_recovery_failed` | Ошибка восстановления, задержка в `retry_ms` |
| `xray_process_exited` | Завершился Xray, причина в `reason` |
| `cleanup_failed` | Ошибка очистки при остановке |

## Переключение и восстановление

WG/AWG проверяются через ping. В новой версии Xray проверяется через HTTPS даже при выключенном мониторинге. Старые сборки, включая `sha-ad1bfda`, используют ping, на который Xray может ответить локально при недоступном сервере.

При старте туннели запускаются параллельно. Сервис проверяет их в порядке конфигурации и выбирает первый выход, прошедший проверку и настройку маршрута и NAT. Повторной проверки при первом выборе нет. Медленные резервы продолжают запускаться в фоне.

После `failover_threshold` ошибок подряд сервис проверяет готовые VPN, включая текущий. Если кандидат доступен, сервис применяет маршруты и NAT и через секунду повторяет проверку. При неудаче он пытается вернуть прежний выход и проверяет следующих кандидатов. Если работает только один туннель, сервис может повторно активировать его.

При полном отказе сервис пытается настроить прямой выход и ищет VPN каждые 10 секунд. Если прямой маршрут недоступен, сервис пытается убрать свои клиентские маршруты и правила NAT. Задержка между неудачными попытками фонового восстановления каждого туннеля растёт от 5–10 до 150–300 секунд.

## Мониторинг и измерение скорости

Для базового переключения при отказе эти секции не нужны. Добавьте их в `config.toml` или измените существующие.

```toml
[monitoring]
enabled = true
health_targets = ["1.1.1.1", "8.8.8.8"]
health_interval = 15
health_timeout = 2
health_probe_count = 5
https_enabled = true
https_targets = ["https://1.1.1.1", "https://www.google.com"]
https_interval = 60
https_timeout = 10
ewma_alpha = 0.2
history_size = 1000
prometheus_enabled = false
prometheus_port = 9099

[monitoring.selector]
enabled = false
minimum_advantage = 0.10
consecutive_wins = 3
minimum_hold_secs = 180
cooldown_secs = 300

[speed_test]
enabled = false
url = "https://speed.cloudflare.com/__down?bytes=10000000"
interval = 300
timeout = 30
min_mbps = 0.0
```

- **Качество.** `monitoring.selector.enabled = true` разрешает выбор по доступности, задержке, потерям, разбросу RTT, HTTPS и истории. В примере требуется преимущество 10% в трёх циклах подряд, удержание 180 секунд и пауза 300 секунд между обычными переключениями.
- **Скорость.** `speed_test.enabled = true` включает загрузку бинарного файла по прямому URL (HTTP 200, от 100 000 байт). При `min_mbps = 0` результат только диагностический. Если скорость активного VPN ниже положительного порога, возможен переход на более быстрый с теми же ограничениями даже при выключенном селекторе качества. Учитывайте расход трафика.
- **Prometheus.** При включённом мониторинге задайте `prometheus_enabled = true`. Ограничьте доступ к порту на хосте, сервис слушает все IPv4-интерфейсы. Проверьте `curl http://127.0.0.1:9099/metrics`. Смотрите `vpn_selected` и `vpn_direct_fallback`.

## Обновление и переход на proto 242

Во время обновления связь через VPN может прерваться. Подключитесь к серверу независимым способом. Сохраните прежний файл Compose, конфигурацию и тег рабочего образа.

### Первое обновление с версии без меток

1. **До остановки** проверьте `ip -4 rule show`, все таблицы клиентов и проб старой версии, а также NAT. Команды приведены выше. Если видите чужие маршруты или правила в этих таблицах, выясните их назначение до остановки. Старая версия могла удалить их при выходе.
2. Обновите тег в `compose.yaml`. Выполните `docker compose config --quiet` и `docker compose pull vpn-orchestrator`.
3. Остановите контейнер командой `docker compose stop -t 120 vpn-orchestrator`. Проверьте `docker compose logs --tail=100 vpn-orchestrator`.
4. Снова проверьте таблицы, правила и NAT. После очистки допустимы `FIB table does not exist` для маршрутов и `No such file or directory` для удалённой таблицы nftables. Если остались немаркированные маршруты, выберите свободный диапазон или удалите только подтверждённые остатки. Проверьте также таблицу `ip vpn_orchestrator_nat` при nftables. Старые правила iptables без комментария сервис не удаляет.
5. Выполните `docker compose up -d --no-deps vpn-orchestrator`. Проверьте логи, `proto 242` в клиентской таблице при активном выходе и доступ с VPN-клиента.

Не очищайте все таблицы маршрутизации или firewall целиком. Вручную добавлять метки к старым маршрутам не требуется.

### Последующие обновления

После изменения тега образа в `compose.yaml` выполните команды по очереди. При ошибке остановитесь и проверьте логи.

```bash
docker compose config --quiet
docker compose pull vpn-orchestrator
docker compose stop -t 120 vpn-orchestrator
docker compose up -d --no-deps vpn-orchestrator
docker compose logs --tail=100 vpn-orchestrator
```

При запуске через Docker CLI используйте `docker stop -t 120 vpn-orchestrator`. После проверки очистки переименуйте остановленный контейнер командой `docker rename vpn-orchestrator vpn-orchestrator-old` и повторите `docker run` с новым образом. Не запускайте обе версии одновременно.

Для отката остановите новую версию, проверьте очистку и восстановите прежний файл Compose, конфигурацию и образ. Перед запуском старой версии убедитесь, что все её таблицы свободны от чужих записей.

По SIGTERM или SIGINT сервис останавливает задачи и дочерние процессы, очищает свои маршруты и правила, опускает созданные им интерфейсы. Увеличьте время остановки, если на очистку не хватает двух минут.

## Сборка из исходников

```bash
git clone https://github.com/komsikov/vpn-orchestrator.git
cd vpn-orchestrator
docker build --platform linux/amd64 -t vpn-orchestrator .
```

Dockerfile собирает Rust-бинарник на `rust:1-alpine`, устанавливает AmneziaWG Tools из исходников и Xray Core для x86-64. Базовый образ для запуска — `alpine:3.24`.

## Документация

- [Настройка подключений, маршрутизации и NAT](https://github.com/komsikov/vpn-orchestrator/blob/master/docs/configuration.md)
- [Эксплуатация, восстановление и диагностика](https://github.com/komsikov/vpn-orchestrator/blob/master/docs/operations.md)
- [Мониторинг, выбор VPN и метрики Prometheus](https://github.com/komsikov/vpn-orchestrator/blob/master/docs/monitoring.md)
- [Разработка и выпуск образов](https://github.com/komsikov/vpn-orchestrator/blob/master/docs/development.md)
