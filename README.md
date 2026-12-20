# vpn-orchestrator

VPN-оркестратор направляет IPv4-трафик клиентов серверного WireGuard или AmneziaWG через один из исходящих туннелей WireGuard, AmneziaWG или Xray TUN. На старте сервис выбирает первый рабочий выход в порядке конфигурации. Затем проверяет активный VPN и при отказе ищет доступный туннель. Дополнительно можно включить выбор по качеству или скорости и экспорт метрик в Prometheus.

> **Возможен выход в интернет без VPN.** Если ни один туннель не отвечает или ни для одного не удалось применить маршрут и NAT, сервис пытается направить клиентов через обычный интернет-интерфейс сервера.

## Схема работы

```
[VPN-клиенты] → серверный WG/AWG-интерфейс → vpn-orchestrator
                                                   │
                         ┌─────────────────────────┴─────────────────────────┐
                         ▼                                                   ▼
              активный upstream VPN                              все VPN недоступны
              wgX / awgX / tunX                                  direct fallback через main
                         │                                                   │
                         └──────────────────────► интернет ◄─────────────────┘
```

Трафик из `server.subnet` использует отдельную таблицу маршрутизации. Она ведёт на активный VPN или, при прямом выходе, на обычный маршрут по умолчанию из `main`. После восстановления VPN сервис проверяет туннель и возвращает в него клиентский трафик.

## Быстрый старт

**Перед обновлением старой версии** прочитайте [порядок перехода на метки маршрутов `proto 242`](docs/docker.md#обновление-и-переход-на-proto-242). Старая версия при остановке могла очистить выделенные таблицы целиком.

### Docker

[Инструкция для Docker и Docker Compose](docs/docker.md) содержит готовый текст для Docker Hub. Там есть минимальный `config.toml`, настройка хоста, команды запуска и диагностика. Пример для `linux/amd64` использует сборку с поддержкой `proto 242`.

```bash
docker pull donakan/vpn-orchestrator:sha-ad1bfda
```

Включите IPv4 forwarding на хосте и задайте `enable_ip_forward = false` в `[routing]`. Для вывода в `docker logs` уберите `file` из `[logging]` полного примера.

### Установка на Linux

Нужны Rust с Cargo для сборки, права на управление сетью для запуска, `iproute2` с поддержкой `ip -N` и `ip rule ... protocol`, `ping` и при включённом NAT — `nft` или `iptables`. Для Xray, HTTPS-проб и замеров скорости установите `curl` и корневые сертификаты. Для используемых протоколов подготовьте утилиты из таблицы ниже, поддержку WG/AWG в ядре хоста и `/dev/net/tun` для Xray.

```bash
cargo build --release --locked
sudo install -Dm755 target/release/vpn-orchestrator /usr/local/bin/vpn-orchestrator
sudo install -d /etc/vpn-orchestrator
sudo cp -n config.example.toml /etc/vpn-orchestrator/config.toml
sudoedit /etc/vpn-orchestrator/config.toml
```

Перед запуском проверьте [конфигурацию](docs/configuration.md).

1. Поднимите серверный интерфейс заранее или укажите `server.config_path`. Задайте IPv4-подсеть клиентов.
2. Оставьте хотя бы один включённый `[[upstream]]`. В [полном примере](config.example.toml) включены два AmneziaWG. Замените их своими подключениями. Для каждого исходящего WG/AWG задайте `Table = off` в `[Interface]` файла `.conf`.
3. Выделите свободные таблицы для клиентов и проб. При `route_table = 100` и двух включённых выходах нужны таблицы 100–102. Зарезервируйте приоритеты `ip rule` 98–101.

Запустите один экземпляр вручную или [настройте systemd](docs/deployment.md#systemd).

```bash
sudo /usr/local/bin/vpn-orchestrator -c /etc/vpn-orchestrator/config.toml
```

## Веб-панель

Через панель можно выпускать и отзывать клиентские профили WireGuard, проверять состояние сервиса, добавлять и заменять исходящие конфиги WireGuard и AmneziaWG. Для панели нужен входящий WireGuard. Выберите один способ запуска на сервере.

| Вариант | Только оркестратор | Оркестратор с панелью |
| --- | --- | --- |
| Linux с systemd | [Установка службы](docs/deployment.md) | [Установка панели на хост](docs/admin.md#установка-на-хосте) |
| Docker Compose | [Обычный образ](docs/docker.md) или `docker compose -f docker-compose.standalone.yml up -d --build` | [Подготовка конфигов и пароля](docs/admin.md#docker-compose), затем `docker compose up -d --build` |

Оба варианта используют один формат `config.toml` и одни и те же профили VPN. Команды Compose выполняются из корня репозитория после подготовки хоста. Не запускайте несколько экземпляров на одних интерфейсах.

## Документация

- [Конфигурация и маршрутизация](docs/configuration.md) — все секции TOML, `enabled = false`, NAT, таблицы и WG/Xray-конфиги.
- [Эксплуатация](docs/operations.md) — failover, прямой fallback, логи и диагностика.
- [Мониторинг и метрики](docs/monitoring.md) — ICMP/HTTPS/speed-пробы, selector, Prometheus и alerts.
- [Развёртывание](docs/deployment.md) — systemd.
- [Docker](docs/docker.md) — образ, подготовка хоста, тома, compose и особенности конфигурации.
- [Разработка](docs/development.md) — устройство кода, добавление протокола и проверки.

## Поддерживаемые upstream-протоколы

| Тип | Бинарник | Интерфейс |
| --- | --- | --- |
| `wireguard` | `wg`, `wg-quick` | `wgX` |
| `amneziawg` | `awg`, `awg-quick` | `awgX` |
| [Xray / 3x-ui](docs/configuration.md#xray-и-3x-ui) | `xray`, `curl` и корневые сертификаты | `tunX` |

Сервис поддерживает только IPv4. При указании IPv6-подсети проверка конфигурации завершится ошибкой.
