# Развёртывание

## Docker

[Руководство для Docker Hub](docker.md) содержит подготовку хоста, минимальный TOML, варианты запуска через Compose и Docker CLI, диагностику и [переход на `proto 242`](docker.md#обновление-и-переход-на-proto-242).

## systemd

Выполните [установку на Linux](../README.md#установка-на-linux) до шага ручного запуска. Проверьте конфиг `/etc/vpn-orchestrator/config.toml`, свободные таблицы и приоритеты правил. Если интерфейсом сервера управляет другой сервис, обеспечьте запуск оркестратора после появления интерфейса в состоянии UP. Для `wg-quick@wg0.service` можно добавить его в `After=` и `Wants=`.

Чтобы видеть логи в journal, уберите `file` из `[logging]`. В примере уровень логирования задаёт `RUST_LOG`. Для использования `logging.level` удалите строку `Environment=RUST_LOG=...`.

Создайте файл `/etc/systemd/system/vpn-orchestrator.service`.

```ini
[Unit]
Description=VPN orchestrator
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/vpn-orchestrator -c /etc/vpn-orchestrator/config.toml
Environment=RUST_LOG=vpn_orchestrator=info
Restart=on-failure
RestartSec=5
TimeoutStopSec=120s

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-orchestrator
sudo systemctl status vpn-orchestrator
sudo journalctl -u vpn-orchestrator -n 100 --no-pager
```

Проверьте [клиентский маршрут и NAT](operations.md#диагностика). После изменения TOML выполните `sudo systemctl restart vpn-orchestrator`. При изменении unit-файла сначала выполните `sudo systemctl daemon-reload`. Увеличьте `TimeoutStopSec`, если сервис не успевает завершить очистку за две минуты.

## Обновление под systemd

1. Подготовьте независимый доступ к хосту, сохраните текущий бинарник и конфигурацию. Заранее соберите новую версию командой `cargo build --release --locked`.
2. **До остановки** проверьте [выделенные таблицы, правила и NAT](operations.md#диагностика). Версия без меток `proto 242` могла очистить таблицы целиком. Если в них есть чужие записи, сначала выясните их назначение.
3. Выполните `sudo systemctl stop vpn-orchestrator`. Проверьте журнал и оставшиеся правила, маршруты и NAT. Разберите [конфликты ресурсов](configuration.md#владение-ресурсами-и-обновление) до запуска новой версии.
4. Установите бинарник командой `sudo install -Dm755 target/release/vpn-orchestrator /usr/local/bin/vpn-orchestrator` и выполните `sudo systemctl start vpn-orchestrator`.
5. Проверьте статус, выбранный выход, метку `proto 242` у клиентского маршрута и доступ в интернет с клиентского устройства.

## Веб-панель

Для управления профилями устройств и исходящими туннелями на хосте установите панель отдельной службой systemd. Для контейнеров используйте [Docker Compose с панелью](admin.md#docker-compose). Подготовка входящего WireGuard-интерфейса, настройка учётной записи и подключение через SSH описаны в [руководстве по установке веб-панели](admin.md).
