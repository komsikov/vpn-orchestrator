# Мониторинг и метрики

`[monitoring]` добавляет multi-target ICMP, HTTPS-пробы, EWMA, selector и Prometheus. Обычный failover работает независимо от `monitoring.selector.enabled`.

```toml
[monitoring]
enabled = true
health_targets = ["1.1.1.1", "8.8.8.8"]
health_interval = 15
health_timeout = 2
health_probe_count = 5
https_enabled = true
https_targets = [
  "https://www.youtube.com/generate_204",
  "https://chatgpt.com/",
  "https://www.instagram.com/",
  "https://web.telegram.org/",
]
https_interval = 60
https_timeout = 10
ewma_alpha = 0.2
history_size = 1000
quality_enabled = false
quality_url = "https://speed.cloudflare.com/__down?bytes=5000000"
quality_interval = 300
quality_timeout = 30
prometheus_enabled = false
prometheus_port = 9099

[monitoring.selector]
enabled = false
minimum_advantage = 0.10
consecutive_wins = 3
minimum_hold_secs = 180
cooldown_secs = 300

[monitoring.scoring]
availability_weight = 0.35
latency_weight = 0.25
loss_weight = 0.15
jitter_weight = 0.15
http_weight = 0.10
latency_max_ms = 500.0
jitter_max_ms = 20.0
healthy_threshold = 75.0
degraded_threshold = 40.0
fast_weight = 0.90
historical_weight = 0.10
```

`monitoring.enabled` по умолчанию `false`. Интервалы и таймауты выражены в секундах. `minimum_advantage` — доля, поэтому `0.10` означает 10%. При полном отказе ICMP-целей состояние `UNHEALTHY` независимо от сглаженного score. Emergency failover не ждёт cooldown.

ICMP-пробы выполняются последовательно в отдельной фоновой задаче. Интерфейс, активный в начале цикла, проверяется последним, чтобы результаты его проб поступали в расчёт сразу после измерения. Поле `health_probe_age_secs` показывает время с окончания последней пробы данного интерфейса. Независимая проверка активного VPN не ждёт завершения цикла. Следующий ICMP-цикл начинается не раньше `health_interval` от старта предыдущего и только после его завершения.

Перед применением маршрута сервис отменяет текущие циклы ICMP и замеров скорости. Результаты, которые селектор ещё не обработал, отбрасываются. Это исключает обратное переключение по данным, собранным до смены выхода. Новые циклы запускаются по обычному расписанию.

HTTPS-пробы запускаются в фоне, максимум 16 запросов одновременно. Следующий HTTPS-цикл начинается после завершения предыдущего. Запросы отправляются только после успешного запуска upstream и подготовки маршрута проб. Пропуск не меняет число недоступных целей и не вызывает `https_probe_restored`. Для расчёта возраста и доли успешных проб за пять минут используется время завершения каждого запроса. В debug-логе отказ содержит сообщение curl либо HTTP-код.

Проба делает HTTP `HEAD` и подтверждает достижимость URL: ответы HTTP 2xx–4xx считаются успешными, поскольку 401/403 часто требуют авторизации или браузерной сессии и сами по себе не означают отказ VPN. HTTP 5xx и ошибки curl считаются отказом.

`quality_enabled` даёт диагностическую загрузочную пробу. Если включён `[speed_test]`, мониторинг использует его измерение и не запускает отдельную quality-загрузку. Оба режима загрузочных проб выполняются последовательно в общей фоновой задаче. Одновременно работает не больше одного загрузочного цикла. При включённом мониторинге первая загрузка ждёт первого ICMP-результата, чтобы пропустить недоступные интерфейсы. Если процесс curl не завершился через секунду после настроенного таймаута, сервис останавливает его и переходит к следующей пробе.

Замер — средняя скорость **одного HTTP-соединения до заданного URL**, а не максимальная скорость VPN. Многопоточный Speedtest на телефоне и этот замер могут значительно различаться. Ответ должен иметь HTTP 200, не менее 100 000 байт и не быть текстом, JSON или XML; редиректы отклоняются, задавайте прямой URL файла. Невалидный ответ не участвует в переключении.

Событие `download probe diagnostics` содержит URL, HTTP-код, объём ответа, тип содержимого, удалённый IP, скорость в байтах/с и тайминги DNS/TCP/TLS/первого байта/всей загрузки. Оно записывается и при ошибке curl, чтобы отличать медленную передачу от задержки соединения или ответа сервера.

## Диагностические логи

На INFO при запуске записываются действующие настройки: `selection_config`,
`monitoring_config` и `upstream_health_config`. Они содержат порог скорости,
параметры selector, веса scoring и параметры health-check.

Если активный VPN отвечает на ICMP, а все ICMP-пробы включённых резервов
завершаются неудачей два цикла подряд, монитор пишет одно предупреждение
`vpn_backups_unreachable`. Когда хотя бы один резерв снова отвечает,
монитор пишет `vpn_backup_reachable` и может сигнализировать о следующем
отказе. Эти события доступны при включённом `[monitoring]` и пригодны для
оповещений из системы сбора логов.

Для подробного разбора выбора upstream задайте `level = "debug"` в `[logging]`:

- `upstream_score` — метрики каждого upstream, доступность за 5/30 минут,
  RTT, потери, jitter, HTTPS, скорость и возраст ICMP/HTTPS-проб.
  `raw_score` — оценка до сглаживания, `ewma_score` определяет состояние,
  `final_score` используется selector с учётом истории. `download_mbps`
  служит диагностикой и в этот score не входит.
- `selector_blocked` — причина отказа от переключения: отключённый selector,
  отсутствие измерений/кандидатов, cooldown, minimum hold или недостаточное
  преимущество. Для ожидания таймера указывается `remaining_secs`.
- `speed_switch_skipped` — диагностический режим (`min_mbps = 0`), отсутствие
  замера активного канала, достаточная скорость или отсутствие более быстрого кандидата.

Контекст `selector{source="health_score"}` или `selector{source="download_speed"}`
различает два механизма выбора; `vpn_switch_requested` также содержит `source`.
Успешное переключение по решению селектора отмечается `vpn_switch_verified`.
Аварийный поиск пишет `vpn_failover_started` и затем `vpn_failover_completed`
либо `vpn_failover_failed`. В `vpn_failover_completed` поле `action="reactivation"`
означает повторную активацию того же выхода, а `action="switch"` — смену
выхода. Поля `from` и `to` содержат имена upstream.

В обоих случаях `verification="post_activation_ping"` подтверждает ответ
на отдельный ping до `health_check_target` через интерфейс кандидата после
применения маршрута и NAT. Локальный ping идёт через таблицу проб.
Клиентский путь через FORWARD/NAT и доступность HTTPS он не проверяет.
При отказе пишется `vpn_verification_failed`. Кандидат не становится
подтверждённым выходом, событие об успешном восстановлении не выдаётся.

## Prometheus

При `monitoring.enabled = true` и `prometheus_enabled = true` endpoint доступен на `http://<host>:9099/metrics` на всех IPv4-интерфейсах. Ограничьте доступ внешним firewall. Отключённые upstream в метрики не попадают.

| Метрика | Значение |
| --- | --- |
| `vpn_up{vpn}` | 1, если хотя бы одна ICMP-цель ответила в последнем цикле; 0, если ни одна. До первой пробы отсутствует. |
| `vpn_selected{vpn}` | 1 для активного клиентского VPN; при direct fallback все значения 0. |
| `vpn_direct_fallback` | 1, если клиентский маршрут использует основной интерфейс без VPN. |
| `vpn_probe_age_seconds{vpn}` | Возраст последнего завершённого ICMP-цикла. |
| `vpn_latency_ms{vpn}` | EWMA среднего RTT всех ответов текущих проб. При полном отказе последнего цикла отсутствует. |
| `vpn_rtt_stddev_ms{vpn}` | EWMA `mdev` ping, то есть разброс RTT внутри пробы. |
| `vpn_packet_loss_ratio{vpn}` | EWMA потерь в долях 0–1. |
| `vpn_http_success_ratio{vpn}` | Доля успешных HTTPS-проб за последние пять минут. |
| `vpn_download_mbps{vpn}` | Последняя успешная настроенная загрузочная проба. |
| `vpn_score{vpn}` | Оценка selector 0–100; экспортируется только при включённом selector. |

Практические условия alert: `vpn_direct_fallback == 1` показывает выход без VPN; `max(vpn_up) == 0` — отсутствие ответов от всех проверенных VPN; `sum(vpn_selected) == 0 and vpn_direct_fallback == 0` — клиентский выход не настроен. Учитывайте `vpn_probe_age_seconds`: старые измерения не говорят о текущем состоянии.

Удалённые метрики при обновлении: `vpn_latency_p95_ms`, `vpn_availability_5m`, `vpn_consecutive_failures`. `vpn_jitter_ms` переименована в `vpn_rtt_stddev_ms`, `vpn_quality_mbps` — в `vpn_download_mbps`; `vpn_packet_loss_ratio` теперь доля, а не проценты.
