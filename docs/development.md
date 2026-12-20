# Разработка

## Структура

```
src/
├── main.rs            — CLI, запуск и graceful shutdown
├── config.rs          — TOML и валидация
├── server.rs          — серверный WG/AWG-интерфейс
├── routing.rs         — policy routing
├── nat.rs             — nftables/iptables
├── util.rs            — сетевые утилиты и QuickInterface для WG/AWG
├── monitor.rs         — пробы, selector и Prometheus
└── upstream/
    ├── mod.rs         — Upstream, выбор выхода и восстановление
    └── xray.rs        — управление дочерним процессом Xray и его диагностика
```

Серверный и исходящие интерфейсы WG/AWG используют общий `QuickInterface`. Настройки проверки доступности хранятся в `Upstream`. WG/AWG используют ping. Для Xray оркестратор проверяет состояние управляемого процесса, затем вызывает общую `monitor::https_probe` через TUN.

Порядок включённых выходов задаёт `Config::enabled_upstreams`. Этот порядок связывает таблицы проб, фоновые задачи и метрики. При выборе прямого маршрута учитывайте и отключённые интерфейсы, чтобы случайно не направить трафик через один из них.

## Добавление протокола

1. Добавьте тип в `UpstreamType` и выберите обработчик в `Upstream::new`.
2. Если протокол требует отдельного управления, добавьте вариант в `UpstreamKind` и реализацию в `src/upstream/<type>.rs`.
3. Подключите запуск и остановку в `Upstream::start` и `Upstream::stop`. В `Upstream::health_check` и фоновом мониторинге выберите пробы, проверяющие доступность через этот протокол. Укажите тип контрольной пробы в `Upstream::verification`.
4. Добавьте проверку конфигурации и сценарные тесты для запуска, failover и очистки.

## Проверки

```bash
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --locked
python3 tests/regression.py
```

Сценарные тесты подменяют сетевые утилиты и Xray во временной директории и не меняют сеть хоста. Для проверяемого процесса они задают `NO_COLOR=1`, чтобы ANSI-коды не мешали проверять поля логов. Они покрывают failover, запуск без доступного VPN, отключённый NAT, переключение по скорости, откат ошибок маршрутизации и исключение отключённого upstream. Fake Xray с exit 23 проверяет общий backoff при одновременных источниках recovery, доступность stderr, независимость active health-check и сброс после подтверждённого восстановления. Модульные тесты без ожидания реального времени проверяют рост до потолка, границы jitter и насыщение счётчика отказов.

### Проверка веб-панели

Используйте Python 3.11+ с `venv` и Node.js с npm. Python-тесты работают с временными конфигами и подменяют системные команды. Браузерные тесты в Chromium загружают локальные файлы и перехватывают запросы API. Проверяются размеры окна 1280 и 390 пикселей.

```bash
bash -n admin/install.sh
python3 -m venv target/admin-venv
target/admin-venv/bin/python -m pip install --only-binary=:all: -r admin/requirements.txt
target/admin-venv/bin/python -B -m unittest discover -s tests -p test_admin.py
node --check admin/static/app.js
npm install --prefix target/admin-browser --no-save --ignore-scripts --no-audit --no-fund playwright@1.65.1
target/admin-browser/node_modules/.bin/playwright install --only-shell chromium
NODE_PATH="$PWD/target/admin-browser/node_modules" node tests/admin_ui.cjs
```

Из корня репозитория выполните `bash tests/admin_install.sh` для проверки установки в одноразовом Debian 12 с Docker. Сценарий загружает пакеты, проверяет права доступа и unit-файлы, выполняет вход через Waitress и запрос состояния через Unix-сокет с `systemd-socket-activate`. Контейнер запускается без `NET_ADMIN`. Для полной проверки реальных служб и применения профилей нужна отдельная Linux-ВМ с systemd, WireGuard и AmneziaWG.

Команда `python3 -B tests/admin_compose.py` из корня проекта проверяет Docker Compose. Тест собирает оба варианта, проверяет CLI обычного образа, вход, смену выхода, откат при отказе Rust и остановку контейнеров. Он создаёт отдельный проект, использует временные конфиги и подменяет сетевые команды. Контейнеры запускаются с `network_mode: none` без `NET_ADMIN`. Для сборки образов нужен доступ к реестру и источникам зависимостей.

В обоих вариантах `admin/web.py` отправляет JSON-запросы через Unix-сокет. Операции с конфигами и откат реализованы в `admin/helper.py`. В нативной установке запрос запускает systemd, а `SystemdService` управляет службой. В контейнере `admin/managed.py` принимает запросы на сокете и запускает Rust как дочерний процесс через `ChildService`. Сборка `managed` используется в Compose с панелью. Последняя стадия `standalone` сохраняет обычный образ без Python и панели для публикации.

## GitHub Actions

[Workflow CI](../.github/workflows/ci.yml) запускается при push в `master`, pull request в `master`, отправке тега `v*.*.*`, публикации GitHub Release (включая prerelease), ежедневно в 11:39 UTC и вручную через `workflow_dispatch`. Повторный запуск для того же PR отменяет предыдущий. Сборку с публикацией новый push не прерывает.

1. Задача `Rust checks` на Ubuntu проверяет размер описания Docker Hub и выполняет проверки проекта без sudo.
2. Задача `Admin panel` параллельно проверяет обработчик, HTTP API, интерфейс в Chromium и установку с активацией через Unix-сокет в Debian.
3. Задача `Docker Compose` проверяет контейнеры с панелью и без неё.
4. Задача `Docker image` после всех проверок собирает корневой Dockerfile для `linux/amd64`. В PR и при ручном запуске из другой ветки выполняется только сборка. Для `master` и тегов `v*` одна сборка публикуется в GHCR и Docker Hub. Оба образа подписываются cosign по digest через GitHub OIDC.
5. После подписи в зависимости от события могут запускаться отдельные задачи обновления описания Docker Hub и инструкций в GitHub Release.

GHCR использует `GITHUB_TOKEN`. Репозиторию нужна запись в соответствующий пакет. Для Docker Hub добавьте в GitHub → Settings → Secrets and variables → Actions два секрета репозитория. В `DOCKERHUB_USERNAME` укажите логин Docker Hub, в `DOCKERHUB_TOKEN` — токен с правом записи в `donakan/vpn-orchestrator`. В PR они не используются. Без этих секретов публикация образа завершится ошибкой авторизации.

Версии Actions закреплены по полным SHA. При обновлении меняйте SHA и версию в комментарии и проверяйте workflow командой `actionlint .github/workflows/ci.yml`.

## Публикация образов

Push в `master` обновляет теги `master` и `sha-<короткий SHA>`. Ежедневная сборка добавляет `nightly`, заново выполняет слои Dockerfile и подтягивает базовые образы. Внешние инструменты могут измениться при том же коммите. Для точного воспроизведения укажите digest.

Для выпуска выберите ещё не использованный номер версии. Отправьте изменения в GitHub и создайте тег на коммите выпуска. В примере используется условная версия `1.2.3`.

```bash
git tag v1.2.3
git push origin v1.2.3
```

Стабильный тег `v1.2.3` даёт теги образа `v1.2.3`, `1.2.3`, `1.2`, `latest` и `sha-<короткий SHA>`. Предварительный выпуск не обновляет `1.2` и `latest`. После успешной публикации образ можно скачать из любого из двух реестров.

```bash
docker pull donakan/vpn-orchestrator:1.2.3
docker pull ghcr.io/komsikov/vpn-orchestrator:1.2.3
```

При публикации GitHub Release с тегом `v*` запускается отдельный прогон CI. После подписи задача `Release image instructions` вставляет в текст релиза команды `docker pull` для обоих реестров. Повторный запуск меняет только блок между HTML-комментариями `vpn-orchestrator:docker`. Только эта задача получает `contents: write`. Образы хранятся в реестрах, архивы в Assets не загружаются. Черновик Release не запускает сборку. Сам push тега не редактирует текст релиза. Для нового релиза тег должен включать актуальный workflow.

## Описание Docker Hub

[docs/docker.md](docker.md) — единый источник инструкции в проекте и полного описания `donakan/vpn-orchestrator`. Для ручной публикации скопируйте Markdown целиком. Используйте абсолютные ссылки на GitHub, чтобы они открывались и в Docker Hub. При смене рекомендуемой сборки обновите примеры в этом файле и в [README](../README.md).

CI проверяет размер файла до сборки. Допустимо от 1 до 25 000 байт в UTF-8. Локально проверьте `wc -c docs/docker.md`, варианты Compose через `docker compose -f compose.yaml config --quiet`, соответствие примеров конфигурации и ссылки.

### Как включить синхронизацию

1. Создайте отдельный персональный токен Docker Hub для пользователя из `DOCKERHUB_USERNAME`. Для изменения описания [dockerhub-description v5](https://github.com/peter-evans/dockerhub-description/tree/1b9a80c056b620d92cedb9d9b5a223409c68ddfa#action-inputs) требует права `Read, Write, Delete`. Токен сборки `DOCKERHUB_TOKEN` оставьте с прежними правами.
2. Добавьте токен в секрет репозитория `DOCKERHUB_DESCRIPTION_TOKEN`. Без этого секрета задача выводит уведомление и пропускает синхронизацию.
3. После попадания workflow в `master` дождитесь успешного push в эту ветку или выберите GitHub → Actions → CI → Run workflow → `master`. Ручной запуск также пересоберёт и опубликует образ.
4. Проверьте задачу `Docker Hub description`. Она передаёт содержимое `docs/docker.md` из собранного коммита и сохраняет краткое описание. Следующая синхронизация перезапишет ручные изменения полного описания.

Задача выполняется только в `komsikov/vpn-orchestrator` после успешной публикации и подписи образов. PR, теги, GitHub Release и ежедневные сборки описание не меняют. Для отключения удалите секрет `DOCKERHUB_DESCRIPTION_TOKEN` и отзовите выделенный токен в Docker Hub.
