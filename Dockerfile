# ── Stage 1: сборка ──────────────────────────────────────────
FROM rust:1-alpine AS builder

WORKDIR /build
RUN apk add --no-cache musl-dev

# Кэшируем зависимости
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && \
    cargo build --release --locked && rm -rf src

# Копируем исходники и собираем бинарник
COPY src/ src/
RUN touch src/main.rs && cargo build --release --locked

# ── Stage 2: рантайм ────────────────────────────────────────
FROM alpine:3.24 AS runtime

# Базовые сетевые утилиты + WireGuard + unzip (для Xray)
RUN apk add --no-cache \
        iproute2 \
        iptables \
        nftables \
        iputils-ping \
        curl \
        ca-certificates \
        unzip \
        wireguard-tools

# AmneziaWG (awg + awg-quick) — сборка из исходников
RUN apk add --no-cache git make gcc musl-dev linux-headers bash \
    && git clone https://github.com/amnezia-vpn/amneziawg-tools.git /tmp/awg-tools \
    && cd /tmp/awg-tools/src && make && make install \
    && cd / && rm -rf /tmp/awg-tools \
    && apk del git make gcc musl-dev

# Xray (Go — статическая линковка, работает на musl)
RUN test "$(apk --print-arch)" = x86_64 \
    && curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip" -o /tmp/xray.zip \
    && unzip /tmp/xray.zip -d /usr/local/bin xray \
    && chmod +x /usr/local/bin/xray \
    && rm /tmp/xray.zip

COPY --from=builder /build/target/release/vpn-orchestrator /usr/local/bin/vpn-orchestrator

# busybox resolvconf падает при вызове из awg-quick/wg-quick.
# Ставим заглушку вместо системного resolvconf.
RUN printf '#!/bin/sh\nexit 0\n' > /usr/bin/resolvconf && \
    chmod +x /usr/bin/resolvconf

# Конфиги монтируются извне
VOLUME ["/etc/vpn-orchestrator", "/etc/wireguard", "/etc/amnezia", "/etc/xray"]

ENTRYPOINT ["vpn-orchestrator"]
CMD ["-c", "/etc/vpn-orchestrator/config.toml"]

# Только для Compose с панелью. Worker и Rust работают в одном контейнере.
FROM runtime AS managed
WORKDIR /opt/vpn-admin
COPY admin/worker-requirements.txt ./
RUN apk add --no-cache python3 py3-pip \
    && python3 -m pip install --no-cache-dir --only-binary=:all: --target . -r worker-requirements.txt \
    && apk del py3-pip
COPY admin/settings.py admin/helper.py admin/managed.py ./
ENTRYPOINT ["python3", "-EsB", "/opt/vpn-admin/managed.py"]

# Обычные docker build и публикация в реестры сохраняют прежний образ.
FROM runtime AS standalone
