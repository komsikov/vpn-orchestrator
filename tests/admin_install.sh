#!/usr/bin/env bash
# Все операции с /etc, systemd и пользователями выполняются в одноразовом контейнере.
set -euo pipefail

docker run --rm -i --cap-drop NET_ADMIN \
    --mount "type=bind,src=$PWD/admin,dst=/repo/admin,readonly" \
    --mount "type=bind,src=$PWD/tests/test_admin.py,dst=/repo/tests/test_admin.py,readonly" \
    --mount "type=bind,src=$PWD/config.example.toml,dst=/repo/config.example.toml,readonly" \
    --workdir /repo debian:bookworm-slim bash -seu <<'CONTAINER'
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3-venv systemd ca-certificates iproute2 >/dev/null
bash admin/install.sh
base=/usr/local/libexec/vpn-orchestrator/admin
python=$base/venv/bin/python
"$python" -B -m unittest discover -s tests -p test_admin.py
systemd-analyze verify /etc/systemd/system/vpn-admin.service \
    /etc/systemd/system/vpn-admin-worker.socket /etc/systemd/system/vpn-admin-worker@.service
test "$(stat -c '%U:%G %a' "$base/helper.py")" = 'root:root 600'
test "$(stat -c '%U:%G %a' /etc/vpn-orchestrator-admin/config.toml)" = 'root:vpn-admin 640'

# Только чтение состояния. Нет настоящих ключей, устройств и запущенного оркестратора.
mkdir -p /etc/wireguard /etc/vpn-orchestrator
printf '[Interface]\nAddress = 10.1.0.1/24\n' >/etc/wireguard/wg0.conf
cat >/etc/vpn-orchestrator/config.toml <<'TOML'
[server]
interface = "wg0"
subnet = "10.1.0.0/24"
[[upstream]]
name = "test"
interface = "wg1"
type = "wireguard"
config_path = "/etc/wireguard/wg1.conf"
TOML
cd "$base"
"$python" -B - <<'PY'
import json
from settings import AUTH_PATH, password_hash
salt = b'isolated-fixture'
AUTH_PATH.write_text(json.dumps(dict(username='test', salt=salt.hex(), hash=password_hash('test', salt).hex())))
PY
chown root:vpn-admin /etc/vpn-orchestrator-admin/auth.json
chmod 0640 /etc/vpn-orchestrator-admin/auth.json
systemd-socket-activate --listen=/run/vpn-admin-worker.sock --accept --inetd \
    "$python" -Es "$base/helper.py" </dev/null &
runuser -u vpn-admin -- "$python" -Es "$base/web.py" </dev/null &
"$python" -B - <<'PY'
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import time
import urllib.request

base = 'http://127.0.0.1:8787'
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
sock = Path('/run/vpn-admin-worker.sock')
deadline = time.monotonic() + 10
while True:
    try:
        if sock.is_socket() and client.open(base, timeout=2).status == 200:
            break
    except OSError:
        pass
    if time.monotonic() > deadline:
        raise RuntimeError('Панель или сокет не запустились')
    time.sleep(0.1)
shutil.chown(sock, group='vpn-admin')
os.chmod(sock, 0o660)
login = urllib.request.Request(base + '/api/login', data=b'{"username":"test","password":"test"}',
                               headers={'Content-Type':'application/json','Origin': base})
assert json.load(client.open(login, timeout=5))['authenticated']
state = json.load(client.open(base + '/api/state', timeout=10))
assert state['upstreams'][0]['name'] == 'test' and not state['service_active'], state
assert state['route_status'] == 'none', state
print('OK, Waitress → Unix socket → worker')
PY
CONTAINER
