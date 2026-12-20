"""Проверка двух образов Compose без сети хоста, настоящих ключей и NET_ADMIN."""

import json
from pathlib import Path
import subprocess
import tempfile
import uuid

from regression import CONFIG, FAKE


# Rust пишет выбранный маршрут, а worker читает его в формате ip -j.
TOOLS = r'''
if name == 'ip':
    route = root / 'route'
    if args[:4] == ['route', 'replace', 'default', 'dev'] and args[5:7] == ['table', '100']:
        route.write_text(json.dumps([{'dev': args[4], 'protocol': 242}]))
    elif args[:2] == ['route', 'flush']:
        route.unlink(missing_ok=True)
    elif args[:2] == ['-j', '-N']:
        print(route.read_text() if route.exists() else '[]')
'''

PASSWORD = """
from unittest.mock import patch
import set_password
with patch('sys.stdin.isatty',return_value=True), patch('getpass.getpass',return_value='docker-test-password'):
    set_password.main()
"""

CLIENT = """
import http.cookiejar
import json
import os
import time
import urllib.request
import urllib.error
from pathlib import Path

assert os.geteuid() == 10001
assert not Path('/var/run/docker.sock').exists()
assert not Path('/etc/wireguard').exists()
assert not Path('/etc/vpn-orchestrator').exists()
base = 'http://127.0.0.1:8787'
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
headers = {'Content-Type': 'application/json', 'Origin': base}

def api(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + '/api/' + path, data=data, headers=headers)
    return json.load(client.open(req, timeout=10))

def wait_for(fn):
    deadline = time.monotonic() + 45
    while True:
        try:
            if result := fn():
                return result
        except OSError:
            if time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise TimeoutError('Панель не подтвердила состояние')
        time.sleep(0.25)

wait_for(lambda: Path('/run/vpn-admin/worker.sock').is_socket() and api('session'))
login = api('login', {'username': 'admin', 'password': 'docker-test-password'})
headers['X-CSRF-Token'] = login['csrf']
wait_for(lambda: api('state')['active_upstream'] == 'wg1')
# В отключённом wg3 недопустимый интервал. Rust должен отклонить его при включении.
invalid = api('upstreams/toggle', {'id': 'wg3', 'enabled': True})

def rollback():
    try:
        result = api('operations/' + invalid['operation'])
    except urllib.error.HTTPError as error:
        assert error.code == 400
        assert 'Прежняя конфигурация восстановлена' in json.load(error)['error']
        return True
    assert 'operation' in result, result
    return False

wait_for(rollback)
state = api('state')
assert state['active_upstream'] == 'wg1' and not state['upstreams'][2]['enabled'], state
op = api('upstreams/toggle', {'id': 'wg1', 'enabled': False})
wait_for(lambda: api('operations/' + op['operation']).get('ok'))
state = api('state')
assert state['service_active'] and state['active_upstream'] == 'wg2', state
assert not state['upstreams'][0]['enabled']
print('OK, HTTP → Unix socket → Rust, wg1 → wg2')
"""


def main():
    project = 'vpn-test-' + uuid.uuid4().hex[:12]
    base = ['docker', 'compose', '-p', project]
    rendered = subprocess.check_output(
        [*base, '-f', 'docker-compose.yml', '--profile', 'setup', 'config', '--format', 'json'],
        timeout=30,
    )
    model = json.loads(rendered)
    standalone = json.loads(subprocess.check_output(
        [*base, '-f', 'docker-compose.standalone.yml', 'config', '--format', 'json'], timeout=30
    ))
    assert list(standalone['services']) == ['vpn-orchestrator']
    solo = standalone['services']['vpn-orchestrator']
    model['services']['solo'] = {'build': solo['build'], 'platform': solo['platform'], 'profiles': ['setup']}
    with tempfile.TemporaryDirectory(prefix='vpn-compose-') as name:
        root = Path(name)
        for directory in ('config', 'wireguard', 'amnezia', 'xray', 'tools'):
            (root / directory).mkdir()
        (root / 'admin-config.toml').write_bytes(Path('admin/config.example.toml').read_bytes())
        (root / 'admin-config.toml').chmod(0o644)
        (root / 'wireguard/wg0.conf').write_text('[Interface]\nAddress = 10.8.0.1/24\n')
        disabled = '[[upstream]]\nname="invalid"\ntype="wireguard"\ninterface="wg3"\nenabled=false\nhealth_check_interval=0'
        config = CONFIG.format(server='', extra_upstreams=disabled, threshold=1, nat='false', nft='false', extra='')
        (root / 'config/config.toml').write_text(config)
        fake = FAKE.replace('os.environ["VPN_TEST_ROOT"]', '"/tmp"')
        for tool in ('ip', 'ping', 'wg', 'wg-quick', 'iptables', 'nft', 'curl'):
            path = root / 'tools' / tool
            path.write_text('#!/usr/bin/python3\n' + fake + TOOLS)
            path.chmod(0o755)
        for service in model['services'].values():
            service['network_mode'] = 'none'
            service['restart'] = 'no'
            assert 'devices' not in service
            for volume in service.get('volumes', []):
                if volume['type'] == 'bind':
                    source = root / Path(volume['source']).name
                    assert source.exists()
                    volume['source'] = str(source)
        worker = model['services']['vpn-orchestrator']
        capabilities = worker.pop('cap_add')
        assert capabilities == ['NET_ADMIN']
        worker['volumes'].append({'type': 'bind', 'source': str(root / 'tools'),
                                  'target': '/usr/local/sbin', 'read_only': True})
        file = root / 'test.json'
        file.write_text(json.dumps(model))
        compose = [*base, '-f', str(file)]

        def run(*args, timeout=90):
            subprocess.run([*compose, *args], check=True, timeout=timeout)

        try:
            run('--profile', 'setup', 'build', timeout=1200)
            help_text = subprocess.check_output([*compose, 'run', '--rm', '-T', 'solo', '--help'], timeout=30)
            assert b'--skip-server' in help_text
            run('run', '--rm', '-T', '--entrypoint', 'python3', 'admin-password', '-EsB', '-c', PASSWORD)
            run('up', '-d', '--no-build')
            run('exec', '-T', 'admin', 'python3', '-EsB', '-c', CLIENT, timeout=155)
            run('stop', '-t', '30')
            codes = subprocess.check_output([*compose, 'ps', '-a', '--format', '{{.Service}} {{.ExitCode}}'],
                                            text=True, timeout=15)
            assert 'vpn-orchestrator 0' in codes, codes
            assert 'admin 137' not in codes, codes
            print('OK, остановка', codes.strip())
        except BaseException:
            run('logs', '--tail', '45')
            raise
        finally:
            run('--profile', 'setup', 'down', '-t', '30', '--volumes', '--rmi', 'local')


if __name__ == '__main__':
    main()
