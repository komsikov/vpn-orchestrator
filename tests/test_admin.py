"""Проверки панели без root, вызовов системных команд и изменения сети."""

import base64
import errno
from concurrent.futures import Future
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from dataclasses import replace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'admin'))
import helper as h
import managed
import settings
import web


def key(n):
    return base64.b64encode(n.to_bytes(32, 'big')).decode()


def peer(n, address):
    return f'[Peer]\nPublicKey = {key(n)}\nAllowedIPs = {address}/32\n'


def upstream(path, enabled=True):
    return (
        f'[[upstream]]\ninterface="{path.stem}"\nname="{path.stem}"\ntype="wireguard"\n'
        f'config_path="{path}"\nenabled={str(enabled).lower()} # сохранить\n'
    )


PROFILE = f"""[Interface]
PrivateKey = {key(11)}
Address = 10.77.0.2/24
DNS = 8.8.8.8
[Peer]
PublicKey = {key(12)}
Endpoint = example.org:443
AllowedIPs = 0.0.0.0/0
"""


class HelperTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = self.root / 'wg0.conf'
        self.header = '[Interface]\nAddress = 10.1.0.1/16\n'
        self.server.write_text(self.header)
        self.profile = self.root / 'wg1.conf'
        self.profile.write_text(PROFILE)
        self.config = self.root / 'config.toml'
        self.toml = '[server]\ninterface="wg0"\nsubnet="10.1.0.0/16"\n' + upstream(self.profile)
        self.config.write_text(self.toml)
        config = replace(
            settings.load_settings(ROOT / 'admin/config.example.toml'), orchestrator_config=self.config
        )
        self.enterContext(patch.object(h, 'load_settings', return_value=config))
        self.enterContext(patch.dict(h.PROFILE_DIRS, {'wireguard': self.root, 'amneziawg': self.root}))
        self.enterContext(
            patch.object(subprocess, 'run', side_effect=AssertionError('Запрещён вызов утилиты'))
        )
        self.exists = self.enterContext(patch.object(h, 'interface_exists', return_value=False))
        self.commands = []
        self.running = True
        self.route = [{'dev': 'wg1', 'protocol': 242}]
        self.live_key = key(12)
        self.command = self.enterContext(patch.object(h, 'command', side_effect=self.fake))
        self.request = dict(id='wg1', name='новое', kind='wireguard', config=PROFILE)

    def fake(self, args, *, body=None, timeout=None):
        self.commands.append(args)
        code, data = 0, b''
        if args[0] == 'systemctl':
            if args[1] == 'stop':
                self.running = False
            elif args[1] == 'start':
                self.running = True
            elif args[1] == 'show':
                data = b'active' if self.running else b'inactive'
            elif args[1] == 'is-active':
                code = 0 if self.running else 3
        elif args[0] == 'ip':
            if 'addr' in args:
                data = b'[]'
            elif 'main' in args:
                data = b'[{"dev":"eth0","gateway":"192.0.2.1"}]'
            else:
                data = json.dumps(self.route).encode()
        elif args[-1] == 'latest-handshakes':
            data = f'{self.live_key} {int(time.time())}\n'.encode()
        elif args[1] == 'strip':
            data = Path(args[2]).read_bytes()
        elif args[0] == 'wg':
            data = key(15).encode()
        return subprocess.CompletedProcess(args, code, data, b'')

    def test_device_lifecycle_and_stale_revocation(self):
        created = h.create_device({'name': 'test'}, h.load_runtime())
        self.assertIn('Address = 10.1.0.2/32', created['config'])
        profile_id = created['device']['id']
        self.assertEqual(h.state({}, h.load_runtime())['devices'][0]['id'], profile_id)
        h.revoke_device({'id': profile_id}, h.load_runtime())
        self.assertNotIn('[Peer]', self.server.read_text())
        self.server.write_text(self.header + peer(77, '10.1.0.2'))
        before = self.server.read_bytes()
        with self.assertRaises(h.Conflict):
            h.revoke_device({'id': profile_id}, h.load_runtime())
        self.assertEqual(self.server.read_bytes(), before)

    def test_invalid_assignments_block_changes_but_keep_status(self):
        for extra in [
            '\nAllowedIPs = 10.1.0.3/32',
            ', 10.1.0.3/32',
            '\n' + peer(3, '10.1.0.2'),
            '\n' + peer(2, '10.1.0.3'),
        ]:
            self.server.write_text(self.header + peer(2, '10.1.0.2').rstrip() + extra)
            runtime = h.load_runtime()
            with self.assertRaises(h.UserError):
                h.create_device({'name': 'test'}, runtime)
            status = h.state({}, runtime)
            self.assertTrue(status['device_error'])
            self.assertEqual(status['route_status'], 'vpn')
            self.assertEqual(status['devices'], [])
        self.assertFalse(any(c[0] == 'wg' for c in self.commands))

    def test_unrecognized_peer_section_blocks_ip_allocation(self):
        self.server.write_text(self.header + peer(2, '10.1.0.2').replace('[Peer]', '[Peer ]'))
        with self.assertRaisesRegex(h.UserError, 'Peer'):
            h.create_device({'name': 'test'}, h.load_runtime())
        self.assertEqual(self.commands, [])

    def test_sync_does_not_overwrite_concurrent_edit(self):
        changed = self.header + peer(2, '10.1.0.2')
        payloads = []

        def edit_during_sync(args, **kw):
            if args[1] == 'syncconf':
                payloads.append(kw['body'])
                self.server.write_text(changed)
            return self.fake(args, **kw)

        self.command.side_effect = edit_during_sync
        with self.assertRaises(h.Conflict):
            h.create_device({'name': 'test'}, h.load_runtime())
        self.assertEqual(self.server.read_text(), changed)
        self.assertEqual(payloads[-1], self.header.encode())

    def test_missing_server_key_rejects_profile_before_sync(self):
        def missing_key(args, **kw):
            if args[-1] == 'public-key':
                return subprocess.CompletedProcess(args, 0, b'(none)', b'')
            return self.fake(args, **kw)

        self.command.side_effect = missing_key
        with self.assertRaisesRegex(h.UserError, 'ключи'):
            h.create_device({'name': 'test'}, h.load_runtime())
        self.assertEqual(self.server.read_text(), self.header)
        self.assertFalse(any(c[1] == 'syncconf' for c in self.commands))

    def test_device_sync_failure_reapplies_original(self):
        calls = []

        def fail_first(args, **kw):
            if args[1] == 'syncconf':
                calls.append(kw['body'])
                if len(calls) == 1:
                    raise h.UserError('ошибка применения')
            return self.fake(args, **kw)

        self.command.side_effect = fail_first
        with self.assertRaises(h.UserError):
            h.create_device({'name': 'new'}, h.load_runtime())
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1], self.header.encode())
        self.assertEqual(self.server.read_text(), self.header)

    def test_protects_ingress_and_duplicate_entries_before_any_commands(self):
        for path in [self.server, self.profile]:
            self.config.write_text(self.toml + upstream(path, False))
            runtime = h.load_runtime()
            with self.assertRaises(h.Conflict):
                h.set_upstream(dict(self.request, id=path.stem), runtime)
            with self.assertRaises(h.Conflict):
                h.toggle_upstream(dict(id=path.stem, enabled=True), runtime)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.server.read_text(), self.header)

    def test_linked_files_and_disabled_alias_are_protected(self):
        path = self.root / 'wg2.conf'
        self.config.write_text(self.toml + upstream(path, False))
        for create, other in [
            (path.symlink_to, self.server),
            (path.hardlink_to, self.server),
            (path.hardlink_to, self.profile),
        ]:
            create(other)
            with self.assertRaises(h.Conflict):
                h.set_upstream(dict(self.request, id='wg2'), h.load_runtime())
            path.unlink()
        self.assertEqual(self.commands, [])

    def test_comment_preservation(self):
        original = (ROOT / 'config.example.toml').read_text()
        items, _ = h.upstream_data(original)
        updated = h.render_upstream(original, items, 1, {**items[1], 'enabled': False})
        self.assertEqual(
            [l for l in original.splitlines() if l.startswith('#')],
            [l for l in updated.splitlines() if l.startswith('#')],
        )
        self.assertFalse(tomllib.loads(updated)['upstream'][1]['enabled'])
        changed = h.render_upstream(
            self.toml,
            h.upstream_data(self.toml)[0],
            0,
            {**h.upstream_data(self.toml)[0][0], 'enabled': False},
        )
        self.assertIn('false # сохранить', changed)

    def test_add_and_replace_verify_peer_and_keep_defaults(self):
        h.set_upstream(self.request, h.load_runtime())
        entry = tomllib.loads(self.config.read_text())['upstream'][0]
        self.assertNotIn('health_check_target', entry)
        self.assertIn(['ping', '-n', '-q', '-c', '1', '-W', '3', '-I', 'wg1', '8.8.8.8'], self.commands)
        self.assertIn('Table = off', self.profile.read_text())
        self.assertFalse(list(self.root.glob('*.rollback')))
        self.assertNotIn('DNS', self.profile.read_text())
        h.set_upstream(dict(self.request, id=None, name='backup', kind='amneziawg'), h.load_runtime())
        self.assertTrue((self.root / 'awg0.conf').is_file())
        self.assertIn(['awg', 'show', 'awg0', 'latest-handshakes'], self.commands)

    def test_protocol_change_keeps_old_file_and_probe_settings(self):
        self.config.write_text(self.toml + 'health_check_target = "1.1.1.1"\nhealth_check_timeout = 7\n')
        self.route = [{'dev': 'awg0', 'protocol': 242}]
        h.set_upstream(dict(self.request, kind='amneziawg'), h.load_runtime())
        self.assertEqual(self.profile.read_text(), PROFILE)
        self.assertEqual(tomllib.loads(self.config.read_text())['upstream'][0]['type'], 'amneziawg')
        self.assertIn(['ping', '-n', '-q', '-c', '1', '-W', '7', '-I', 'awg0', '1.1.1.1'], self.commands)

    def test_cannot_disable_last_tunnel(self):
        with self.assertRaisesRegex(h.UserError, 'хотя бы один'):
            h.toggle_upstream(dict(id='wg1', enabled=False), h.load_runtime())
        self.assertEqual(self.commands, [])
        self.assertEqual(self.config.read_text(), self.toml)

    def test_disabled_edit_does_not_restart_service(self):
        path = self.root / 'wg2.conf'
        self.config.write_text(self.toml + upstream(path, False))
        h.set_upstream(dict(self.request, id='wg2'), h.load_runtime())
        self.assertFalse(any(c[0] == 'systemctl' for c in self.commands))
        self.assertFalse(tomllib.loads(self.config.read_text())['upstream'][1]['enabled'])

    def test_external_interface_keeps_file_and_restores_service(self):
        self.exists.return_value = True
        with self.assertRaisesRegex(h.Conflict, 'вне оркестратора'):
            h.set_upstream(self.request, h.load_runtime())
        self.assertTrue(self.running)
        self.assertEqual(self.profile.read_text(), PROFILE)
        self.assertEqual(self.config.read_text(), self.toml)

    def test_wrong_live_peer_fails_verification(self):
        self.live_key = key(14)
        self.assertFalse(
            h.probe_ready({'interface': 'wg1', 'type': 'wireguard'}, key(12), time.monotonic() + 10)
        )

    def test_failed_second_write_removes_new_file_and_starts_previous_service(self):
        write = h.atomic_write

        def fail_toml(path, data):
            if path == self.config:
                raise OSError('отказ записи')
            write(path, data)

        with patch.object(h, 'atomic_write', side_effect=fail_toml):
            with self.assertRaisesRegex(h.UserError, 'Прежняя конфигурация восстановлена'):
                h.set_upstream(dict(self.request, id=None, name='backup'), h.load_runtime())
        self.assertEqual(self.config.read_text(), self.toml)
        self.assertFalse((self.root / 'wg2.conf').exists())
        self.assertFalse(list(self.root.glob('*.rollback')))
        self.assertTrue(self.running)

    def test_direct_route_only_accepted_when_recovering_previous_direct_exit(self):
        self.route = [{'dev': 'eth0', 'gateway': '192.0.2.1', 'protocol': 242}]
        with patch.object(h.time, 'sleep', side_effect=h.UserError('ожидание VPN')):
            with self.assertRaisesRegex(h.UserError, 'ожидание VPN.*Прежняя конфигурация восстановлена'):
                h.set_upstream(self.request, h.load_runtime())
        self.assertEqual(self.config.read_text(), self.toml)
        self.assertTrue(self.running)

    def test_failed_apply_restores_files_and_route(self):
        with patch.object(h, 'wait_upstream', side_effect=[h.UserError('сбой проверки'), None]) as wait:
            with self.assertRaisesRegex(h.UserError, 'Прежняя конфигурация восстановлена'):
                h.set_upstream(self.request, h.load_runtime())
        self.assertEqual(wait.call_count, 2)
        self.assertEqual(wait.call_args.args[0], self.toml)
        self.assertEqual(self.config.read_text(), self.toml)
        self.assertEqual(self.profile.read_text(), PROFILE)
        self.assertTrue(self.running)

    def test_failed_stop_never_claims_rollback(self):
        for failure in [h.UserError('сбой stop'), subprocess.TimeoutExpired('stop', 130)]:
            self.config.write_text(self.toml)
            self.profile.write_text(PROFILE)
            with (
                patch.object(h.SYSTEMD, 'stop', side_effect=[None, failure]),
                patch.object(h, 'wait_upstream', side_effect=h.UserError('сбой проверки')),
            ):
                with self.assertRaisesRegex(h.UserError, 'сбой проверки.*Откат прерван'):
                    h.set_upstream(self.request, h.load_runtime())
            self.assertNotEqual(self.config.read_text(), self.toml)
            for original, content in [(self.config, self.toml), (self.profile, PROFILE)]:
                copies = list(self.root.glob(f'.{original.name}.*.rollback'))
                self.assertTrue(copies)
                for copy in copies:
                    self.assertEqual(copy.read_text(), content)
                    self.assertEqual(copy.stat().st_mode & 0o777, 0o600)

    def test_failed_rollback_write_attempts_both_files(self):
        rename = h.os.replace
        for rejected in (self.config, self.profile):
            self.config.write_text(self.toml)
            self.profile.write_text(PROFILE)
            self.running = True
            attempted = []

            def fail_one(source, dest):
                if source.suffix == '.rollback':
                    attempted.append(dest)
                    if dest == rejected:
                        raise OSError('отказ диска')
                rename(source, dest)

            with (
                self.subTest(path=rejected),
                patch.object(h.os, 'replace', side_effect=fail_one),
                patch.object(h, 'wait_upstream', side_effect=h.UserError('сбой проверки')),
            ):
                with self.assertRaisesRegex(h.UserError, 'Откат не подтверждён.*' + rejected.name):
                    h.set_upstream(self.request, h.load_runtime())
            self.assertEqual(attempted, [self.config, self.profile])
            self.assertEqual(self.profile.read_text() == PROFILE, rejected != self.profile)
            self.assertEqual(self.config.read_text() == self.toml, rejected != self.config)
            self.assertFalse(self.running)

    def test_external_change_during_rollback_survives(self):
        def changed(*args, **kwargs):
            self.profile.write_text('другая редакция')
            raise h.UserError('сбой проверки')

        with patch.object(h, 'wait_upstream', side_effect=changed):
            with self.assertRaisesRegex(h.UserError, 'изменился после записи'):
                h.set_upstream(self.request, h.load_runtime())
        self.assertEqual(self.profile.read_text(), 'другая редакция')
        self.assertEqual(self.config.read_text(), self.toml)
        self.assertFalse(self.running)

    def test_failed_initial_stop_preserves_both_files(self):
        def still_running(args, **kw):
            if args[1] == 'show':
                return subprocess.CompletedProcess(args, 0, b'active', b'')
            return self.fake(args, **kw)

        with patch.object(h, 'command', side_effect=still_running):
            with self.assertRaisesRegex(h.UserError, 'Остановка.*не подтверждена.*Файлы не изменены'):
                h.set_upstream(self.request, h.load_runtime())
        self.assertEqual(self.profile.read_text(), PROFILE)
        self.assertEqual(self.config.read_text(), self.toml)
        self.assertFalse(list(self.root.glob('*.rollback')))

    def test_active_process_without_rollback_route_is_not_recovery(self):
        with patch.object(
            h, 'wait_upstream', side_effect=[h.UserError('первый сбой'), h.UserError('нет маршрута')]
        ):
            with self.assertRaisesRegex(h.UserError, 'первый сбой.*не подтверждён.*нет маршрута'):
                h.set_upstream(self.request, h.load_runtime())

    def test_slow_initial_selection_and_finite_deadline(self):
        now = [0.0]

        def step(seconds):
            now[0] += seconds

        with (
            patch.object(h.time, 'monotonic', side_effect=lambda: now[0]),
            patch.object(h.time, 'sleep', side_effect=step),
            patch.object(
                h, 'route_status', side_effect=lambda *a, **kw: ('vpn' if now[0] >= 25 else 'none', None)
            ),
        ):
            h.wait_upstream(self.toml, 'wg0')
        self.assertEqual(now[0], 25)
        self.route = []
        with (
            patch.object(h.time, 'monotonic', side_effect=lambda: now[0]),
            patch.object(h.time, 'sleep', side_effect=step),
        ):
            with self.assertRaises(h.UserError):
                h.wait_upstream(self.toml, 'wg0')
        self.assertEqual(now[0], 25 + h.READY_TIMEOUT)

    def test_route_states(self):
        for route, mode in [
            ([], 'none'),
            ([{'dev': 'eth0', 'gateway': '192.0.2.1', 'protocol': '242'}], 'direct'),
            ([{'dev': 'eth0', 'protocol': 242}], 'unknown'),
            ([{'dev': 'wg1', 'protocol': 4}], 'unknown'),
            ([{'dev': 'wg1', 'protocol': 242}], 'vpn'),
        ]:
            self.route = route
            self.assertEqual(h.state({}, h.load_runtime())['route_status'], mode)

    def test_large_device_list_has_bounded_response(self):
        peers = ''.join(peer(i, str(ipaddress.IPv4Address('10.1.0.0') + i)) for i in range(2, 2002))
        self.server.write_text(self.header + peers)
        result = h.state({'devices_page': 999}, h.load_runtime())
        self.assertEqual(result['devices_page'], dict(number=40, pages=40, total=2000))
        self.assertEqual(len(result['devices']), 50)
        self.assertLess(len(json.dumps(result, ensure_ascii=False).encode()), web.MAX_REPLY)
        self.assertNotIn('public_key', result['devices'][0])


class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.launch = self.enterContext(patch.object(subprocess, 'Popen'))
        self.child = self.launch.return_value
        self.child.poll.return_value = None
        self.child.wait.return_value = 0
        self.service = managed.ChildService('/etc/vpn-orchestrator/config.toml')

    def test_only_one_child_and_idempotent_stop(self):
        self.service.start()
        self.assertTrue(self.service.active())
        with self.assertRaises(h.UserError):
            self.service.start()
        self.launch.assert_called_once_with(
            [managed.BINARY, '-c', self.service.config], stdin=subprocess.DEVNULL
        )
        self.service.stop()
        self.service.close()
        self.assertFalse(self.service.active())
        self.child.terminate.assert_called_once()
        self.child.wait.assert_called_once_with(timeout=h.STOP_TIMEOUT)

    def test_unexpected_exit_detected_and_reaped_before_rollback(self):
        self.service.start()
        self.child.poll.return_value = 1
        with self.assertRaisesRegex(h.UserError, 'завершился'):
            self.service.active()
        self.service.stop()
        self.child.terminate.assert_not_called()
        self.service.start()
        self.assertEqual(self.launch.call_count, 2)

    def test_timeout_keeps_owner_and_final_close_reaps_child(self):
        self.service.start()
        self.child.wait.side_effect = [subprocess.TimeoutExpired('child', h.STOP_TIMEOUT)] * 2 + [-9]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.service.stop()
        self.assertTrue(self.service.active())
        self.child.kill.assert_not_called()
        with self.assertRaisesRegex(h.UserError, 'очистку'):
            self.service.close()
        self.child.kill.assert_called_once()
        self.child.wait.assert_called_with(timeout=5)

    def test_worker_accepts_only_existing_operations_and_limits_input(self):
        for raw in [b'{"action":"stop"}', b'{"action":"start"}', b'{', b' ' * (h.MAX_REQUEST + 1)]:
            self.assertFalse(h.dispatch(raw, self.service)['ok'])
        self.launch.assert_not_called()

    def test_internal_request_failure_does_not_stop_vpn_or_disclose_values(self):
        client, server = socket.socketpair()
        with client, server, patch.object(sys, 'stderr') as stderr:
            client.settimeout(1)
            with patch.object(h, 'dispatch', side_effect=RuntimeError('sensitive')):
                managed.execute(server, b'{}', self.service)
            response = json.loads(client.recv(1024))
            self.assertFalse(response['ok'])
            self.assertNotIn('sensitive', str(response))
            self.assertNotIn('sensitive', str(stderr.write.call_args_list))
            self.child.terminate.assert_not_called()

    def test_client_disconnect_does_not_cancel_worker(self):
        client, server = socket.socketpair()
        with client, server:
            client.sendall(b'{"action":"state"}')
            client.shutdown(socket.SHUT_WR)
            raw = managed.receive(server)
            client.close()
            with patch.object(h, 'dispatch', return_value={'ok': True}) as dispatch:
                managed.execute(server, raw, self.service)
            dispatch.assert_called_once_with(b'{"action":"state"}', self.service)


class WebTests(unittest.TestCase):
    base = 'http://127.0.0.1:8787'

    def setUp(self):
        self.config = settings.load_settings(ROOT / 'admin/config.example.toml')
        self.client = web.create_app(self.config).test_client()
        self.worker = self.enterContext(patch.object(web, 'worker_call', return_value={'ok': True}))
        web.sessions.clear()
        web.attempts.clear()
        self.token = 'test'
        self.client.set_cookie(web.COOKIE, 'fixture', domain='127.0.0.1')
        web.sessions['fixture'] = {'username': 'user', 'csrf': self.token, 'expires': time.monotonic() + 300}

    def post(self, path, data, **extra):
        headers = {'Origin': self.base, 'X-CSRF-Token': self.token, **extra}
        return self.client.post(path, json=data, headers=headers, base_url=self.base)

    def test_assets_and_page_params(self):
        for path, (filename, _) in web.STATIC.items():
            reply = self.client.get(path, base_url=self.base)
            self.assertEqual(reply.data, (web.WEB_ROOT / filename).read_bytes())
            self.assertEqual(reply.headers['Cache-Control'], 'no-store')
            self.assertEqual(reply.headers['X-Frame-Options'], 'DENY')
        self.client.get('/api/state?devices_page=3', base_url=self.base)
        self.worker.assert_called_once_with('state', devices_page=3, upstreams_page=1)

    def test_login_and_logout(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        auth = Path(temp.name) / 'auth.json'
        salt = b'0123456789abcdef'
        password = 'fixture-not-a-real-password'
        auth.write_text(
            json.dumps(
                {'username': 'test', 'salt': salt.hex(), 'hash': settings.password_hash(password, salt).hex()}
            )
        )
        with patch.object(web, 'AUTH_PATH', auth):
            reply = self.post('/api/login', dict(username='test', password=password))
        self.assertTrue(reply.json['authenticated'])
        self.assertIn('HttpOnly', reply.headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', reply.headers['Set-Cookie'])
        self.token = reply.json['csrf']
        self.assertEqual(self.post('/api/logout', {}).status_code, 200)
        self.assertEqual(self.client.get('/api/state', base_url=self.base).status_code, 401)

    def test_access_checks_before_worker(self):
        self.assertEqual(self.post('/api/devices', {}, Origin='http://elsewhere.invalid').status_code, 403)
        self.assertEqual(self.client.get('/api/state', base_url='http://elsewhere.invalid').status_code, 400)
        self.token = 'stale'
        self.assertEqual(self.post('/api/devices', {}).status_code, 403)
        web.sessions['fixture']['expires'] = 0
        self.assertEqual(self.post('/api/devices', {}).status_code, 401)
        self.worker.assert_not_called()

    def test_private_listener_limits_addresses(self):
        config = replace(
            self.config,
            vpn_bind_ipv4=ipaddress.IPv4Address('10.0.0.1'),
            vpn_client_network=ipaddress.IPv4Network('10.0.0.0/24'),
        )
        client = web.create_app(config, private=True).test_client()
        for source, expected in [('10.0.0.2', 200), ('10.0.1.1', 400)]:
            reply = client.get('/', base_url='http://10.0.0.1:8787', environ_base={'REMOTE_ADDR': source})
            self.assertEqual(reply.status_code, expected)

    def test_worker_conflict_and_request_limits(self):
        self.worker.return_value = {'ok': False, 'conflict': True, 'error': 'Обновите список'}
        self.assertEqual(self.post('/api/devices/revoke', {'id': 'outdated'}).status_code, 409)
        self.worker.assert_called_once_with('revoke_device', id='outdated')
        self.assertEqual(self.post('/api/devices', {'name': 'x' * web.MAX_BODY}).status_code, 413)
        self.assertEqual(self.worker.call_count, 1)

    def test_async_change_resumes_only_in_same_session(self):
        future = Future()
        with (
            patch.object(web, 'active_change', None),
            patch.object(web.executor, 'submit', return_value=future) as submit,
        ):
            path = '/api/upstreams/toggle'
            payload = dict(id='wg1', enabled=True)
            response = self.post(path, payload)
            self.assertEqual(response.status_code, 202)
            operation = response.json['operation']
            self.assertEqual(self.client.get('/api/session', base_url=self.base).json['operation'], operation)
            url = '/api/operations/' + operation
            self.assertEqual(self.client.get(url, base_url=self.base).status_code, 202)
            self.assertEqual(self.post(path, payload).status_code, 409)
            submit.assert_called_once_with(web.call_worker, 'toggle_upstream', **payload)
            other = web.create_app(self.config).test_client()
            other.set_cookie(web.COOKIE, 'other', domain='127.0.0.1')
            web.sessions['other'] = dict(web.sessions['fixture'])
            del web.sessions['other']['operation']
            self.assertEqual(other.get(url, base_url=self.base).status_code, 404)
            future.set_result(({'ok': False, 'error': 'сбой'}, 400))
            status = self.client.get(url, base_url=self.base)
            self.assertEqual(status.status_code, 400)
            self.assertEqual(status.json['error'], 'сбой')
            self.assertIsNone(self.client.get('/api/session', base_url=self.base).json['operation'])

    def test_delayed_bind_does_not_create_spare_threads(self):
        config = replace(self.config, vpn_bind_ipv4=ipaddress.IPv4Address('10.0.0.1'))
        with (
            patch.object(web.socket, 'create_server') as bind,
            patch.object(web, 'serve') as serve,
            patch.object(web.time, 'sleep'),
        ):
            bind.side_effect = [OSError(errno.EADDRNOTAVAIL, 'нет адреса'), bind.return_value]
            web.run_server(config, private=True)
            self.assertEqual(bind.call_count, 2)
            serve.assert_called_once()
            self.assertEqual(serve.call_args.kwargs['sockets'], [bind.return_value])

    def test_service_budgets_leave_time_for_rollback(self):
        unit = (ROOT / 'admin/systemd/vpn-admin-worker@.service').read_text()
        runtime_limit = int(
            next(l.split('=')[1] for l in unit.splitlines() if l.startswith('RuntimeMaxSec='))
        )
        self.assertGreater(runtime_limit, 2 * (h.STOP_TIMEOUT + h.START_TIMEOUT + h.READY_TIMEOUT) + 30)
        self.assertGreater(web.WORKER_TIMEOUT, runtime_limit)


if __name__ == '__main__':
    unittest.main()
