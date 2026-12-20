"""HTTP-интерфейс панели. Привилегированные операции выполняет отдельная служба."""

from concurrent.futures import ThreadPoolExecutor
import errno
import hmac
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import threading
import time

from flask import Flask, Response, jsonify, request
from waitress import serve
from werkzeug.exceptions import HTTPException

from settings import AUTH_PATH, WORKER_SOCKET, load_settings, password_hash


WEB_ROOT = Path(__file__).with_name('static')
MAX_BODY = 128 * 1024
MAX_REPLY = 192 * 1024
# Worker ограничен 600 секундами. HTTP-соединение должно пережить откат.
WORKER_TIMEOUT = 620
SESSION_AGE = 8 * 3600
COOKIE = 'vpn_admin_session'
STATIC = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
    '/style.css': ('style.css', 'text/css; charset=utf-8'),
}
MUTATIONS = {
    '/api/devices': ('create_device', ('name',)),
    '/api/devices/revoke': ('revoke_device', ('id',)),
    '/api/upstreams': ('set_upstream', ('id', 'name', 'kind', 'config')),
    '/api/upstreams/toggle': ('toggle_upstream', ('id', 'enabled')),
}
state_lock = threading.Lock()
hash_slot = threading.BoundedSemaphore(2)
sessions = {}
attempts = {}
# Изменение туннеля может пережить перезагрузку вкладки и разрыв VPN.
executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='apply')
active_change = None


def worker_call(action, **parameters):
    payload = json.dumps({'action': action, **parameters}, ensure_ascii=False).encode()
    if len(payload) > MAX_BODY:
        return {'ok': False, 'error': 'Запрос превышает допустимый размер.'}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(35 if action == 'state' else WORKER_TIMEOUT)
        connection.connect(WORKER_SOCKET)
        connection.sendall(payload)
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile('rb') as stream:
            data = stream.read(MAX_REPLY + 1)
    if len(data) > MAX_REPLY:
        return {'ok': False, 'error': 'Слишком большой ответ панели. Проверьте конфигурацию.'}
    value = json.loads(data)
    if not isinstance(value, dict) or not isinstance(value.get('ok'), bool):
        raise ValueError('invalid worker response')
    return value


def error(status, message):
    return jsonify(ok=False, error=message), status


def call_worker(action, **fields):
    try:
        outcome = worker_call(action, **fields)
    except (OSError, ValueError):
        return {'ok': False, 'error': 'Связь с обработчиком прервана. Проверьте состояние перед повтором.'}, 503
    status = 200 if outcome['ok'] else (409 if outcome.get('conflict') else 400)
    return outcome, status


def start_change(item, action, fields):
    global active_change
    with state_lock:
        # Не копим в очереди профили с ключами или уже устаревшие правки.
        if active_change is not None and not active_change.done():
            return error(409, 'Дождитесь завершения предыдущей операции.')
        operation = secrets.token_urlsafe(16)
        active_change = executor.submit(call_worker, action, **fields)
        item['operation'] = (operation, time.monotonic(), active_change)
    return jsonify(operation=operation), 202


def current_session():
    key = request.cookies.get(COOKIE)
    with state_lock:
        item = sessions.get(key)
        if item and item['expires'] <= time.monotonic():
            sessions.pop(key)
            return None
        return item


def login(data):
    username, password = data.get('username'), data.get('password')
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 80 or len(password) > 256:
        return error(400, 'Введи логин и пароль.')
    now = time.monotonic()
    address = request.remote_addr
    with state_lock:
        for client, (limit, _) in list(attempts.items()):
            if limit <= now:
                del attempts[client]
        limit, count = attempts.get(address, (now + 120, 0))
        if count < 6:
            attempts[address] = (limit, count + 1)
    if count >= 6:
        return error(429, 'Слишком много попыток. Попробуй через пару минут.')
    if not hash_slot.acquire(blocking=False):
        return error(429, 'Подожди несколько секунд и попробуй снова.')
    try:
        auth = json.loads(AUTH_PATH.read_text())
        valid_username = hmac.compare_digest(username.encode(), auth['username'].encode())
        valid_password = hmac.compare_digest(password_hash(password, bytes.fromhex(auth['salt'])), bytes.fromhex(auth['hash']))
    except (ValueError, UnicodeError, OSError, KeyError, TypeError, AttributeError):
        return error(503, 'Вход временно недоступен.')
    finally:
        hash_slot.release()
    if not valid_username or not valid_password:
        return error(401, 'Неверный логин или пароль.')
    key, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with state_lock:
        attempts.pop(address, None)
        sessions.pop(request.cookies.get(COOKIE), None)
        for current, item in list(sessions.items()):
            if item['expires'] <= now:
                del sessions[current]
        if len(sessions) >= 128:
            sessions.pop(next(iter(sessions)))
        sessions[key] = {'csrf': csrf, 'username': auth['username'], 'expires': now + SESSION_AGE}
    response = jsonify(authenticated=True, csrf=csrf, username=auth['username'])
    response.set_cookie(COOKIE, key, max_age=SESSION_AGE, httponly=True, samesite='Strict')
    return response


def create_app(config, *, private=False):
    app = Flask(__name__, static_folder=None)
    app.config['MAX_CONTENT_LENGTH'] = MAX_BODY
    app.json.ensure_ascii = False
    port = config.listen_port
    hosts = {f'{config.vpn_bind_ipv4}:{port}'} if private else {f'127.0.0.1:{port}', f'localhost:{port}'}

    @app.before_request
    def validate_request():
        source = ipaddress.IPv4Address(request.remote_addr)
        allowed = source in config.vpn_client_network if private else source.is_loopback
        host = request.headers.get('Host')
        if not allowed or host not in hosts:
            return error(400, 'Неверный адрес панели.')
        if request.method == 'POST':
            if request.headers.get('Origin') != f'http://{host}':
                return error(403, 'Запрос отклонён. Открой панель по её адресу.')
            if request.mimetype != 'application/json' or request.headers.get('Transfer-Encoding'):
                return error(400, 'Неверный формат запроса.')

    @app.after_request
    def headers(response):
        response.headers.update({
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        })
        return response

    @app.errorhandler(HTTPException)
    def invalid_request(exc):
        return error(exc.code, 'Запрос слишком большой.' if exc.code == 413 else 'Неверный запрос.')

    @app.get('/')
    @app.get('/app.js')
    @app.get('/style.css')
    def asset():
        filename, content_type = STATIC[request.path]
        return Response((WEB_ROOT / filename).read_bytes(), content_type=content_type)

    @app.get('/api/session')
    def session_info():
        item = current_session()
        if not item:
            return jsonify(authenticated=False, csrf='', username='')
        with state_lock:
            job = item.get('operation')
        operation = job[0] if job and not job[2].done() else None
        return jsonify(authenticated=True, csrf=item['csrf'], username=item['username'], operation=operation)

    @app.get('/api/operations/<operation>')
    def operation_status(operation):
        item = current_session()
        if not item:
            return error(401, 'Сеанс завершён. Войди снова.')
        with state_lock:
            job = item.get('operation')
        if not job or job[0] != operation:
            return error(404, 'Операция недоступна. Проверьте состояние VPN.')
        _, started, future = job
        if not future.done():
            return jsonify(operation=operation, elapsed=int(time.monotonic() - started)), 202
        return future.result()

    @app.get('/api/state')
    def state():
        if not current_session():
            return error(401, 'Войди в панель, чтобы управлять VPN.')
        try:
            pages = {name: int(request.args.get(name, '1')) for name in ('devices_page', 'upstreams_page')}
        except ValueError:
            return error(400, 'Неверный номер страницы.')
        return call_worker('state', **pages)

    def change():
        data = request.get_json()
        if not isinstance(data, dict):
            return error(400, 'Неверный формат запроса.')
        if request.path == '/api/login':
            return login(data)
        item = current_session()
        if not item:
            return error(401, 'Сеанс завершён. Войди снова.')
        token = request.headers.get('X-CSRF-Token', '')
        if not hmac.compare_digest(item['csrf'].encode(), token.encode()):
            return error(403, 'Сеанс устарел. Обнови страницу.')
        if request.path == '/api/logout':
            with state_lock:
                sessions.pop(request.cookies.get(COOKIE), None)
            response = jsonify(ok=True)
            response.delete_cookie(COOKIE, httponly=True, samesite='Strict')
            return response
        action, fields = MUTATIONS[request.path]
        parameters = {key: data[key] for key in fields if key in data}
        if action in ('set_upstream', 'toggle_upstream'):
            return start_change(item, action, parameters)
        return call_worker(action, **parameters)

    for path in ('/api/login', '/api/logout', *MUTATIONS):
        app.add_url_rule(path, view_func=change, methods=['POST'])
    return app


def run_server(config, private=False):
    address = str(config.vpn_bind_ipv4) if private else '127.0.0.1'
    app = create_app(config, private=private)
    # При недоступном адресе WireGuard ждём до создания пула потоков Waitress.
    while True:
        try:
            listener = socket.create_server((address, config.listen_port))
            break
        except OSError as exc:
            if not private or exc.errno != errno.EADDRNOTAVAIL:
                raise
            time.sleep(2)
    with listener:
        serve(app, sockets=[listener], threads=4, connection_limit=32,
              max_request_body_size=MAX_BODY, channel_timeout=WORKER_TIMEOUT + 30,
              clear_untrusted_proxy_headers=True, ident='VPN Admin')


def main():
    try:
        config = load_settings()
    except (OSError, ValueError) as error:
        raise SystemExit(f'Не удалось прочитать настройки веб-панели: {error}') from None
    if config.vpn_bind_ipv4 is not None:
        threading.Thread(target=run_server, args=(config, True), daemon=True).start()
    run_server(config)


if __name__ == '__main__':
    main()
