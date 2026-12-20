"""Контейнер с панелью. Один владелец Rust-процесса и Unix-сокета."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

import helper
from settings import load_settings


ADMIN_GID = 10001
SOCKET_PATH = Path('/run/vpn-admin/worker.sock')
BINARY = '/usr/local/bin/vpn-orchestrator'


class ChildService:
    def __init__(self, config):
        self.config = config
        self.process = None

    def active(self, timeout=8):
        if self.process is None:
            return False
        if self.process.poll() is not None:
            raise helper.UserError('Процесс оркестратора завершился. Проверьте логи контейнера.')
        return True

    def start(self):
        if self.active():
            raise helper.UserError('Оркестратор уже запущен.')
        self.process = subprocess.Popen([BINARY, '-c', str(self.config)], stdin=subprocess.DEVNULL)

    def stop(self):
        process = self.process
        if process is None:
            return
        if process.poll() is not None:
            # Новый конфиг мог быть отклонён сразу после запуска. Можно вернуть предыдущий.
            self.process = None
            return
        process.terminate()
        code = process.wait(timeout=helper.STOP_TIMEOUT)
        self.process = None
        if code != 0:
            raise helper.UserError('Процесс завершился с ошибкой при остановке. Проверьте очистку сети.')

    def close(self):
        try:
            self.stop()
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise helper.UserError('Оркестратор не успел завершить очистку сети.') from None


@contextmanager
def worker_socket(path):
    # Том монтируется в веб-контейнер только для чтения. Удалять сокет может лишь владелец.
    path.parent.mkdir(parents=True, exist_ok=True)
    with (path.parent / '.owner').open('a') as owner, socket.socket(socket.AF_UNIX) as listener:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.chown(path.parent, 0, ADMIN_GID)
        path.parent.chmod(0o750)
        if path.is_socket():
            path.unlink()
        listener.bind(str(path))
        try:
            os.chown(path, 0, ADMIN_GID)
            path.chmod(0o660)
            listener.listen(8)
            listener.settimeout(0.5)
            yield listener
        finally:
            path.unlink(missing_ok=True)


def receive(connection):
    # Клиент закрывает запись после одного JSON-запроса. Ограничиваем и размер, и всё время чтения.
    deadline = time.monotonic() + 5
    raw = bytearray()
    while len(raw) <= helper.MAX_REQUEST:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        connection.settimeout(left)
        data = connection.recv(helper.MAX_REQUEST + 1 - len(raw))
        if not data:
            break
        raw.extend(data)
    return raw


def respond(connection, answer):
    with connection:
        try:
            connection.settimeout(5)
            connection.sendall(json.dumps(answer, ensure_ascii=False).encode())
        except OSError:
            # Потеря HTTP-клиента не отменяет транзакцию и откат.
            pass


def execute(connection, raw, service):
    try:
        answer = helper.dispatch(raw, service)
    except Exception as exc:
        # Изолируем сбой запроса от процесса VPN. Текст исключения может содержать ключи.
        print(f'Непредвиденная ошибка обработчика: {type(exc).__name__}', file=sys.stderr)
        answer = {'ok': False, 'error': 'Ошибка обработчика. Проверьте конфигурацию и состояние VPN.'}
    respond(connection, answer)


def serve(listener, service, stopping):
    # В очереди нельзя оставлять запросы на изменение с устаревшими данными.
    # При SIGTERM дожидаемся выполняющейся транзакции до остановки Rust.
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = None
        while not stopping():
            if job is not None and job.done():
                job.result()
                job = None
            if job is None:
                service.active()  # При неожиданном выходе сработает политика restart контейнера.
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            try:
                raw = receive(connection)
            except OSError:
                connection.close()
                continue
            if stopping() or (job is not None and not job.done()):
                respond(connection, {'ok': False, 'conflict': True, 'error': 'Операция уже выполняется.'})
                continue
            if job is not None:
                job.result()
            job = pool.submit(execute, connection, raw, service)
            del raw


def main():
    stopping = False

    def shutdown(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    os.umask(0o077)
    helper.LOCK.parent.mkdir(exist_ok=True)
    service = ChildService(load_settings().orchestrator_config)
    with worker_socket(SOCKET_PATH) as listener:
        try:
            service.start()
            serve(listener, service, lambda: stopping)
        finally:
            service.close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, helper.UserError) as exc:
        print(f'Ошибка контейнера оркестратора: {exc}', file=sys.stderr)
        sys.exit(1)
