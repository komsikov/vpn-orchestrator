"""Привилегированные операции панели управления VPN."""

import base64
import hashlib
from dataclasses import dataclass
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Protocol
import unicodedata

from settings import load_settings


WG = 'wg'
WG_QUICK = 'wg-quick'
AWG = 'awg'
AWG_QUICK = 'awg-quick'
SYSTEMCTL = 'systemctl'
IP = 'ip'
PING = 'ping'
SERVICE = 'vpn-orchestrator.service'
LOCK = Path('/run/lock/vpn-admin.lock')
PROFILE_DIRS = {'wireguard': Path('/etc/wireguard'), 'amneziawg': Path('/etc/amnezia')}
MAX_REQUEST = 128 * 1024
MAX_PROFILE = 24 * 1024
PEER_HEADER = re.compile(r'(?im)^[ \t]*\[peer\][ \t]*(?:#.*)?$')
PAGE_SIZE = 50
STOP_TIMEOUT = 130
START_TIMEOUT = 20
READY_TIMEOUT = 120
INTERFACE_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,14}')
AWG_NUMBERS = {'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4'}
AWG_HEADERS = {f'H{i}' for i in range(1, 5)}
AWG_SIGNATURES = {f'I{i}' for i in range(1, 6)}
ENVIRONMENT = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}


class UserError(Exception):
    pass


class Conflict(UserError):
    """Данные изменились или операция затрагивает чужой ресурс."""


class Service(Protocol):
    def active(self, timeout: float = 8) -> bool: ...
    def stop(self) -> None: ...
    def start(self) -> None: ...


class SystemdService:
    def active(self, timeout=8):
        return command([SYSTEMCTL, 'is-active', '--quiet', SERVICE], timeout=timeout).returncode == 0

    def stop(self):
        output([SYSTEMCTL, 'stop', SERVICE], timeout=STOP_TIMEOUT,
               message='Не удалось остановить оркестратор.')
        result = command([SYSTEMCTL, 'show', '--property=ActiveState', '--value', SERVICE])
        if result.returncode or result.stdout.strip() != b'inactive':
            raise UserError('Остановка оркестратора не подтверждена.')

    def start(self):
        output([SYSTEMCTL, 'start', SERVICE], timeout=START_TIMEOUT,
               message='Не удалось запустить оркестратор.')


SYSTEMD = SystemdService()


@dataclass(frozen=True)
class Runtime:
    interface: str
    ingress: Path
    subnet: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address
    endpoint: str
    endpoint_host: str
    client_dns: tuple[str, ...]
    client_mtu: int
    orchestrator: Path
    orchestrator_text: str
    interface_config: str
    peer_blocks: list[str]
    service: Service

    def device_number(self, address):
        first = self.subnet.network_address + (1 if self.subnet.prefixlen < 31 else 0)
        return int(address) - int(first) + (address < self.gateway)


def load_runtime(service=SYSTEMD):
    settings = load_settings()
    if settings.orchestrator_config.is_symlink() or not settings.orchestrator_config.is_file():
        raise UserError('Панели нужен обычный файл конфигурации оркестратора.')
    raw = settings.orchestrator_config.read_bytes().decode('utf-8')
    try:
        server = tomllib.loads(raw)['server']
        interface = server['interface']
        server_type = server.get('type', server.get('server_type', 'wireguard'))
        subnet = ipaddress.IPv4Network(server['subnet'], strict=False)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise UserError('Проверьте раздел [server] в конфигурации vpn-orchestrator.') from exc
    if server_type != 'wireguard':
        raise UserError('Панель поддерживает входящий интерфейс WireGuard.')
    if not isinstance(interface, str) or not INTERFACE_NAME.fullmatch(interface) or interface in {'all', 'interfaces'}:
        raise UserError('Укажите допустимое имя входящего интерфейса WireGuard.')
    path = server.get('config_path', str(PROFILE_DIRS['wireguard'] / f'{interface}.conf'))
    if not isinstance(path, str):
        raise UserError('Проверьте путь к входящему конфигу WireGuard.')
    ingress = Path(path)
    if not ingress.is_absolute() or ingress.name != f'{interface}.conf':
        raise UserError('Укажите абсолютный путь к входящему конфигу с именем интерфейса.')
    if not ingress.is_file() or ingress.is_symlink():
        raise UserError('Панели нужен обычный файл входящего конфига WireGuard.')
    if ingress.samefile(settings.orchestrator_config):
        raise Conflict('Входящий интерфейс и оркестратор должны использовать разные файлы.')
    interface_config, blocks = read_device_config(ingress)
    values = re.findall(r'(?im)^[ \t]*Address[ \t]*=[ \t]*([^#\n]+)', interface_config)
    try:
        addresses = [ipaddress.ip_interface(item.strip()) for value in values for item in value.split(',')]
    except ValueError as exc:
        raise UserError('Проверьте поле Address во входящем конфиге WireGuard.') from exc
    gateways = {item.ip for item in addresses if item.version == 4 and item.ip in subnet}
    if len(gateways) != 1:
        raise UserError('Укажите один IPv4-адрес входящего интерфейса из подсети [server].subnet.')
    return Runtime(
        interface, ingress, subnet, gateways.pop(), settings.endpoint, settings.endpoint_host,
        settings.client_dns, settings.client_mtu, settings.orchestrator_config, raw, interface_config, blocks, service,
    )


def command(arguments, *, body=None, timeout=8):
    try:
        return subprocess.run(
            arguments, input=body if body is not None else b'', capture_output=True,
            timeout=timeout, env=ENVIRONMENT, check=False,
        )
    except FileNotFoundError as exc:
        raise UserError(f'Установите системную утилиту {arguments[0]}.') from exc


def output(arguments, *, body=None, message, timeout=8):
    result = command(arguments, body=body, timeout=timeout)
    if result.returncode:
        raise UserError(message)
    return result.stdout


def string_field(request, field, limit=60):
    value = request.get(field)
    if not isinstance(value, str):
        raise UserError('Заполните обязательные поля.')
    value = value.strip()
    if not 1 <= len(value) <= limit or any(unicodedata.category(c).startswith('C') for c in value):
        raise UserError(f'Введите название длиной до {limit} символов.')
    return value


def read_device_config(path):
    raw = path.read_text(encoding='utf-8')
    headers = list(PEER_HEADER.finditer(raw))
    if not headers:
        return raw, []
    blocks = [raw[header.start():headers[i+1].start() if i+1 < len(headers) else len(raw)]
              for i, header in enumerate(headers)]
    return raw[:headers[0].start()], blocks


def peer_id(key):
    return hashlib.sha256(base64.b64decode(key)).hexdigest()


def peer_data(blocks, runtime):
    if re.search(r'(?im)^[ \t]*(?:AllowedIPs|PublicKey)[ \t]*=', runtime.interface_config):
        raise UserError('Проверьте секции [Peer] во входящем конфиге WireGuard.')
    devices = []
    used_addresses = set()
    used_keys = set()
    for block in blocks:
        allowed = re.findall(r'(?im)^[ \t]*AllowedIPs[ \t]*=[ \t]*([^#\r\n]*)', block)
        public = re.findall(r'(?im)^[ \t]*PublicKey[ \t]*=[ \t]*([^#\r\n]*)', block)
        title = re.search(r'(?m)^# Название: ([^\r\n]+)', block)
        if len(allowed) != 1 or ',' in allowed[0] or len(public) != 1 or not valid_key(public[0].strip()):
            raise UserError('Каждому пиру нужны один публичный ключ и один IPv4-адрес /32.')
        try:
            address = ipaddress.IPv4Interface(allowed[0].strip())
        except ValueError as exc:
            raise UserError('Проверьте AllowedIPs устройств. Нужен один IPv4-адрес /32.') from exc
        if address.network.prefixlen != 32 or address.ip not in runtime.subnet or address.ip == runtime.gateway:
            raise UserError('Устройство должно иметь отдельный адрес /32 из подсети клиентов.')
        key = public[0].strip()
        # Адрес может перейти другому устройству, поэтому отзыв привязан к ключу пира.
        identity = peer_id(key)
        if identity in used_keys or address.ip in used_addresses:
            raise UserError('Во входящем конфиге повторяются ключи или адреса устройств.')
        used_keys.add(identity)
        used_addresses.add(address.ip)
        devices.append({
            'id': identity, 'address': str(address),
            'name': title.group(1).strip()[:64] if title else f'Устройство {runtime.device_number(address.ip)}',
            'public_key': key,
        })
    return devices


def upstream_data(raw):
    try:
        parsed = tomllib.loads(raw)
        configs = parsed['upstream']
        table = parsed.get('routing', {}).get('route_table', 100)
        if type(table) is not int or not 0 < table <= 0xFFFFFFFF or table in {253, 254, 255}:
            raise ValueError
        if not isinstance(configs, list) or any(not isinstance(item, dict) for item in configs):
            raise ValueError
        if any(not all(isinstance(item.get(key), str) for key in ('name', 'interface', 'type')) for item in configs):
            raise ValueError
        return configs, table
    except (tomllib.TOMLDecodeError, KeyError, TypeError, ValueError) as exc:
        raise UserError('Не удалось прочитать конфигурацию vpn-orchestrator.') from exc


def route_status(table, configs, server, *, deadline=None):
    """Интерфейс считается прямым только при совпадении с default в main."""
    def routes(number):
        result = command([IP, '-j', '-N', '-4', 'route', 'show', 'table', str(number), 'default'],
                         timeout=remaining(deadline, 4) if deadline is not None else 4)
        if result.returncode:
            if b'FIB table does not exist' in result.stderr:
                return []
            raise UserError('Не удалось прочитать таблицу маршрутов.')
        return json.loads(result.stdout)

    try:
        current = routes(table)
        if current == []:
            return 'none', None
        if not isinstance(current, list) or len(current) != 1:
            return 'unknown', None
        route = current[0]
        interface = route.get('dev')
        if not interface or interface == server or str(route.get('protocol')) != '242':
            return 'unknown', None
        matches = [item for item in configs if item['interface'] == interface]
        if matches:
            if len(matches) == 1 and matches[0].get('enabled', True):
                return 'vpn', interface
            return 'unknown', None
        if any(r.get('dev') == interface and r.get('gateway') == route.get('gateway')
               for r in routes('main')):
            return 'direct', interface
    except (UserError, OSError, subprocess.TimeoutExpired, ValueError, TypeError, AttributeError):
        pass
    return 'unknown', None


def page(items, number):
    if type(number) is not int or number < 1:
        raise UserError('Неверный номер страницы.')
    pages = max(1, (len(items) + PAGE_SIZE - 1) // PAGE_SIZE)
    number = min(number, pages)
    offset = (number - 1) * PAGE_SIZE
    return items[offset:offset+PAGE_SIZE], {'number': number, 'pages': pages, 'total': len(items)}


def state(request, runtime):
    device_error = None
    try:
        peers = peer_data(runtime.peer_blocks, runtime)
    except UserError as exc:
        # Неподдерживаемые пиры не должны скрывать сведения о маршруте.
        peers = []
        device_error = str(exc)
    devices, device_page = page(peers, request.get('devices_page', 1))
    times = {}
    if devices:
        handshakes = command([WG, 'show', runtime.interface, 'latest-handshakes'])
        if handshakes.returncode == 0:
            for row in handshakes.stdout.decode('ascii').splitlines():
                public, when = row.split()
                times[public] = int(when)
    now = int(time.time())
    for device in devices:
        last = times.get(device.pop('public_key'), 0)
        device.update(active=0 < last and now-last < 180, last_handshake=last)

    configs, table = upstream_data(runtime.orchestrator_text)
    mode, interface = route_status(table, configs, runtime.interface)
    active = interface if mode == 'vpn' else None
    active_name = next((item['name'][:64] for item in configs if item['interface'] == active), None)
    visible, upstream_page = page(configs, request.get('upstreams_page', 1))
    upstreams = []
    for item in visible:
        try:
            check_ownership(item, configs, runtime)
            editable = item['type'] in PROFILE_DIRS
        except UserError:
            editable = False
        upstreams.append({
            'id': item['interface'][:15], 'name': item['name'][:64], 'kind': item['type'],
            'enabled': item.get('enabled', True), 'active': item['interface'] == active,
            'replaceable': editable and managed_upstream_path(item) is not None,
            'toggleable': editable,
        })
    return {
        'devices': devices, 'upstreams': upstreams, 'endpoint': runtime.endpoint,
        'devices_page': device_page, 'upstreams_page': upstream_page, 'device_error': device_error,
        'service_active': runtime.service.active(), 'route_status': mode,
        'active_upstream': active, 'active_name': active_name,
    }


def stage_file(path, data, *, suffix=''):
    fd, filename = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent, suffix=suffix)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return temporary
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def atomic_write(path, data):
    temporary = stage_file(path, data)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def update_devices(candidate, runtime):
    message = 'WireGuard отклонил изменение. Проверьте состояние входящего интерфейса.'
    expected = runtime.interface_config + ''.join(runtime.peer_blocks)
    if runtime.ingress.read_text(encoding='utf-8') != expected:
        raise Conflict('Файл WireGuard изменился. Обновите список устройств.')
    previous = output([WG_QUICK, 'strip', str(runtime.ingress)], message=message)
    with tempfile.TemporaryDirectory(prefix='.vpn-admin-', dir=runtime.ingress.parent) as directory:
        temp = Path(directory) / runtime.ingress.name
        payload = candidate.encode('utf-8')
        atomic_write(temp, payload)
        stripped = output([WG_QUICK, 'strip', str(temp)], message=message)
        try:
            output([WG, 'syncconf', runtime.interface, '/dev/stdin'], body=stripped, message=message)
            if runtime.ingress.is_symlink() or runtime.ingress.read_text(encoding='utf-8') != expected:
                raise Conflict('Во время применения изменился файл WireGuard. Проверьте конфигурацию.')
            os.replace(temp, runtime.ingress)
        except (UserError, OSError, subprocess.TimeoutExpired) as exc:
            try:
                output([WG, 'syncconf', runtime.interface, '/dev/stdin'], body=previous, message=message)
            except (UserError, OSError, subprocess.TimeoutExpired) as rollback:
                raise UserError('Применение не удалось. Не удалось восстановить список устройств в WireGuard.') from rollback
            if isinstance(exc, Conflict):
                raise
            raise UserError(message) from exc


def create_device(request, runtime):
    name = string_field(request, 'name')
    interface, blocks = runtime.interface_config, runtime.peer_blocks
    used = {ipaddress.IPv4Interface(device['address']).ip for device in peer_data(blocks, runtime)}
    address = next((ip for ip in runtime.subnet.hosts() if ip != runtime.gateway and ip not in used), None)
    if address is None:
        raise UserError('В подсети WireGuard больше нет свободных адресов.')
    message = 'Не удалось создать ключи WireGuard.'
    private = output([WG, 'genkey'], message=message).decode('ascii').strip()
    public = output([WG, 'pubkey'], body=(private+'\n').encode('ascii'), message=message).decode('ascii').strip()
    preshared = output([WG, 'genpsk'], message=message).decode('ascii').strip()
    server_public = output([WG, 'show', runtime.interface, 'public-key'], message=message).decode('ascii').strip()
    if not all(valid_key(value) for value in (private, public, preshared, server_public)):
        raise UserError('Проверьте ключи входящего интерфейса WireGuard.')
    cidr = f'{address}/32'
    candidate = (interface+''.join(blocks)).rstrip()
    candidate += f'\n\n[Peer]\n# Название: {name}\nPublicKey = {public}\nPresharedKey = {preshared}\nAllowedIPs = {cidr}\n'
    update_devices(candidate, runtime)
    dns_line = f'DNS = {", ".join(runtime.client_dns)}\n' if runtime.client_dns else ''
    profile = (
        f'[Interface]\nPrivateKey = {private}\nAddress = {cidr}\n{dns_line}MTU = {runtime.client_mtu}\n\n'
        f'[Peer]\nPublicKey = {server_public}\nPresharedKey = {preshared}\nEndpoint = {runtime.endpoint}\n'
        'AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n'
    )
    return {
        'device': {'id': peer_id(public), 'address': cidr, 'name': name},
        'filename': f'vpn-{runtime.device_number(address):02d}.conf', 'config': profile,
    }


def revoke_device(request, runtime):
    interface, blocks = runtime.interface_config, runtime.peer_blocks
    selected = request.get('id')
    for index, device in enumerate(peer_data(blocks, runtime)):
        if device['id'] == selected:
            remaining_blocks = blocks[:index] + blocks[index+1:]
            update_devices(interface+''.join(remaining_blocks), runtime)
            return {}
    raise Conflict('Профиль изменился или удалён. Обновите список устройств.')


def valid_key(value):
    return re.fullmatch(r'[A-Za-z0-9+/]{43}=', value) and len(base64.b64decode(value, validate=True)) == 32


def profile_endpoint(value, runtime):
    host, separator, port = value.rpartition(':')
    if not separator or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise UserError('Укажите Endpoint с адресом и портом исходящего VPN.')
    host_key = host.lower().rstrip('.')
    if host.startswith('[') and host.endswith(']'):
        address = ipaddress.IPv6Address(host[1:-1])
    elif not re.fullmatch(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?', host):
        raise UserError('Проверьте адрес в Endpoint.')
    elif re.fullmatch(r'[0-9.]+', host_key):
        address = ipaddress.IPv4Address(host_key)
    else:
        address = None
    if address and (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local or getattr(address, 'scope_id', None)):
        raise UserError('Для Endpoint нужен доступный адрес VPN-сервера.')
    if host_key == runtime.endpoint_host or host_key == 'localhost':
        raise UserError('В качестве Endpoint укажите адрес исходящего VPN-сервера.')
    return value


def normalize_profile(raw, kind, interface, runtime):
    if not isinstance(raw, str) or len(raw.encode('utf-8')) > MAX_PROFILE:
        raise UserError('Вставьте конфигурацию VPN размером до 24 КБ.')
    data = {}
    section = None
    interface_keys = {'PrivateKey', 'Address', 'MTU', 'DNS', 'Table', 'ListenPort'}
    if kind == 'amneziawg':
        interface_keys |= AWG_NUMBERS | AWG_HEADERS | AWG_SIGNATURES
    peer_keys = {'PublicKey', 'PresharedKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'}
    for raw_line in raw.removeprefix('\ufeff').split('\n'):
        line = raw_line.partition('#')[0].strip()
        if not line:
            continue
        if line in ('[Interface]', '[Peer]'):
            if line in data or (line == '[Peer]' and '[Interface]' not in data):
                raise UserError('Для исходящего VPN нужен один раздел [Interface] и один [Peer].')
            section = line
            data[section] = {}
            continue
        key, separator, value = (part.strip() for part in line.partition('='))
        keys = interface_keys if section == '[Interface]' else peer_keys
        if section is None or not separator or key not in keys or key in data[section]:
            raise UserError('В конфиге VPN есть неизвестная, повторная или небезопасная директива.')
        if any(ord(character) < 32 or ord(character) > 126 for character in value):
            raise UserError('В параметрах VPN найдены недопустимые символы.')
        data[section][key] = value
    if set(data) != {'[Interface]', '[Peer]'}:
        raise UserError('Для исходящего VPN нужны разделы [Interface] и [Peer].')
    local, remote = data['[Interface]'], data['[Peer]']
    if not valid_key(local.get('PrivateKey', '')) or not valid_key(remote.get('PublicKey', '')):
        raise UserError('Проверьте PrivateKey и PublicKey в конфиге VPN.')
    if 'PresharedKey' in remote and not valid_key(remote['PresharedKey']):
        raise UserError('Проверьте PresharedKey в конфиге VPN.')
    addresses = [ipaddress.ip_interface(item.strip()) for item in local.get('Address', '').split(',') if item.strip()]
    addresses = [addr.ip for addr in addresses if addr.version == 4]
    if len(addresses) != 1:
        raise UserError('Укажите один IPv4-адрес в поле Address исходящего VPN.')
    address = addresses[0]
    live = json.loads(output([IP, '-j', '-4', 'addr', 'show'], message='Не удалось проверить адрес VPN.'))
    occupied = {addr['local'] for info in live if info['ifname'] != interface for addr in info.get('addr_info', [])}
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified or address in runtime.subnet or str(address) in occupied:
        raise UserError('Адрес исходящего VPN конфликтует с сетевыми адресами ВМ.')
    local['Address'] = f'{address}/32'
    local.pop('DNS', None)
    local.pop('ListenPort', None)
    local['Table'] = 'off'
    if 'MTU' in local and (not local['MTU'].isdigit() or not 576 <= int(local['MTU']) <= 1500):
        raise UserError('MTU должен быть числом от 576 до 1500.')
    routes = {ipaddress.ip_network(item.strip(), strict=False) for item in remote.get('AllowedIPs', '').split(',') if item.strip()}
    if ipaddress.IPv4Network('0.0.0.0/0') not in routes:
        raise UserError('Добавьте 0.0.0.0/0 в AllowedIPs исходящего VPN.')
    remote['AllowedIPs'] = '0.0.0.0/0'
    remote['Endpoint'] = profile_endpoint(remote.get('Endpoint', ''), runtime)
    keepalive = remote.get('PersistentKeepalive', '25')
    if keepalive.lower() == 'off':
        keepalive = '0'
    if not keepalive.isdigit() or not 0 <= int(keepalive) <= 65535:
        raise UserError('PersistentKeepalive должен быть числом от 0 до 65535.')
    remote['PersistentKeepalive'] = keepalive
    for key in local.keys() & AWG_NUMBERS:
        limit = 128 if key == 'Jc' else 1500
        if not re.fullmatch(r'[0-9]{1,4}', local[key]) or int(local[key]) > limit:
            raise UserError('Проверьте числовые параметры AmneziaWG.')
    for key in local.keys() & AWG_HEADERS:
        if not re.fullmatch(r'[0-9]{1,10}(?:\s*-\s*[0-9]{1,10})?', local[key]):
            raise UserError('Проверьте диапазоны заголовков AmneziaWG.')
    for key in local.keys() & AWG_SIGNATURES:
        if not local[key]:
            del local[key]
            continue
        if not re.fullmatch(r'(?:\s*<[A-Za-z0-9 _.,:+x=\-]{1,4096}>\s*)+', local[key]):
            raise UserError('Проверьте параметры сигнатур AmneziaWG.')
    return '\n\n'.join(section+'\n'+'\n'.join(f'{key} = {value}' for key, value in fields.items())
                       for section, fields in data.items())+'\n'


def managed_config_path(kind, interface):
    if kind not in PROFILE_DIRS or not INTERFACE_NAME.fullmatch(interface) or interface in {'all', 'interfaces'}:
        raise UserError('Этот VPN-конфиг управляется вне панели.')
    return PROFILE_DIRS[kind] / f'{interface}.conf'


def managed_upstream_path(item):
    try:
        path = managed_config_path(item['type'], item['interface'])
    except UserError:
        return None
    return path if item.get('config_path') == str(path) else None


def same_file(first, second):
    if first.resolve() == second.resolve():
        return True
    try:
        return first.samefile(second)
    except FileNotFoundError:
        return False


def check_ownership(item, configs, runtime):
    """Проверяем все записи, включая отключённые, до записи и остановки службы."""
    interface = item['interface']
    managed_config_path(item['type'], interface)
    others = [entry for entry in configs if entry is not item]
    if interface == runtime.interface or any(entry['interface'] == interface for entry in others):
        raise Conflict('Имя интерфейса занято сервером или другим VPN. Проверьте конфигурацию.')
    if 'config_path' not in item:
        return
    path = Path(item['config_path'])
    if not path.is_absolute() or path.is_symlink() or (path.exists() and not path.is_file()):
        raise Conflict('Для изменения VPN нужен обычный файл с абсолютным путём.')
    protected = [runtime.ingress, runtime.orchestrator]
    protected.extend(Path(entry['config_path']) for entry in others if entry.get('config_path'))
    if any(same_file(path, other) for other in protected):
        raise Conflict('Файл используется сервером или другим VPN. Изменение отменено.')


def render_upstream(raw, configs, index, fields):
    # Редактор нужен только операциям изменения TOML.
    import tomlkit
    from tomlkit.exceptions import TOMLKitError
    expected = tomllib.loads(raw)
    try:
        document = tomlkit.parse(raw)
        if index is None:
            document['upstream'].append(fields)
            expected['upstream'].append(fields)
        else:
            entry = document['upstream'][index]
            for key, value in fields.items():
                if configs[index].get(key) != value:
                    entry[key] = value
            expected['upstream'][index] = fields
        candidate = tomlkit.dumps(document)
        if tomllib.loads(candidate) != expected:
            raise ValueError
        return candidate
    except (TOMLKitError, ValueError, TypeError, KeyError, IndexError) as exc:
        raise UserError('Не удалось изменить TOML с сохранением остальных настроек.') from exc


def available_interface(kind, configs, runtime):
    used = {runtime.interface, *(item['interface'] for item in configs)}
    prefix = 'awg' if kind == 'amneziawg' else 'wg'
    start = 0 if kind == 'amneziawg' else 1
    for number in range(start, 32):
        interface = f'{prefix}{number}'
        path = managed_config_path(kind, interface)
        if interface not in used and not interface_exists(interface) and not os.path.lexists(path):
            return interface
    raise UserError('Не удалось подобрать свободное имя интерфейса для исходящего VPN.')


def interface_exists(name):
    return (Path('/sys/class/net') / name).exists()


def remaining(deadline, limit):
    left = deadline - time.monotonic()
    if left <= 0:
        raise UserError('Истекло время проверки исходящего VPN.')
    return min(limit, left)


def probe_ready(probe, expected_peer, deadline):
    protocol = AWG if probe['type'] == 'amneziawg' else WG
    name = probe['interface']
    target = str(ipaddress.IPv4Address(probe.get('health_check_target', '8.8.8.8')))
    timeout = min(probe.get('health_check_timeout', 3), 29)
    ping = [PING, '-n', '-q', '-c', '1', '-W', str(timeout), '-I', name, target]
    if command(ping, timeout=remaining(deadline, timeout + 1)).returncode:
        return False
    result = command([protocol, 'show', name, 'latest-handshakes'], timeout=remaining(deadline, 4))
    if result.returncode:
        return False
    peers = {p: int(t) for p, t in (row.split() for row in result.stdout.splitlines() if row)}
    if expected_peer is not None and set(peers) != {expected_peer.encode('ascii')}:
        return False
    return any(when > time.time() - 120 for when in peers.values())


def wait_upstream(raw, server, *, service=SYSTEMD, probe=None, expected_peer=None, allow_direct=False):
    configs, table = upstream_data(raw)
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if service.active(timeout=remaining(deadline, 4)):
            mode, _ = route_status(table, configs, server, deadline=deadline)
            if mode == 'vpn' and (not probe or probe_ready(probe, expected_peer, deadline)):
                return
            if mode == 'direct' and allow_direct:
                return
        time.sleep(remaining(deadline, 1))
    raise UserError('Служба не подтвердила рабочий маршрут или подключение VPN.')


APPLY_ERRORS = (UserError, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired)


def reason(error):
    # Не передаём аргументы команд, содержимое файлов и диагностический stderr.
    if isinstance(error, UserError):
        return str(error)
    if isinstance(error, subprocess.TimeoutExpired):
        return 'Превышено время ожидания команды.'
    return 'Не удалось прочитать или применить настройки.'


def apply_upstreams(runtime, candidate, *, path=None, profile=None, probe=None,
                    expected_peer=None, restart=True):
    configs, _ = upstream_data(candidate)
    if not any(item.get('enabled', True) for item in configs):
        raise UserError('Оставьте включённым хотя бы один исходящий VPN.')
    previous = runtime.orchestrator_text
    original = runtime.orchestrator.read_bytes()
    if original.decode('utf-8') != previous:
        raise Conflict('Конфигурация изменилась. Обновите список.')
    changes = []
    if path is not None:
        changes.append((path, path.read_bytes() if path.exists() else None, profile.encode('utf-8')))
    if candidate != previous:
        changes.append((runtime.orchestrator, original, candidate.encode('utf-8')))
    if restart:
        if not runtime.service.active():
            raise UserError('Сначала запустите оркестратор и проверьте его состояние.')
        old_configs, table = upstream_data(previous)
        mode, _ = route_status(table, old_configs, runtime.interface)
        try:
            runtime.service.stop()
        except APPLY_ERRORS as exc:
            # При таймауте systemctl задача остановки может продолжаться в systemd.
            raise UserError(f'{reason(exc)} Файлы не изменены. Проверьте состояние службы через SSH.') from exc

    written = []
    start_attempted = False
    try:
        # Оркестратор не снимает интерфейсы, созданные другим сервисом.
        if path is not None and interface_exists(path.stem):
            raise Conflict('Интерфейс управляется вне оркестратора. Файл оставлен без изменений.')
        for filename, old, new in changes:
            if filename.is_symlink() or (filename.read_bytes() if filename.exists() else None) != old:
                raise Conflict('Файл изменился во время операции.')
            # Копия рядом с файлом позволяет восстановить его через rename даже при полном диске.
            backup = stage_file(filename, old, suffix='.rollback') if old is not None else None
            try:
                atomic_write(filename, new)
            except APPLY_ERRORS:
                if backup is not None:
                    backup.unlink(missing_ok=True)
                raise
            written.append((filename, backup, new))
        if restart:
            start_attempted = True
            runtime.service.start()
            wait_upstream(candidate, runtime.interface, service=runtime.service, probe=probe, expected_peer=expected_peer)
    except APPLY_ERRORS as exc:
        failures = []
        if start_attempted:
            try:
                runtime.service.stop()
            except APPLY_ERRORS as stop_error:
                raise UserError(f'{reason(exc)} Откат прерван. {reason(stop_error)} '
                                'Проверьте службу и копии .rollback через SSH.') from stop_error
        for filename, backup, applied in reversed(written):
            try:
                if filename.is_symlink() or filename.read_bytes() != applied:
                    raise Conflict('Файл изменился после записи. Проверьте его вручную.')
                if backup is None:
                    filename.unlink()
                else:
                    os.replace(backup, filename)
            except APPLY_ERRORS as rollback_error:
                failures.append(f'{filename.name} — {reason(rollback_error)}')
        if restart and not failures:
            try:
                runtime.service.start()
                wait_upstream(previous, runtime.interface, service=runtime.service, allow_direct=mode == 'direct')
            except APPLY_ERRORS as rollback_error:
                failures.append(reason(rollback_error))
        if failures:
            details = ' '.join(failures)
            raise UserError(f'{reason(exc)} Откат не подтверждён. {details} '
                            'Проверьте службу и копии .rollback через SSH.') from exc
        error_class = Conflict if isinstance(exc, Conflict) else UserError
        raise error_class(f'{reason(exc)} Прежняя конфигурация восстановлена.') from exc
    for _, backup, _ in written:
        if backup is not None:
            try:
                backup.unlink(missing_ok=True)
            except OSError:
                print(f'Настройки применены. Удалите резервную копию {backup} вручную.', file=sys.stderr)


def find_upstream(configs, interface):
    matches = [(index, item) for index, item in enumerate(configs) if item['interface'] == interface]
    if len(matches) != 1:
        raise Conflict('Туннель отсутствует или имя интерфейса неоднозначно. Обновите список.')
    return matches[0]


def set_upstream(request, runtime):
    name = string_field(request, 'name')
    kind = request.get('kind')
    if not isinstance(kind, str) or kind not in PROFILE_DIRS:
        raise UserError('Выберите WireGuard или AmneziaWG.')
    raw = runtime.orchestrator_text
    configs, _ = upstream_data(raw)
    requested_id = request.get('id')
    index, previous = find_upstream(configs, requested_id) if requested_id else (None, {})
    if any(item['name'] == name and i != index for i, item in enumerate(configs)):
        raise UserError('VPN с таким названием уже существует.')
    if previous:
        check_ownership(previous, configs, runtime)
        if managed_upstream_path(previous) is None:
            raise UserError('Этот VPN-конфиг управляется вне панели.')
    interface = previous['interface'] if previous.get('type') == kind else available_interface(kind, configs, runtime)
    path = managed_config_path(kind, interface)
    fields = {**previous, 'name': name, 'type': kind, 'interface': interface, 'config_path': str(path)}
    other_configs = [item for item in configs if item is not previous]
    check_ownership(fields, other_configs, runtime)
    profile = normalize_profile(request.get('config'), kind, interface, runtime)
    quick = AWG_QUICK if kind == 'amneziawg' else WG_QUICK
    with tempfile.TemporaryDirectory(prefix='.vpn-admin-', dir=path.parent) as directory:
        temp = Path(directory) / path.name
        atomic_write(temp, profile.encode('utf-8'))
        output([quick, 'strip', str(temp)], message='Утилита VPN не смогла прочитать конфигурацию.')
    candidate = render_upstream(raw, configs, index, fields)
    enabled = fields.get('enabled', True)
    peer = next(line.split(' = ', 1)[1] for line in profile.splitlines() if line.startswith('PublicKey = '))
    apply_upstreams(runtime, candidate, path=path, profile=profile, restart=enabled,
                    probe=fields if enabled else None, expected_peer=peer)
    # При смене протокола прежний файл мог быть создан вручную. Не удаляем его.
    return {}


def toggle_upstream(request, runtime):
    enabled = request.get('enabled')
    if type(enabled) is not bool:
        raise UserError('Укажите, включить или выключить исходящий VPN.')
    raw = runtime.orchestrator_text
    configs, _ = upstream_data(raw)
    index, existing = find_upstream(configs, request.get('id'))
    if existing['type'] not in PROFILE_DIRS:
        raise UserError('Этот тип исходящего VPN доступен только для просмотра.')
    check_ownership(existing, configs, runtime)
    if existing.get('enabled', True) == enabled:
        return {}
    fields = {**existing, 'enabled': enabled}
    candidate = render_upstream(raw, configs, index, fields)
    apply_upstreams(runtime, candidate, probe=fields if enabled else None)
    return {}


OPERATIONS = {
    'state': state, 'create_device': create_device, 'revoke_device': revoke_device,
    'set_upstream': set_upstream, 'toggle_upstream': toggle_upstream,
}


def dispatch(raw, service):
    try:
        if len(raw) > MAX_REQUEST:
            raise UserError('Запрос превышает допустимый размер.')
        request = json.loads(raw)
        if not isinstance(request, dict) or not isinstance(request.get('action'), str) or request['action'] not in OPERATIONS:
            raise UserError('Неизвестная операция.')
        action = request['action']
        with LOCK.open('a') as lock:
            lock_type = fcntl.LOCK_SH if action == 'state' else fcntl.LOCK_EX
            try:
                fcntl.flock(lock, lock_type | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Conflict('Изменение VPN уже выполняется. Повторите запрос после завершения.') from exc
            result = OPERATIONS[action](request, load_runtime(service))
        answer = {'ok': True, **result}
    except UserError as exc:
        answer = {'ok': False, 'error': str(exc), 'conflict': isinstance(exc, Conflict)}
    except (ValueError, TypeError, KeyError, UnicodeError):
        answer = {'ok': False, 'error': 'Проверьте формат указанных параметров и конфигурации VPN.'}
    except subprocess.TimeoutExpired:
        answer = {'ok': False, 'error': 'Сетевая команда не завершилась вовремя.'}
    except OSError:
        answer = {'ok': False, 'error': 'Не удалось прочитать или сохранить настройки VPN.'}
    return answer


if __name__ == '__main__':
    os.umask(0o077)
    answer = dispatch(sys.stdin.buffer.readline(MAX_REQUEST + 1), SYSTEMD)
    print(json.dumps(answer, ensure_ascii=False), flush=True)
