#!/usr/bin/env python3
"""Реальные маршруты/DNS/NAT в одноразовом Linux-контейнере, без внешних VPN.

Требует VPN_BYPASS_TEST_ISOLATED=1 и NET_ADMIN/SYS_ADMIN: меняет сеть контейнера.
Запуск: python3 tests/bypass_linux.py /path/to/linux/vpn-orchestrator
"""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ECHO_ADDRESSES = ["198.51.100.123"] + [f"203.0.113.{i}" for i in [10, 11, 12, 13, 14, 15, 16, 99]]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs).stdout


def wait_for(check, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("ожидаемое условие не наступило")


def name_bytes(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"


def read_exact(conn, size):
    data = b""
    while len(data) < size:
        block = conn.recv(size - len(data))
        if not block:
            raise EOFError()
        data += block
    return data


def dns_answer(query):
    offset, parts = 12, []
    while query[offset]:
        size = query[offset]
        parts.append(query[offset + 1:offset + 1 + size].decode())
        offset += 1 + size
    name = ".".join(parts)
    offset += 1
    qtype = struct.unpack("!H", query[offset:offset + 2])[0]
    answers = []
    addresses = {
        "direct.example.test": ["203.0.113.11"],
        "deep.child.only.example.test": ["203.0.113.12"],
        "only.example.test": ["203.0.113.13"],
        "superdirect.example.test": ["203.0.113.14"],
        "alias.direct.example.test": ["203.0.113.15", "203.0.113.16"],
        "normal.example.test": ["203.0.113.11"],
    }
    if qtype == 1:
        owner = b"\xc0\x0c"
        if name.startswith("alias.") or name == "normal.example.test":
            target = name_bytes("direct.example.test" if name == "normal.example.test" else "target.cdn.invalid")
            answers.append(owner + struct.pack("!HHIH", 5, 1, 60, len(target)) + target)
            owner = target
        for address in addresses.get(name, []):
            answers.append(owner + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address))
    return query[:2] + struct.pack("!HHHHH", 0x8180, 1, len(answers), 0, 0) + query[12:offset + 4] + b"".join(answers)


def serve():
    def udp_dns():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 53))
        while True:
            data, addr = sock.recvfrom(4096)
            sock.sendto(dns_answer(data), addr)

    def tcp_dns():
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 53))
        sock.listen()
        while True:
            conn, _ = sock.accept()
            with conn:
                query = read_exact(conn, struct.unpack("!H", read_exact(conn, 2))[0])
                answer = dns_answer(query)
                conn.sendall(struct.pack("!H", len(answer)) + answer)

    def udp_echo(sock):
        while True:
            _, addr = sock.recvfrom(4096)
            sock.sendto(addr[0].encode(), addr)

    def tcp_echo():
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 18080))
        sock.listen()
        while True:
            conn, addr = sock.accept()
            with conn:
                conn.sendall(addr[0].encode())

    for address in ECHO_ADDRESSES:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((address, 18080))
        threading.Thread(target=udp_echo, args=(sock,), daemon=True).start()
    for target in [udp_dns, tcp_dns, tcp_echo]:
        threading.Thread(target=target, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


def client(action, target, protocol):
    tcp = protocol == "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect(("10.8.0.1" if action == "dns" else target, 53 if action == "dns" else 18080))
        if action == "echo":
            if not tcp:
                sock.send(b"hello")
            print(sock.recv(4096).decode())
        else:
            query = b"\x12\x34" + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + name_bytes(target) + struct.pack("!HH", 1, 1)
            sock.sendall(struct.pack("!H", len(query)) + query if tcp else query)
            data = read_exact(sock, struct.unpack("!H", read_exact(sock, 2))[0]) if tcp else sock.recv(4096)
            assert data[:2] == b"\x12\x34" and data[3] & 15 == 0, data.hex()


def main(binary):
    assert sys.platform == "linux" and os.environ.get("VPN_BYPASS_TEST_ISOLATED") == "1", "только в выделенном контейнере"
    script = str(Path(__file__).resolve())
    processes, namespaces = [], []
    with tempfile.TemporaryDirectory(prefix="bypass-linux-") as tmp:
        root = Path(tmp)
        try:
            for ns in ["bypass-client", "bypass-internet"]:
                run("ip", "netns", "add", ns)
                namespaces.append(ns)
                run("ip", "-n", ns, "link", "set", "lo", "up")
            for host, peer, ns, host_ip, peer_ip in [
                ("wg0", "client0", "bypass-client", "10.8.0.1", "10.8.0.2"),
                ("wan0", "internet0", "bypass-internet", "192.0.2.2", "192.0.2.1"),
                ("wg1", "vpn1", "bypass-internet", "10.71.0.2", "10.71.0.1"),
                ("wg2", "vpn2", "bypass-internet", "10.72.0.2", "10.72.0.1"),
                ("wan1", "internet1", "bypass-internet", "192.0.3.2", "192.0.3.1"),
            ]:
                run("ip", "link", "add", host, "type", "veth", "peer", "name", peer)
                run("ip", "link", "set", peer, "netns", ns)
                run("ip", "addr", "add", host_ip + "/24", "dev", host)
                run("ip", "link", "set", host, "up")
                run("ip", "-n", ns, "addr", "add", peer_ip + "/24", "dev", peer)
                run("ip", "-n", ns, "link", "set", peer, "up")
            run("ip", "-n", "bypass-client", "route", "add", "default", "via", "10.8.0.1")
            run("ip", "route", "replace", "default", "via", "192.0.2.1", "dev", "wan0")
            assert Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1", "задайте Docker --sysctl net.ipv4.ip_forward=1"
            assert Path("/proc/sys/net/ipv4/conf/default/rp_filter").read_text().strip() == "0", "задайте Docker --sysctl net.ipv4.conf.default.rp_filter=0"
            for address in ECHO_ADDRESSES:
                run("ip", "-n", "bypass-internet", "addr", "add", address + "/32", "dev", "lo")
            server = subprocess.Popen(["ip", "netns", "exec", "bypass-internet", sys.executable, script, "--serve"], stdout=subprocess.PIPE, text=True)
            processes.append(server)
            assert server.stdout.readline().strip() == "ready"
            (root / "direct.txt").write_text("203.0.113.10\n198.51.100.0/24\n198.51.100.123\ndirect.example.test\n*.only.example.test\n")
            config = '''[server]
interface="wg0"
subnet="10.8.0.0/24"
[[upstream]]
name="primary"
type="wireguard"
interface="wg1"
health_check_target="192.0.2.1"
health_check_interval=1
health_check_timeout=1
failover_threshold=1
[[upstream]]
name="backup"
type="wireguard"
interface="wg2"
health_check_target="192.0.2.1"
health_check_interval=1
health_check_timeout=1
failover_threshold=1
[routing]
enable_ip_forward=false
[routing.bypass]
file="direct.txt"
dns_upstreams=["192.0.2.1"]
'''
            (root / "config.toml").write_text(config)
            with (root / "daemon.log").open("w") as log:
                daemon = subprocess.Popen([binary, "-c", str(root / "config.toml"), "--skip-server"], stdout=log, stderr=log, env=dict(os.environ, NO_COLOR="1"))
                processes.append(daemon)

                def output():
                    text = (root / "daemon.log").read_text()
                    assert daemon.poll() is None, text
                    return text

                def query(action, target, protocol="udp"):
                    return run("ip", "netns", "exec", "bypass-client", sys.executable, script, "--client", action, target, protocol).strip()

                wait_for(lambda: 'event="vpn_activated"' in output())
                for address in ["203.0.113.10", "198.51.100.123"]:
                    assert query("echo", address) == "192.0.2.2"
                assert query("echo", "203.0.113.99") == "10.71.0.2"
                # Обычный ответ с CNAME не наполняет набор и не кеширует целевое имя
                # перед его последующим запросом через доменное правило.
                query("dns", "normal.example.test")
                initial = json.loads(run("nft", "-j", "list", "set", "ip", "vpn_orchestrator_bypass", "dns4"))
                assert all(not item["set"].get("elem", []) for item in initial["nftables"] if "set" in item)
                for name in ["direct.example.test", "deep.child.only.example.test", "only.example.test", "superdirect.example.test", "alias.direct.example.test"]:
                    query("dns", name)
                query("dns", "direct.example.test", "tcp")
                nft = json.loads(run("nft", "-j", "list", "set", "ip", "vpn_orchestrator_bypass", "dns4"))
                members = next(item["set"].get("elem", []) for item in nft["nftables"] if "set" in item)
                assert set(members) == {"203.0.113.11", "203.0.113.12", "203.0.113.15", "203.0.113.16"}, members
                for address in ["203.0.113.11", "203.0.113.12", "203.0.113.15", "203.0.113.16"]:
                    assert query("echo", address) == "192.0.2.2"
                assert query("echo", "203.0.113.11", "tcp") == "192.0.2.2"
                for address in ["203.0.113.13", "203.0.113.14"]:
                    assert query("echo", address) == "10.71.0.2"
                run("ip", "route", "del", "default", "metric", "1", "table", "103")
                wait_for(lambda: "dev wan0" in run("ip", "route", "show", "table", "103"))
                assert query("echo", "203.0.113.11") == "192.0.2.2"
                run("ip", "-n", "bypass-internet", "link", "set", "vpn1", "down")
                wait_for(lambda: 'event="vpn_activated" upstream=backup' in output())
                assert query("echo", "203.0.113.99") == "10.72.0.2"
                assert query("echo", "203.0.113.11") == "192.0.2.2"
                run("ip", "route", "replace", "default", "via", "192.0.3.1", "dev", "wan1")
                wait_for(lambda: 'event="bypass_direct_ready" interface=wan1' in output())
                assert query("echo", "203.0.113.11") == "192.0.3.2"
                run("ip", "route", "del", "default")
                wait_for(lambda: 'event="bypass_direct_unavailable"' in output())
                assert "unreachable default" in run("ip", "route", "show", "table", "103")
                try:
                    query("echo", "203.0.113.10")
                    raise AssertionError("исключение ушло через VPN при отсутствии WAN")
                except subprocess.CalledProcessError:
                    pass
                assert query("echo", "203.0.113.99") == "10.72.0.2"
                run("ip", "route", "add", "default", "via", "192.0.2.1", "dev", "wan0")
                wait_for(lambda: run("ip", "route", "show", "table", "103").count("dev wan0") == 1)
                assert query("echo", "203.0.113.11") == "192.0.2.2"
                daemon.terminate()
                assert daemon.wait(timeout=10) == 0, (root / "daemon.log").read_text()
                assert "97:" not in run("ip", "rule", "show")
                assert subprocess.run(["nft", "list", "table", "ip", "vpn_orchestrator_bypass"], capture_output=True).returncode != 0
                print("OK: IPv4/CIDR, DNS UDP/TCP, CNAME/cache/multiple A, masks, NAT, failover, WAN change/loss/recovery, cleanup")
        except BaseException as error:
            if isinstance(error, subprocess.CalledProcessError):
                print(error.stderr, file=sys.stderr)
            if (root / "daemon.log").exists():
                print((root / "daemon.log").read_text(), file=sys.stderr)
            for args in [["ip", "rule", "show"], ["ip", "route", "show", "table", "103"], ["nft", "list", "table", "ip", "vpn_orchestrator_bypass"]]:
                result = subprocess.run(args, capture_output=True, text=True)
                print(result.stdout + result.stderr, file=sys.stderr)
            raise
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            for iface in ["wg0", "wg1", "wg2", "wan0", "wan1"]:
                subprocess.run(["ip", "link", "del", iface], capture_output=True)
            for ns in reversed(namespaces):
                subprocess.run(["ip", "netns", "del", ns], capture_output=True)


if __name__ == "__main__":
    if sys.argv[1] == "--serve":
        serve()
    elif sys.argv[1] == "--client":
        client(*sys.argv[2:])
    else:
        main(str(Path(sys.argv[1]).resolve()))
