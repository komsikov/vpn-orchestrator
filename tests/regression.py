#!/usr/bin/env python3
"""Black-box lifecycle regressions with fake network tools; never touches host networking.
Run after cargo build: python3 tests/regression.py
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = Path(__file__).resolve().parents[1] / "target/debug/vpn-orchestrator"
FAKE = r'''
import json, os, sys, time
from pathlib import Path
root = Path(os.environ["VPN_TEST_ROOT"])
name, args = Path(sys.argv[0]).name, sys.argv[1:]
with (root / "commands").open("a") as log:
    log.write(json.dumps([name, *args]) + "\n")
fail = root / "fail-command"
if fail.exists() and fail.read_text() in " ".join([name, *args]):
    print("injected command failure", file=sys.stderr)
    sys.exit(1)
if name == "ip":
    if args[:2] == ["link", "show"] and (root / ("hang-" + args[2])).exists():
        (root / "hanging-link").write_text(str(os.getpid()))
        time.sleep(60)
    if args[:2] == ["link", "show"] and (root / (args[2] + "-missing")).exists():
        print(f'Device "{args[2]}" does not exist.', file=sys.stderr)
        sys.exit(1)
    if args[:2] == ["link", "show"] and (root / (args[2] + "-link-down")).exists():
        print("5: test: <POINTOPOINT,NOARP> mtu 1420 state DOWN")
        sys.exit(0)
    if args[:3] == ["link", "set", "dev"]:
        (root / (args[3] + "-link-down")).unlink(missing_ok=True)
    if args[:2] == ["link", "show"]:
        print("5: test: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN")
    elif args[:3] == ["-4", "-o", "addr"]:
        if (root / "addresses").exists():
            print((root / "addresses").read_text())
        else:
            print("5: wg0 inet 10.8.0.1/24 scope global wg0")
    elif args == ["-4", "route", "show", "table", "main", "default"]:
        if not (root / "no-default").exists():
            print("default via 192.0.2.1 dev eth0 metric 100")
    elif args[:6] == ["-4", "-o", "-N", "route", "show", "table"]:
        if (root / ("occupied-" + args[6])).exists() and "proto" not in args:
            print("default dev wg1 proto 242 scope 253\n10.77.0.0/16 dev eth3 proto 4 scope 253")
        elif (root / ("stale-" + args[6])).exists():
            print("default dev wg1 proto 242")
        elif (root / "absent-tables").exists():
            print("Error: ipv4: FIB table does not exist.", file=sys.stderr)
            sys.exit(2)
    elif args[:2] == ["rule", "show"] and (root / ("existing-" + args[3])).exists():
        print(" ".join(args[2:]) + (" unreachable" if args[3] == "101" else ""))
    elif args[:2] == ["rule", "show"] and (root / ("stale-rule-" + args[3])).exists():
        print(" ".join(args[2:]) + " proto 242")
elif name in ("wg-quick", "awg-quick"):
    if args[0] == "up":
        if (root / "quick-stderr").exists():
            print((root / "quick-stderr").read_text(), file=sys.stderr)
            sys.exit(1)
        (root / (Path(args[1]).stem + "-missing")).unlink(missing_ok=True)
        if (root / "quick-conflict").exists():
            print("wg0 already exists, hook-token", file=sys.stderr)
            sys.exit(1)
elif name in ("wg", "awg") and "latest-handshakes" in args:
    if (root / "hang-peers").exists():
        (root / "peers-pid").write_text(str(os.getpid()))
        time.sleep(60)
elif name == "ping":
    interface = args[args.index("-I") + 1]
    if "-i" in args and (root / "slow-icmp-probe").exists():
        time.sleep(4)
    down = (root / (interface + "-down")).exists() or (root / (interface + "-link-down")).exists()
    if "-i" not in args:
        failures = root / (interface + "-failures")
        if failures.exists() and (remaining := int(failures.read_text())) > 0:
            failures.write_text(str(remaining - 1))
            down = True
        post = root / (interface + "-post-ping")
        if post.exists():
            action = post.read_text()
            post.unlink()
            if action == "hang":
                (root / "hanging-ping").write_text(str(os.getpid()))
                time.sleep(60)
            down = True
        if down:
            with (root / (interface + "-failed-pings")).open("a") as log:
                log.write(str(time.monotonic()) + "\n")
    if not down:
        print("64 bytes from 1.1.1.1: time=10.0 ms")
    print("1 packets transmitted, 0 received, 100% packet loss" if down else "1 packets transmitted, 1 received, 0% packet loss")
    sys.exit(1 if down else 0)
elif name == "curl":
    interface = args[args.index("--interface") + 1].removeprefix("if!")
    if any("%{speed_download}" in arg for arg in args):
        if (root / "slow-speed-test").exists():
            (root / "slow-speed-pid").write_text(str(os.getpid()))
            time.sleep(4)
        print("302" if (root / "download-redirect").exists() else "200")
        print("0" if (root / "download-redirect").exists() else "1000000")
        print("250000" if interface == "wg1" else "1250000")
        print("application/octet-stream")
        print("192.0.2.1\n0.01\n0.02\n0.03\n0.04\n1\nhttps://test.invalid/file")
    else:
        post = root / (interface + "-post-ping")
        if post.exists():
            post.unlink()
            print("503")
            sys.exit(0)
        if interface.startswith("tun") and (root / (interface + "-down")).exists():
            print("curl error for " + args[-1], file=sys.stderr)
            sys.exit(35)
        if (root / "slow-https-probe").exists():
            time.sleep(4)
        print("403" if (root / "https-forbidden").exists() else "200")
    if (root / "curl-fail").exists():
        print("curl error for " + args[-1], file=sys.stderr)
        sys.exit(28)
elif name == "iptables" and "-A" in args and "MASQUERADE" in args:
    interface = args[args.index("-o") + 1]
    # Сбой строго первой независимой проверки после применения NAT.
    failure = root / (interface + "-after-nat")
    if failure.exists():
        failure.rename(root / (interface + "-post-ping"))
elif name == "nft":
    table = root / "nft-table"
    if args[0] == "list":
        if not table.exists():
            print("No such file or directory", file=sys.stderr)
            sys.exit(1)
        print(table.read_text())
    elif args[0] == "delete":
        table.unlink(missing_ok=True)
    elif "-f" in args:
        table.write_text(sys.stdin.read())
elif name == "xray":
    with (root / "xray-starts").open("a") as log:
        log.write(str(time.time()) + "\n")
    for stream in (sys.stdout, sys.stderr):
        output = root / ("xray-" + ("stdout" if stream is sys.stdout else "stderr"))
        if output.exists():
            stream.buffer.write(output.read_bytes())
            stream.flush()
    (root / "xray-pid").write_text(str(os.getpid()))
    while not (root / "xray-fail").exists():
        time.sleep(0.05)
    sys.exit(23)
'''

CONFIG = '''
[server]
interface = "wg0"
subnet = "10.8.0.0/24"
{server}
[[upstream]]
name = "primary"
type = "wireguard"
interface = "wg1"
health_check_interval = 1
health_check_timeout = 1
failover_threshold = {threshold}
[[upstream]]
name = "backup"
type = "wireguard"
interface = "wg2"
health_check_interval = 1
health_check_timeout = 1
failover_threshold = 1
{extra_upstreams}
[routing]
enable_ip_forward = false
[nat]
masquerade = {nat}
use_nftables = {nft}
{extra}
'''

EXTERNAL_XRAY = '''
[[upstream]]
name = "external"
type = "xray"
interface = "tun3"
health_check_target = "https://check.invalid/private?token=hidden"
health_check_timeout = 2
health_check_interval = 1
failover_threshold = 1
'''

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vpn-regression-")
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, VPN_TEST_ROOT=str(self.root), NO_COLOR="1")
        self.env.pop("RUST_LOG", None)
        self.env["PATH"] = str(self.root) + os.pathsep + self.env["PATH"]
        for tool in ("ip", "ping", "curl", "wg", "awg", "wg-quick", "awg-quick", "iptables", "nft", "xray"):
            path = self.root / tool
            path.write_text("#!" + sys.executable + "\n" + FAKE)
            path.chmod(0o755)
        self.process = None
        self.log = (self.root / "output").open("w")

    def tearDown(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.close()
        self.temp.cleanup()

    def start(self, *, nat=False, nft=False, extra="", server="", extra_upstreams="", threshold=1, managed=None):
        config = self.root / "config.toml"
        contents = CONFIG.format(
            nat=str(nat).lower(), nft=str(nft).lower(), extra=extra, server=server,
            threshold=threshold, extra_upstreams=extra_upstreams,
        )
        if managed:
            line = f'interface = "{managed}"'
            contents = contents.replace(line, f'{line}\nconfig_path = "{self.root}/{managed}.conf"')
        config.write_text(contents)
        self.process = subprocess.Popen([str(BINARY), "-c", str(config)], env=self.env, stdout=self.log, stderr=self.log)

    def commands(self):
        path = self.root / "commands"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def wait_for(self, condition, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        self.fail((self.root / "output").read_text())

    def selected(self, interface):
        return ["ip", "route", "replace", "default", "dev", interface, "table", "100", "proto", "242"] in self.commands()

    def start_xray(self, *, failing=True, file_log=False):
        if failing:
            (self.root / "xray-fail").touch()
        (self.root / "xray.json").write_text('{}')
        extra = '[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[speed_test]\nenabled=true\ninterval=1'
        self.xray_log = self.root / ("xray-events" if file_log else "output")
        if file_log:
            extra += f'\n[logging]\nfile="{self.xray_log}"'
        self.start(
            extra=extra,
            extra_upstreams=f'[[upstream]]\nname="xray-backup"\ntype="xray"\ninterface="tun3"\nconfig_path="{self.root}/xray.json"\nhealth_check_interval=1\nhealth_check_timeout=1',
        )

    def xray_failures(self):
        if not self.xray_log.exists():
            return []
        return [line for line in self.xray_log.read_text().splitlines()
                if 'event="upstream_recovery_failed" upstream="xray-backup"' in line]

    def xray_starts(self):
        path = self.root / "xray-starts"
        return [float(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_xray_exit_23_obeys_shared_backoff_without_blocking_active_check(self):
        (self.root / "xray-stdout").write_bytes(
            b"Failed to start: main: failed to create server > test-uuid-123 > "
            b"open /proc/sys/net/ipv4/conf/all/rp_filter: read-only file system\n"
        )
        (self.root / "xray-stderr").write_bytes(b"\xff\x1btest-private-key\n" + b"x" * (256 * 1024))
        self.start_xray(file_log=True)
        self.wait_for(lambda: len(self.xray_failures()) >= 2, timeout=20)
        failures = self.xray_failures()
        first_retry_ms = int(re.search(r'retry_ms=(\d+)', failures[0])[1])
        second_retry_ms = int(re.search(r'retry_ms=(\d+)', failures[1])[1])
        self.assertTrue(5_000 <= first_retry_ms <= 10_000)
        self.assertTrue(10_000 <= second_retry_ms <= 20_000)
        starts = self.xray_starts()
        self.assertEqual(len(starts), 2)
        # Две секунды стартовой проверки Xray предшествуют отсчёту backoff.
        self.assertGreaterEqual(starts[1] - starts[0], 2 + first_retry_ms / 1000 - 0.1)
        self.assertIn('failures=2', failures[1])
        self.assertIn('xray завершился преждевременно: exit status: 23', failures[1])
        logs = self.xray_log.read_text()
        self.assertEqual(logs.count(
            'event="xray_process_exited" upstream="xray-backup" status=exit status: 23 '
            'reason="rp_filter_read_only" output_truncated=false'
        ), 2)
        for secret in ('test-uuid-123', 'test-private-key'):
            self.assertNotIn(secret, logs)
            self.assertNotIn(secret.encode(), (self.root / "output").read_bytes())
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"), timeout=3)
        self.assertEqual(len(self.xray_starts()), 2)
        # ICMP, периодический опрос и speed test продолжают запрашивать recovery.
        self.wait_for(lambda: len(self.xray_failures()) >= 3, timeout=25)
        starts = self.xray_starts()
        self.assertEqual(len(starts), 3)
        self.assertGreaterEqual(starts[2] - starts[1], 2 + second_retry_ms / 1000 - 0.1)
        self.assertIn('failures=3', self.xray_failures()[2])
        for failure in self.xray_failures():
            self.assertRegex(failure, r'next_retry_unix_ms=\d+')

    def test_xray_backoff_resets_only_after_confirmed_recovery(self):
        self.start_xray()
        self.wait_for(lambda: len(self.xray_failures()) == 1)
        self.assertIn('reason="no_output" output_truncated=false', self.xray_log.read_text())
        (self.root / "tun3-down").touch()
        (self.root / "xray-fail").unlink()
        # Процесс запустился, но HTTPS ещё не проходит. Backoff продолжает расти.
        self.wait_for(lambda: len(self.xray_failures()) == 2, timeout=15)
        self.assertIn('failures=2', self.xray_failures()[1])
        self.assertNotIn('upstream_recovery_succeeded', (self.root / "output").read_text())
        (self.root / "tun3-down").unlink()
        self.wait_for(lambda: 'event="upstream_recovery_succeeded" upstream="xray-backup" attempts=3' in (self.root / "output").read_text(), timeout=25)
        # Уже работающий процесс переиспользуется; после подтверждения счётчик — с нуля.
        self.assertEqual(len(self.xray_starts()), 2)
        (self.root / "xray-fail").touch()
        self.wait_for(lambda: len(self.xray_failures()) >= 3)
        failure = self.xray_failures()[2]
        self.assertIn('failures=1', failure)
        self.assertTrue(5_000 <= int(re.search(r'retry_ms=(\d+)', failure)[1]) <= 10_000)

    def test_missing_xray_interface_prevents_probe_route(self):
        (self.root / "tun3-missing").touch()
        self.start(extra_upstreams=EXTERNAL_XRAY)
        log = self.root / "output"
        self.wait_for(lambda: "TUN-интерфейса Xray tun3" in log.read_text())
        self.wait_for(lambda: self.selected("wg1"))
        for cmd in self.commands():
            self.assertNotIn("if!tun3", cmd)
            if cmd[:3] == ["ip", "route", "replace"]:
                self.assertNotIn("tun3", cmd)

    def test_xray_https_failure_rejects_locally_responsive_tun(self):
        for marker in ("wg1-down", "wg2-down", "tun3-down"):
            (self.root / marker).touch()
        self.start(extra_upstreams=EXTERNAL_XRAY, extra='[logging]\nlevel="debug"')
        log = self.root / "output"
        self.wait_for(lambda: 'event="direct_fallback_enabled"' in log.read_text())
        self.assertFalse(self.selected("tun3"))
        commands = self.commands()
        probe = next(c for c in commands if c[0] == "curl" and "if!tun3" in c)
        self.assertEqual(probe[-1], "https://check.invalid/private?token=hidden")
        self.assertEqual(probe[probe.index("--max-time") + 1], "2")
        self.assertIn("--head", probe)
        self.assertIn("--ipv4", probe)
        self.assertEqual(probe[probe.index("--noproxy") + 1], "*")
        self.assertFalse(any(c[0] == "xray" or c[:3] == ["ping", "-I", "tun3"] for c in commands))
        self.assertNotIn("private", log.read_text())
        self.assertNotIn("token=hidden", log.read_text())

    def test_xray_switch_verified_over_https_then_active_failure(self):
        (self.root / "wg2-down").touch()
        self.start(extra_upstreams=EXTERNAL_XRAY, nat=True)
        log = self.root / "output"
        self.wait_for(lambda: self.selected("wg1"))
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: 'to="external" action="switch" verification="post_activation_https"' in log.read_text())
        commands = self.commands()
        route = next(i for i, c in enumerate(commands) if c[0:6] == ["ip", "route", "replace", "default", "dev", "tun3"] and "100" in c)
        for section in (commands[:route], commands[route+1:]):
            self.assertTrue(any(c[0] == "curl" and "if!tun3" in c for c in section))
        (self.root / "wg2-down").unlink()
        (self.root / "tun3-down").touch()
        self.wait_for(lambda: 'from="external" to="backup" action="switch" verification="post_activation_ping"' in log.read_text())
        self.assertNotIn("token=hidden", log.read_text())

    def test_xray_https_postcheck_rolls_back_route_and_nat(self):
        (self.root / "wg2-down").touch()
        (self.root / "tun3-after-nat").write_text("fail")
        self.start(extra_upstreams=EXTERNAL_XRAY, nat=True)
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: 'event="direct_fallback_enabled"' in log.read_text())
        self.assertIn('verification="post_activation_https"', log.read_text())
        self.assertIn('HTTP 503', log.read_text())
        self.assertNotIn('event="vpn_activated" upstream=external', log.read_text())
        commands = self.commands()
        routes = [c[5] for c in commands if c[:5] == ["ip", "route", "replace", "default", "dev"] and "100" in c]
        nat = [c[c.index("-o") + 1] for c in commands if c[0] == "iptables" and "-A" in c and "MASQUERADE" in c]
        self.assertEqual(routes[:3], ["wg1", "tun3", "wg1"])
        self.assertEqual(nat, ["wg1", "tun3", "wg1", "eth0"])

    def test_xray_background_probe_uses_legacy_ip_even_without_extra_https(self):
        xray = EXTERNAL_XRAY.replace("https://check.invalid/private?token=hidden", "1.1.1.1")
        self.start(extra_upstreams=xray, extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[monitoring.selector]\nenabled=true\n[logging]\nlevel="debug"')
        log = self.root / "output"
        self.wait_for(lambda: re.search(r'upstream_score.*vpn=external.*reachable=Some\(true\)', log.read_text()))
        (self.root / "tun3-down").touch()
        self.wait_for(lambda: re.search(r'upstream_score.*vpn=external.*reachable=Some\(false\)', log.read_text()))
        commands = self.commands()
        self.assertTrue(any(c[0] == "curl" and "if!tun3" in c and c[-1] == "https://1.1.1.1" for c in commands))
        self.assertFalse(any(c[:3] == ["ping", "-I", "tun3"] for c in commands))
        self.assertFalse(self.selected("tun3"))
        for line in log.read_text().splitlines():
            if "upstream_score" in line and "vpn=external" in line:
                for field in ("final_score", "ewma_rtt_ms", "ewma_loss_pct", "ewma_jitter_ms"):
                    self.assertIn(field + "=None", line)

    def test_active_probed_last_without_mixing_up_results(self):
        (self.root / "wg2-down").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[logging]\nlevel="debug"')
        log = self.root / "output"
        self.wait_for(lambda: 'event="upstream_score" vpn=primary' in log.read_text())
        probes = [c[2] for c in self.commands() if c[0] == "ping" and "-i" in c]
        self.assertEqual(probes[:4], ["wg2", "wg2", "wg1", "wg1"])
        self.assertIn("interface=wg1 selected=true state=HEALTHY", log.read_text())
        self.assertIn("interface=wg2 selected=false state=UNHEALTHY", log.read_text())

    def test_old_icmp_batch_cannot_reverse_verified_failover(self):
        (self.root / "wg2-down").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_targets=["1.1.1.1"]\nhealth_interval=3\nhealth_probe_count=1\nhttps_enabled=false\n[monitoring.selector]\nenabled=true\n[logging]\nlevel="debug"')
        log = self.root / "output"
        # Резерв уже измерен как недоступный. К следующей независимой проверке
        # он восстановился, а основной не отвечает на проверку и preflight.
        self.wait_for(lambda: any(c[:3] == ["ping", "-I", "wg1"] and "-i" in c for c in self.commands()))
        (self.root / "wg2-down").unlink()
        (self.root / "wg1-failures").write_text("2")
        self.wait_for(lambda: 'event="vpn_failover_completed"' in log.read_text())
        self.wait_for(lambda: 'event="vpn_switch_verified"' in log.read_text()
                      or "interface=wg2 selected=true state=HEALTHY" in log.read_text())
        self.assertNotIn("vpn_switch_requested", log.read_text())
        self.assertEqual(self.commands().count(["ip", "route", "replace", "default", "dev", "wg1", "table", "100", "proto", "242"]), 1)

    def test_running_xray_drains_output_and_stops_with_service(self):
        (self.root / "xray-stderr").write_bytes(b"x" * (256 * 1024))
        self.start_xray(failing=False)
        self.wait_for(lambda: self.selected("wg1"))
        pid = int((self.root / "xray-pid").read_text())
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_xray_classifies_each_output_stream_without_exposing_text(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                path = self.root / ("xray-" + stream)
                path.write_bytes(b"Failed to start: failed to load config files: fake-secret\n")
                self.start_xray(file_log=True)
                self.wait_for(lambda: len(self.xray_failures()) >= 1)
                self.process.terminate()
                self.assertEqual(self.process.wait(timeout=5), 0)
                self.assertIn('reason="config_load_failed" output_truncated=false', self.xray_log.read_text())
                self.assertNotIn("fake-secret", self.xray_log.read_text())
                self.assertNotIn(b"fake-secret", (self.root / "output").read_bytes())
                self.xray_log.unlink()
                path.unlink()

    def test_shutdown_during_xray_recovery_reaps_child(self):
        self.start_xray()
        self.wait_for(lambda: len(self.xray_failures()) == 1)
        pid_file = self.root / "xray-pid"
        first_pid = pid_file.read_text()
        (self.root / "xray-fail").unlink()
        self.wait_for(lambda: (pid := pid_file.read_text()).isdigit() and pid != first_pid)
        pid = int(pid_file.read_text())
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertNotIn('xray запущен upstream=xray-backup interface=tun3', self.xray_log.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_backup_warning_is_logged_once_until_a_backup_responds(self):
        down = self.root / "wg2-down"
        down.touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[logging]\nlevel="debug"')
        log = self.root / "output"
        warning = 'event="vpn_backups_unreachable" active=primary backups=1'
        self.wait_for(lambda: warning in log.read_text())
        self.wait_for(lambda: log.read_text().count('event="upstream_score" vpn=backup') >= 4)
        self.assertEqual(log.read_text().count(warning), 1)
        down.unlink()
        self.wait_for(lambda: 'event="vpn_backup_reachable"' in log.read_text())
        down.touch()
        self.wait_for(lambda: log.read_text().count(warning) == 2)

    def test_failover_keeps_nat_disabled(self):
        self.start()
        self.wait_for(lambda: self.selected("wg1"))
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"))
        self.wait_for(lambda: "vpn_failover_completed" in (self.root / "output").read_text())
        self.process.send_signal(signal.SIGTERM)
        self.assertEqual(self.process.wait(timeout=5), 0)
        output = (self.root / "output").read_text()
        self.assertIn('event="selection_config"', output)
        self.assertIn('event="vpn_failover_started"', output)
        self.assertIn('from="primary" to="backup" action="switch" verification="post_activation_ping"', output)
        self.assertIn('status=exit status: 1', output)
        self.assertFalse(any(c[0] in ("nft", "iptables") for c in self.commands()))
        self.assertIn(["ip", "rule", "add", "priority", "98", "oif", "wg2", "table", "102", "protocol", "242"], self.commands())
        self.assertFalse(any(c[0].endswith("quick") for c in self.commands()))

    def test_only_working_upstream_reverified_after_threshold(self):
        (self.root / "wg2-down").touch()
        self.start(nat=True, threshold=3)
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg1-failures").write_text("1")
        self.wait_for(lambda: 'event="upstream_recovered"' in log.read_text())
        self.assertNotIn("vpn_failover_started", log.read_text())
        (self.root / "wg1-failures").write_text("3")
        self.wait_for(lambda: 'event="vpn_failover_completed"' in log.read_text())
        output = log.read_text()
        self.assertIn('failures=3 threshold=3', output)
        self.assertIn('from="primary" to="primary" action="reactivation" verification="post_activation_ping"', output)
        self.assertNotIn("direct_fallback_enabled", output)
        self.assertFalse(self.selected("wg2"))
        commands = self.commands()
        nat = [i for i, c in enumerate(commands) if c[0] == "iptables" and "-A" in c and "MASQUERADE" in c]
        self.assertEqual(len(nat), 2)
        self.assertTrue(any(c[:3] == ["ping", "-I", "wg1"] for c in commands[nat[-1] + 1:]))

    def test_failed_post_ping_rolls_back_then_tries_next_candidate(self):
        self.start(nat=True, extra_upstreams='[[upstream]]\nname="third"\ntype="wireguard"\ninterface="wg3"')
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg2-after-nat").write_text("fail")
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: 'event="vpn_failover_completed"' in log.read_text())
        output = log.read_text()
        self.assertIn('event="vpn_verification_failed" upstream="backup"', output)
        self.assertNotIn('event="vpn_activated" upstream=backup', output)
        self.assertIn('from="primary" to="third" action="switch" verification="post_activation_ping"', output)
        self.assertNotIn("direct_fallback_enabled", output)
        routes = [c[5] for c in self.commands() if c[:5] == ["ip", "route", "replace", "default", "dev"] and c[-4:] == ["table", "100", "proto", "242"]]
        nat = [c[c.index("-o") + 1] for c in self.commands() if c[0] == "iptables" and "-A" in c and "MASQUERADE" in c]
        self.assertEqual(routes, ["wg1", "wg2", "wg1", "wg3"])
        self.assertEqual(nat, routes)

    def test_reactivation_timeout_exhausts_candidates_and_uses_direct_exit(self):
        (self.root / "wg2-down").touch()
        self.start(nat=True)
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg1-after-nat").write_text("hang")
        (self.root / "wg1-failures").write_text("1")
        self.wait_for(lambda: (self.root / "hanging-ping").exists())
        self.wait_for(lambda: 'event="direct_fallback_enabled"' in log.read_text(), timeout=6)
        with self.assertRaises(ProcessLookupError):
            os.kill(int((self.root / "hanging-ping").read_text()), 0)
        output = log.read_text()
        self.assertIn("таймаут", output)
        self.assertIn('event="vpn_failover_failed"', output)
        self.assertNotIn("vpn_failover_completed", output)
        self.assertEqual(output.count('event="vpn_activated"'), 1)
        self.assertEqual(sum(c[:3] == ["ping", "-I", "wg2"] for c in self.commands()), 1)
        nat = [c[c.index("-o") + 1] for c in self.commands() if c[0] == "iptables" and "-A" in c and "MASQUERADE" in c]
        self.assertEqual(nat, ["wg1", "wg1", "eth0"])

    def test_shutdown_during_post_ping_cleans_pending_exit(self):
        self.start(nat=True)
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg2-after-nat").write_text("hang")
        (self.root / "wg1-down").touch()
        marker = self.root / "hanging-ping"
        self.wait_for(lambda: marker.exists() and marker.read_text().isdigit())
        pid = int(marker.read_text())
        self.process.send_signal(signal.SIGTERM)
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertNotIn("vpn_failover_completed", log.read_text())
        self.assertNotIn('event="vpn_activated" upstream=backup', log.read_text())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())
        self.assertTrue(any(c[0] == "iptables" and "-D" in c and "MASQUERADE" in c and "wg2" in c for c in self.commands()))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_failed_post_ping_and_failed_rollback_clear_client_routes(self):
        self.start(nat=True)
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_activated"' in log.read_text())
        (self.root / "wg2-after-nat").write_text("fail")
        (self.root / "fail-command").write_text("ip route replace default dev wg1 table 100")
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: 'event="direct_fallback_enabled"' in log.read_text())
        output = log.read_text()
        self.assertIn('event="vpn_verification_failed"', output)
        self.assertIn("восстановление NAT/маршрута также не удалось", output)
        self.assertIn("injected command failure", output)
        self.assertNotIn("vpn_failover_completed", output)
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())

    def test_cold_start_waits_for_recovery(self):
        for name in ("wg1", "wg2"):
            (self.root / (name + "-down")).touch()
        self.start()
        self.wait_for(lambda: "direct_fallback_enabled" in (self.root / "output").read_text())
        self.assertIsNone(self.process.poll())
        self.assertIn(["ip", "rule", "add", "priority", "101", "from", "10.8.0.0/24", "type", "unreachable", "protocol", "242"], self.commands())
        (self.root / "wg2-down").unlink()
        self.wait_for(lambda: self.selected("wg2"))

    def test_failed_selector_verification_keeps_previous_exit(self):
        (self.root / "wg2-after-nat").write_text("fail")
        self.start(nat=True, extra='[speed_test]\nenabled=true\ninterval=60\ntimeout=1\nmin_mbps=5.0\n[monitoring.selector]\nminimum_hold_secs=0\ncooldown_secs=0\nconsecutive_wins=1')
        route = ["ip", "route", "replace", "default", "dev", "wg1", "table", "100", "proto", "242"]
        self.wait_for(lambda: self.commands().count(route) == 2)
        output = (self.root / "output").read_text()
        self.assertIn('event="vpn_verification_failed" upstream="backup"', output)
        self.assertNotIn('event="vpn_activated" upstream=backup', output)
        self.assertNotIn("vpn_switch_verified", output)
        self.assertNotIn("direct_fallback_enabled", output)

    def test_failed_selector_rollback_respects_active_check_interval(self):
        (self.root / "wg2-after-nat").write_text("fail")
        self.start(nat=True, threshold=2, extra='[speed_test]\nenabled=true\ninterval=60\ntimeout=1\nmin_mbps=5.0\n[monitoring.selector]\nminimum_hold_secs=0\ncooldown_secs=0\nconsecutive_wins=1')
        self.wait_for(lambda: self.selected("wg2"))
        (self.root / "wg1-down").touch()
        log = self.root / "output"
        self.wait_for(lambda: 'event="vpn_failover_started"' in log.read_text())
        self.assertIn('event="vpn_verification_failed"', log.read_text())
        times = [float(t) for t in (self.root / "wg1-failed-pings").read_text().splitlines()]
        self.assertGreaterEqual(times[1] - times[0], 1.0)

    def test_monitoring_without_selector_preserves_failover(self):
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[logging]\nlevel="debug"')
        self.wait_for(lambda: self.selected("wg1"))
        self.wait_for(lambda: 'reason="disabled"' in (self.root / "output").read_text())
        output = (self.root / "output").read_text()
        self.assertIn('event="upstream_score"', output)
        for field in ('raw_score=', 'ewma_score=', 'final_score=', 'ewma_loss_pct=', 'health_probe_age_secs='):
            self.assertIn(field, output)
        self.assertIn('source="health_score"', output)
        self.assertIn('interface=wg1 selected=true', output)
        self.assertIn('interface=wg2 selected=false', output)
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"))

    def test_monitoring_reports_no_selected_vpn_when_routes_fail(self):
        (self.root / "fail-command").write_text("ip route replace default dev wg")
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[monitoring.selector]\nenabled=true\n[logging]\nlevel="debug"')
        self.wait_for(lambda: (self.root / "output").read_text().count('event="upstream_score" vpn=backup') >= 2)
        output = (self.root / "output").read_text()
        self.assertIn('event="direct_fallback_enabled"', output)
        self.assertNotIn('event="vpn_activated"', output)
        self.assertNotIn("vpn_switch_requested", output)
        self.assertNotIn('event="vpn_switch_verified"', output)
        for line in output.splitlines():
            if 'event="upstream_score"' in line:
                self.assertIn('state=HEALTHY', line)
                self.assertIn('selected=false', line)

    def test_speed_test_switches_to_faster_upstream(self):
        self.start(extra='[speed_test]\nenabled=true\ninterval=1\ntimeout=1\nmin_mbps=5.0\n[monitoring.selector]\nminimum_hold_secs=0\ncooldown_secs=0\nconsecutive_wins=1')
        self.wait_for(lambda: self.selected("wg2"))
        self.wait_for(lambda: 'event="vpn_switch_verified"' in (self.root / "output").read_text())
        output = (self.root / "output").read_text()
        self.assertIn('source="download_speed"', output)
        self.assertIn('verification="post_activation_ping"', output)
        curl = next(c for c in self.commands() if c[0] == "curl")
        self.assertIn("--noproxy", curl)
        self.assertIn("--fail", curl)
        self.assertIn("if!wg1", curl)

    def test_health_check_is_not_blocked_by_speed_test(self):
        (self.root / "slow-speed-test").touch()
        self.start(extra='[speed_test]\nenabled=true\ninterval=60\ntimeout=10')
        marker = self.root / "slow-speed-pid"
        self.wait_for(lambda: marker.exists() and marker.read_text().isdigit())
        pid = int(marker.read_text())
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"), timeout=3)
        self.wait_for(lambda: 'event="vpn_failover_completed"' in (self.root / "output").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_hung_download_is_bounded_even_if_curl_ignores_timeout(self):
        (self.root / "slow-speed-test").touch()
        self.start(extra='[speed_test]\nenabled=true\ninterval=60\ntimeout=1')
        log = self.root / "output"
        self.wait_for(lambda: log.read_text().count("speed test failed") == 2, timeout=10)
        self.assertIn("сетевая команда превысила таймаут", log.read_text())
        self.assertFalse(self.selected("wg2"))

    def test_health_check_is_not_blocked_by_https_probes(self):
        (self.root / "slow-https-probe").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=true\nhttps_targets=["https://one.invalid/", "https://two.invalid/"]\nhttps_interval=1\nhttps_timeout=10')
        self.wait_for(lambda: any(c[0] == "curl" and "--head" in c for c in self.commands()))
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"), timeout=3)

    def test_https_probe_accepts_reachable_403(self):
        (self.root / "https-forbidden").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=true\nhttps_targets=["https://chatgpt.com/"]\nhttps_interval=1\n[logging]\nlevel="debug"')
        log = self.root / "output"
        self.wait_for(lambda: "https_success_ratio=Some(1.0)" in log.read_text())
        self.assertNotIn("https_probe_failed", log.read_text())
        https_curl = next(c for c in self.commands() if c[0] == "curl" and "%{http_code}" in c)
        self.assertNotIn("--fail", https_curl)
        self.assertIn("--head", https_curl)

    def test_https_probes_skip_unprepared_routes_but_complete_all_targets(self):
        (self.root / "fail-command").write_text("ip route replace default dev wg2 table 102")
        targets = [f"https://test.invalid/{i}" for i in range(19)]
        self.start(extra=f'[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_targets={json.dumps(targets)}\n[logging]\nlevel="debug"')
        self.wait_for(lambda: "https_success_ratio=Some(1.0)" in (self.root / "output").read_text())
        curls = [c for c in self.commands() if c[0] == "curl"]
        self.assertCountEqual([c[-1] for c in curls], targets)
        self.assertTrue(all("if!wg1" in c for c in curls))

    def test_speed_test_skips_monitor_unhealthy_upstream(self):
        (self.root / "wg2-down").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\n[speed_test]\nenabled=true\ninterval=1\ntimeout=1')
        self.wait_for(lambda: "upstream_unhealthy" in (self.root / "output").read_text())
        self.wait_for(lambda: any(c[0] == "curl" and "if!wg1" in c for c in self.commands()))
        self.assertFalse(any(c[0] == "curl" and "if!wg2" in c for c in self.commands()))

    def test_speed_test_logs_curl_error(self):
        (self.root / "curl-fail").touch()
        self.start(extra='[speed_test]\nenabled=true\ninterval=1\ntimeout=1\nmin_mbps=5.0\n[logging]\nlevel="debug"')
        self.wait_for(lambda: 'reason="active_measurement_missing"' in (self.root / "output").read_text())
        self.assertIn("curl завершился с", (self.root / "output").read_text())
        self.assertFalse(self.selected("wg2"))

    def test_route_error_tries_backup_and_cleans_managed_server(self):
        (self.root / "wg0-missing").touch()
        (self.root / "fail-command").write_text("ip route replace default dev wg1 table 100")
        self.start(server=f'type="amneziawg"\nconfig_path="{self.root}/wg0.conf"')
        self.wait_for(lambda: self.selected("wg2"))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertIn(["awg-quick", "down", str(self.root / "wg0.conf")], self.commands())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())
        self.assertIn("injected command failure", (self.root / "output").read_text())

    def test_nat_failure_rolls_route_back(self):
        self.start(nat=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        (self.root / "fail-command").write_text("iptables -A FORWARD -i wg0 -o wg2")
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: "не удалось активировать upstream" in (self.root / "output").read_text())
        routes = [c for c in self.commands() if c[:4] == ["ip", "route", "replace", "default"] and c[-4:] == ["table", "100", "proto", "242"]]
        self.assertEqual([c[5] for c in routes if "via" not in c][-3:], ["wg1", "wg2", "wg1"])

    def test_failed_rollback_blocks_routes_and_recovers(self):
        self.start(nat=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        (self.root / "fail-command").write_text("iptables -A")
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: "восстановление NAT/маршрута также не удалось" in (self.root / "output").read_text())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())
        (self.root / "fail-command").unlink()
        self.wait_for(lambda: (self.root / "output").read_text().count("активный upstream") >= 2)

    def test_http_200_with_curl_failure_is_not_success(self):
        (self.root / "curl-fail").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_interval=1')
        self.wait_for(lambda: "https_probe_failed" in (self.root / "output").read_text())

    def test_existing_managed_interfaces_are_not_stopped(self):
        self.start(server=f'config_path="{self.root}/wg0.conf"')
        self.wait_for(lambda: self.selected("wg1"))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertFalse(any(c[0].endswith("quick") for c in self.commands()))

    def test_rust_log_overrides_configured_level(self):
        self.env["RUST_LOG"] = "error"
        self.start(extra='[logging]\nlevel="trace"')
        self.wait_for(lambda: self.selected("wg1"))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertEqual((self.root / "output").read_text(), "")

    def test_all_upstreams_down_uses_main_gateway_and_nat_then_returns_to_vpn(self):
        for name in ("wg1", "wg2"):
            (self.root / (name + "-down")).touch()
        self.start(nat=True)
        self.wait_for(lambda: "direct_fallback_enabled" in (self.root / "output").read_text())
        self.assertIn(["ip", "route", "replace", "default", "via", "192.0.2.1", "onlink", "dev", "eth0", "table", "100", "proto", "242"], self.commands())
        self.assertTrue(any(c[0] == "iptables" and "eth0" in c and "MASQUERADE" in c for c in self.commands()))
        self.assertIn("vpn_unavailable", (self.root / "output").read_text())
        (self.root / "wg2-after-nat").write_text("fail")
        (self.root / "wg2-down").unlink()
        self.wait_for(lambda: sum(c[0] == "iptables" and "eth0" in c and "-A" in c and "MASQUERADE" in c for c in self.commands()) == 2)
        self.assertNotIn('event="vpn_restored"', (self.root / "output").read_text())
        self.assertNotIn('event="vpn_activated"', (self.root / "output").read_text())
        self.wait_for(lambda: "vpn_restored" in (self.root / "output").read_text())
        self.assertIn('verification="post_activation_ping"', (self.root / "output").read_text())
        self.assertTrue(self.selected("wg2"))
        self.assertTrue(any(c[0] == "iptables" and "eth0" in c and "-D" in c for c in self.commands()))

    def test_lost_vpn_without_main_route_removes_obsolete_nat(self):
        (self.root / "no-default").touch()
        (self.root / "wg2-down").touch()
        self.start(nat=True)
        self.wait_for(lambda: 'event="vpn_activated"' in (self.root / "output").read_text())
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: "direct_fallback_failed" in (self.root / "output").read_text())
        actions = [c for c in self.commands() if c[0] == "iptables" and "MASQUERADE" in c]
        self.assertIn("-A", actions[-2])
        self.assertIn("-D", actions[-1])
        self.assertIn("wg1", actions[-1])

    def test_no_default_route_is_reported_and_retried(self):
        for name in ("wg1", "wg2"):
            (self.root / (name + "-down")).touch()
        (self.root / "no-default").touch()
        (self.root / "fail-command").write_text("ip route flush table 100")
        self.start(nat=True)
        self.wait_for(lambda: "direct_fallback_failed" in (self.root / "output").read_text())
        output = (self.root / "output").read_text()
        self.assertNotIn("direct_fallback_enabled", output)
        self.assertIn("нет обычного IPv4 default route", output)
        self.assertIn("injected command failure", output)
        self.assertIn("routes_cleared=false", output)
        (self.root / "fail-command").unlink()
        (self.root / "no-default").unlink()
        self.wait_for(lambda: "direct_fallback_enabled" in (self.root / "output").read_text())

    def test_disabled_upstream_never_runs_or_gets_routes_or_probes(self):
        self.start(extra='[monitoring]\nenabled=true\nhealth_probe_count=1\nhttps_enabled=false\n[speed_test]\nenabled=true\ninterval=1', extra_upstreams='[[upstream]]\nname="disabled"\ntype="wireguard"\ninterface="wg9"\nconfig_path="/not-found/wg9.conf"\nenabled=false')
        self.wait_for(lambda: any(c[0] == "curl" and "if!wg2" in c for c in self.commands()))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertFalse(any("wg9" in " ".join(c) for c in self.commands()))

    def test_quality_probe_does_not_block_failover(self):
        (self.root / "slow-speed-test").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false\nquality_enabled=true\nquality_timeout=10')
        self.wait_for(lambda: any(c[0] == "curl" for c in self.commands()))
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"), timeout=3)

    def test_slow_monitor_icmp_does_not_block_active_check(self):
        (self.root / "slow-icmp-probe").touch()
        self.start(extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false')
        self.wait_for(lambda: any(c[0] == "ping" and "-i" in c for c in self.commands()))
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg2"), timeout=3)

    def test_speed_respects_hold(self):
        self.start(extra='[monitoring.selector]\nminimum_hold_secs=3600\ncooldown_secs=3600\n[speed_test]\nenabled=true\ninterval=1\ntimeout=1\nmin_mbps=5.0\n[logging]\nlevel="debug"')
        self.wait_for(lambda: (self.root / "output").read_text().count('speed test upstream="backup"') >= 3)
        self.assertIn('reason="minimum_hold"', (self.root / "output").read_text())
        self.assertFalse(self.selected("wg2"))

    def test_redirect_does_not_trigger_speed_switch(self):
        (self.root / "download-redirect").touch()
        self.start(extra='[speed_test]\nenabled=true\ninterval=1\ntimeout=1\nmin_mbps=5.0\n[monitoring.selector]\nminimum_hold_secs=0\ncooldown_secs=0\nconsecutive_wins=1')
        self.wait_for(lambda: "expected HTTP 200, got 302" in (self.root / "output").read_text())
        self.assertFalse(self.selected("wg2"))

    def test_existing_down_server_is_restored_without_quick(self):
        (self.root / "wg0-link-down").touch()
        self.start(server=f'config_path="{self.root}/wg0.conf"')
        self.wait_for(lambda: self.selected("wg1"))
        self.assertIn(["ip", "link", "set", "dev", "wg0", "up"], self.commands())
        self.assertFalse(any(c[0].endswith("quick") for c in self.commands()))

    def test_existing_down_upstream_is_restored_without_quick(self):
        (self.root / "wg1-link-down").touch()
        self.start(managed="wg1")
        self.wait_for(lambda: self.selected("wg1"))
        self.assertIn(["ip", "link", "set", "dev", "wg1", "up"], self.commands())
        self.assertFalse(any(c[0].endswith("quick") for c in self.commands()))

    def test_managed_amnezia_uses_its_own_quick_and_health_settings(self):
        for marker in ("wg1-down", "wg2-down", "awg3-missing"):
            (self.root / marker).touch()
        self.start(managed="awg3", extra_upstreams="""
[[upstream]]
name = "reserve"
type = "amneziawg"
interface = "awg3"
health_check_target = "192.0.2.3"
health_check_timeout = 4
""")
        self.wait_for(lambda: self.selected("awg3"))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        commands = self.commands()
        self.assertIn(["ping", "-I", "awg3", "-c", "1", "-W", "4", "192.0.2.3"], commands)
        for action in ("up", "down"):
            self.assertEqual(commands.count(["awg-quick", action, str(self.root / "awg3.conf")]), 1)

    def start_slow_recovery(self):
        extra_fake = r'''
if name == "wg-quick" and args[0] == "up":
    import subprocess
    (root / "wg2-missing").unlink(missing_ok=True)
    (root / "up-started").touch()
    subprocess.Popen([sys.executable, "-c", "import time,pathlib; time.sleep(4); pathlib.Path(" + repr(str(root / "descendant-completed")) + ").touch()"])
    time.sleep(4)
    (root / "up-completed").touch()
if name == "wg-quick" and args[0] == "down":
    (root / "down-completed").touch()
'''
        fake = FAKE.replace('if name == "ip":', extra_fake + '\nif name == "ip":', 1)
        (self.root / "wg-quick").write_text("#!" + sys.executable + "\n" + fake)
        self.start(
            managed="wg2",
            extra='[monitoring]\nenabled=true\nhealth_interval=1\nhealth_probe_count=1\nhttps_enabled=false',
            extra_upstreams='[[upstream]]\nname="third"\ntype="wireguard"\ninterface="wg3"\nhealth_check_interval=1\nfailover_threshold=1',
        )
        self.wait_for(lambda: self.selected("wg1"))
        (self.root / "wg2-down").touch()
        (self.root / "wg2-missing").touch()
        self.wait_for(lambda: (self.root / "up-started").exists())

    def test_shutdown_cancels_recovery_and_cleans_partial_interface(self):
        self.start_slow_recovery()
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=3), 0)
        self.assertTrue((self.root / "down-completed").exists())
        time.sleep(4.2)
        self.assertFalse((self.root / "up-completed").exists())
        self.assertFalse((self.root / "descendant-completed").exists())

    def test_slow_recovery_does_not_block_failover_to_ready_backup(self):
        self.start_slow_recovery()
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: self.selected("wg3"), timeout=3)
        self.assertFalse((self.root / "up-completed").exists())

    def test_cleanup_reports_errors_and_continues(self):
        self.start()
        self.wait_for(lambda: self.selected("wg1"))
        (self.root / "fail-command").write_text("ip rule del priority 100")
        self.process.terminate()
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("injected command failure", (self.root / "output").read_text())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())

    def test_nat_cleanup_reports_error_and_continues_routes(self):
        self.start(nat=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        (self.root / "fail-command").write_text("iptables -D")
        self.process.terminate()
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("ошибка очистки NAT", (self.root / "output").read_text())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())

    def test_nft_cleanup_error_is_reported(self):
        self.start(nat=True, nft=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        (self.root / "fail-command").write_text("nft delete")
        self.process.terminate()
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("ошибка очистки NAT", (self.root / "output").read_text())
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())

    def test_missing_cleanup_rules_are_not_errors(self):
        self.start(nat=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        fake = FAKE.replace('if name == "ip":', '''
if name == "ip" and args[:2] == ["rule", "del"]:
    print("RTNETLINK answers: No such file or directory", file=sys.stderr)
    sys.exit(2)
if name == "iptables" and "-D" in args:
    print("Bad rule (does a matching rule exist in that chain?).", file=sys.stderr)
    sys.exit(1)
if name == "ip":''', 1)
        for tool in ("ip", "iptables"):
            (self.root / tool).write_text("#!" + sys.executable + "\n" + fake)
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)

    def test_cold_start_uses_primary_while_backup_is_still_starting(self):
        (self.root / "hang-wg2").touch()
        self.start()
        self.wait_for(lambda: (self.root / "hanging-link").exists())
        self.wait_for(lambda: self.selected("wg1"), timeout=3)
        self.wait_for(lambda: sum(c[:3] == ["ping", "-I", "wg1"] for c in self.commands()) >= 2, timeout=3)
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)

    def test_signal_while_waiting_for_initial_primary_stops_children(self):
        (self.root / "hang-wg1").touch()
        self.start()
        marker = self.root / "hanging-link"
        self.wait_for(lambda: marker.exists() and marker.read_text().isdigit())
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertFalse(self.selected("wg2"))
        self.assertTrue(any(c[:5] == ["ip", "rule", "del", "priority", "100"] for c in self.commands()))
        with self.assertRaises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)

    def test_ip_error_does_not_trigger_interface_creation(self):
        (self.root / "fail-command").write_text("ip link show wg0")
        self.start(server=f'config_path="{self.root}/wg0.conf"')
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("injected command failure", (self.root / "output").read_text())
        self.assertFalse(any(c[0].endswith("quick") for c in self.commands()))

    def test_failed_quick_does_not_remove_foreign_interface_or_log_hooks(self):
        (self.root / "wg0-missing").touch()
        (self.root / "quick-conflict").touch()
        self.start(server=f'config_path="{self.root}/wg0.conf"')
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        output = (self.root / "output").read_text()
        self.assertIn("already exists", output)
        self.assertNotIn("hook-token", output)
        self.assertFalse(any(c[:2] == ["wg-quick", "down"] for c in self.commands()))

    def test_quick_reports_resolution_errors_without_leaking_endpoints_or_hooks(self):
        (self.root / "wg0-missing").touch()
        unknown = "Name or service not known"
        temporary = "Temporary failure in name resolution"
        generic = "Configuration parsing error"
        for protocol, diagnostic, expected in [
            ("wireguard", unknown, unknown),
            ("wireguard", temporary, temporary),
            ("amneziawg", "Name does not resolve", unknown),
            ("amneziawg", "Try again", temporary),
            ("wireguard", "Invalid key", generic),
        ]:
            with self.subTest(diagnostic=diagnostic):
                (self.root / "quick-stderr").write_text(
                    "[#] echo Try again hook-token\n"
                    "Try again: `private.example:51820'. Trying again in 1.00 seconds...\n"
                    f"{diagnostic}: `private.example:51820'\n{generic}\n"
                )
                self.log.seek(0)
                self.log.truncate()
                self.start(server=f'type="{protocol}"\nconfig_path="{self.root}/wg0.conf"')
                self.assertNotEqual(self.process.wait(timeout=5), 0)
                output = (self.root / "output").read_text()
                self.assertIn(expected, output)
                self.assertNotIn("private.example", output)
                self.assertNotIn("hook-token", output)

    def test_peer_command_error_is_reported(self):
        (self.root / "fail-command").write_text("wg show wg0 latest-handshakes")
        self.start()
        self.wait_for(lambda: "не удалось получить список пиров" in (self.root / "output").read_text())
        self.assertNotIn("состояние серверного WireGuard", (self.root / "output").read_text())

    def test_hanging_peer_command_is_stopped_with_service(self):
        (self.root / "hang-peers").touch()
        self.start()
        marker = self.root / "peers-pid"
        self.wait_for(lambda: marker.exists() and marker.read_text().isdigit())
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)

    def test_toml_parse_error_hides_values(self):
        self.start(extra='[speed_test]\nenabled="fake-secret"')
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        output = (self.root / "output").read_text()
        self.assertIn("строка", output)
        self.assertNotIn("fake-secret", output)
        self.assertEqual(self.commands(), [])

    def test_curl_diagnostics_hide_credentials_and_signed_paths(self):
        url = "https://user:fake-password@test.invalid/private-token?key=fake-token"
        (self.root / "curl-fail").touch()
        self.start(extra=f'[speed_test]\nenabled=true\nurl="{url}"\n[monitoring]\nenabled=true\nhealth_probe_count=1\nhttps_targets=["{url}"]\n[logging]\nlevel="debug"')
        log = self.root / "output"
        self.wait_for(lambda: "https probe failed" in log.read_text() and "speed test failed" in log.read_text())
        output = log.read_text()
        self.assertIn("test.invalid", output)
        for secret in ("fake-password", "private-token", "fake-token"):
            self.assertNotIn(secret, output)
        self.assertTrue(all("--globoff" in c for c in self.commands() if c[0] == "curl"))

    def test_existing_rules_and_unrelated_iptables_entries_survive(self):
        for priority in ("98", "99", "100", "101"):
            (self.root / ("existing-" + priority)).touch()
        self.start(nat=True)
        self.wait_for(lambda: "NAT и FORWARD" in (self.root / "output").read_text())
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        commands = self.commands()
        self.assertFalse(any(c[:3] == ["ip", "rule", "del"] for c in commands))
        rules = [c for c in commands if c[0] == "iptables"]
        self.assertTrue(rules)
        self.assertTrue(all("--comment" in c and "vpn-orchestrator" in c for c in rules))
        for c in commands:
            if c[:2] == ["ip", "route"]:
                self.assertEqual(c[-2:], ["proto", "242"])

    def test_partial_policy_failure_removes_only_successful_adds(self):
        (self.root / "fail-command").write_text("ip rule add priority 101")
        self.start()
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        removed = [c[4] for c in self.commands() if c[:3] == ["ip", "rule", "del"]]
        self.assertEqual(removed, ["99"])

    def test_occupied_probe_table_stops_before_network_changes(self):
        (self.root / "occupied-102").touch()
        (self.root / "wg0-missing").touch()
        self.start(server=f'config_path="{self.root}/wg0.conf"')
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("102", (self.root / "output").read_text())
        self.assertFalse(any(c[0] != "ip" or "show" not in c for c in self.commands()))

    def test_restart_reclaims_only_tagged_routes(self):
        (self.root / "stale-100").touch()
        (self.root / "stale-rule-100").touch()
        (self.root / "absent-tables").touch()
        self.start()
        self.wait_for(lambda: self.selected("wg1"))
        self.assertIn(["ip", "route", "flush", "table", "100", "proto", "242"], self.commands())

        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertIn(["ip", "rule", "del", "priority", "100", "from", "10.8.0.0/24", "table", "100", "protocol", "242"], self.commands())

    def test_server_address_selected_by_subnet(self):
        (self.root / "addresses").write_text("5: wg0 inet 192.0.2.1/24\n5: wg0 inet 10.8.0.2/32")
        self.start()
        self.wait_for(lambda: self.selected("wg1"))
        self.assertIn(["ip", "rule", "add", "priority", "99", "from", "10.8.0.2", "lookup", "main", "protocol", "242"], self.commands())

    def test_foreign_nft_table_is_preserved(self):
        table = self.root / "nft-table"
        table.write_text("table ip vpn_orchestrator_nat { chain custom {} }")
        self.start(nat=True, nft=True)
        self.assertNotEqual(self.process.wait(timeout=5), 0)
        self.assertIn("vpn_orchestrator_nat", (self.root / "output").read_text())
        self.assertIn("custom", table.read_text())
        self.assertFalse(any(c[:2] in (["nft", "delete"], ["nft", "-f"]) for c in self.commands()))

    def test_nft_switch_is_one_transaction(self):
        self.start(nat=True, nft=True)
        table = self.root / "nft-table"
        self.wait_for(lambda: table.exists() and "wg1" in table.read_text())
        (self.root / "wg1-down").touch()
        self.wait_for(lambda: table.exists() and "wg2" in table.read_text())
        self.assertIn("delete table ip vpn_orchestrator_nat", table.read_text())
        self.assertFalse(any(c[:2] == ["nft", "delete"] for c in self.commands()))
        self.process.terminate()
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.assertFalse(table.exists())

    def test_zero_cli_interval_is_rejected(self):
        result = subprocess.run([str(BINARY), "--monitor-interval", "0"], env=self.env, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"monitor-interval", result.stderr)

if __name__ == "__main__":
    unittest.main()
