from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import grp
import json
import logging
import os
from pathlib import Path
import pwd
import shutil
import signal
import subprocess
import threading
import time
from typing import IO, Any, Iterable

from blazegate.config import ConfigError, GatewayConfig


LOG = logging.getLogger(__name__)

FILTER_INPUT_CHAIN = "BLAZEGATE_INPUT"
FILTER_FORWARD_CHAIN = "BLAZEGATE_FORWARD"
NAT_PREROUTING_CHAIN = "BLAZEGATE_REDIRECT"
NAT_POSTROUTING_CHAIN = "BLAZEGATE_POSTROUTING"
LEGACY_NAT_PREROUTING_CHAIN = "BLAZEGATE_DNS_REDIRECT"
LEGACY_MANGLE_PREROUTING_CHAIN = "BLAZEGATE_MARK_IN"
LEGACY_MANGLE_OUTPUT_CHAIN = "BLAZEGATE_MARK_OUT"
LEGACY_ROUTE_TABLE = 770
LEGACY_RULE_PRIORITY = 17700
LEGACY_MARK = 77
IP_FORWARD_PATH = Path("/proc/sys/net/ipv4/ip_forward")

REDSOCKS_TCP_PORT = 12345
REDSOCKS_DNSTC_PORT = 5300
REDSOCKS_STDERR_TAIL_LINES = 20


class RuntimeErrorWithContext(RuntimeError):
    """Runtime failure while orchestrating the gateway."""


@dataclass(slots=True)
class DNSMasqIdentity:
    user: str
    uid: int
    group: str
    gid: int


@dataclass(slots=True)
class FirewallPlan:
    create: list[list[str]]
    attach: list[list[str]]
    rules: list[list[str]]


def resolve_binary(path_hint: str) -> str:
    candidate = Path(path_hint)
    if candidate.is_absolute():
        return str(candidate)
    resolved = shutil.which(path_hint)
    if resolved:
        return resolved
    return path_hint


def resolve_dnsmasq_identity(preferred_user: str, preferred_group: str | None) -> DNSMasqIdentity:
    user_candidates = [preferred_user]
    if preferred_user != "nobody":
        user_candidates.append("nobody")
    last_error: KeyError | None = None
    for user_name in user_candidates:
        try:
            user = pwd.getpwnam(user_name)
            break
        except KeyError as exc:
            last_error = exc
    else:
        raise RuntimeErrorWithContext(
            f"unable to resolve dnsmasq runtime user; tried {', '.join(user_candidates)}"
        ) from last_error

    group_candidates = []
    if preferred_group:
        group_candidates.append(preferred_group)
    if user.pw_gid is not None:
        try:
            group_candidates.append(grp.getgrgid(user.pw_gid).gr_name)
        except KeyError:
            pass
    for fallback_group in ("dnsmasq", "nogroup", "nobody"):
        if fallback_group not in group_candidates:
            group_candidates.append(fallback_group)

    group_obj = None
    last_group_error: KeyError | None = None
    for group_name in group_candidates:
        try:
            group_obj = grp.getgrnam(group_name)
            break
        except KeyError as exc:
            last_group_error = exc
    if group_obj is None:
        raise RuntimeErrorWithContext(
            f"unable to resolve dnsmasq runtime group; tried {', '.join(group_candidates)}"
        ) from last_group_error

    return DNSMasqIdentity(
        user=user.pw_name,
        uid=user.pw_uid,
        group=group_obj.gr_name,
        gid=group_obj.gr_gid,
    )


def render_hostapd_config(config: GatewayConfig) -> str:
    wmm_enabled = "1" if config.ap.wmm_enabled else "0"
    return "\n".join(
        [
            f"interface={config.ap.interface}",
            f"driver={config.ap.driver}",
            f"ssid={config.ap.ssid}",
            f"hw_mode={config.ap.hw_mode}",
            f"channel={config.ap.channel}",
            f"country_code={config.ap.country_code}",
            "ieee80211n=1",
            f"wmm_enabled={wmm_enabled}",
            "auth_algs=1",
            "ignore_broadcast_ssid=0",
            "wpa=2",
            f"wpa_passphrase={config.ap.passphrase}",
            "wpa_key_mgmt=WPA-PSK",
            "rsn_pairwise=CCMP",
            "",
        ]
    )


def render_dnsmasq_config(config: GatewayConfig, identity: DNSMasqIdentity) -> str:
    subnet = config.subnet
    upstreams = ",".join(config.dns.upstreams)
    return "\n".join(
        [
            f"interface={config.ap.interface}",
            "bind-interfaces",
            f"listen-address={config.dns.listen}",
            "port=0",
            f"dhcp-range={config.dhcp.range_start},{config.dhcp.range_end},{subnet.netmask},{config.dhcp.lease_time}",
            f"dhcp-option=option:router,{config.gateway_ip}",
            f"dhcp-option=option:dns-server,{upstreams}",
            f"user={identity.user}",
            f"group={identity.group}",
            "",
        ]
    )


def render_redsocks_config(config: GatewayConfig) -> str:
    lines = [
        "base {",
        "    log_debug = off;",
        "    log_info = off;",
        '    log = "stderr";',
        "    daemon = off;",
        "    redirector = iptables;",
        "}",
        "",
        "redsocks {",
        f"    local_ip = {config.gateway_ip};",
        f"    local_port = {REDSOCKS_TCP_PORT};",
        "    ip = 127.0.0.1;",
        f"    port = {config.shadowsocks.local_port};",
        "    type = socks5;",
        "}",
        "",
        "dnstc {",
        f"    local_ip = {config.gateway_ip};",
        f"    local_port = {REDSOCKS_DNSTC_PORT};",
        "}",
        "",
    ]
    return "\n".join(lines)


def render_shadowsocks_config(config: GatewayConfig) -> str:
    payload = {
        "server": config.shadowsocks_server_host,
        "server_port": config.shadowsocks_server_port,
        "password": config.shadowsocks.password,
        "method": config.shadowsocks.method,
        "local_address": "127.0.0.1",
        "local_port": config.shadowsocks.local_port,
        "mode": config.shadowsocks.mode,
        "timeout": config.shadowsocks.timeout,
    }
    if config.shadowsocks.no_delay:
        payload["no_delay"] = True
    if config.shadowsocks.keep_alive is not None:
        payload["keep_alive"] = config.shadowsocks.keep_alive
    return json.dumps(payload, indent=2) + "\n"


def build_redsocks_command(config: GatewayConfig, conf_path: Path) -> list[str]:
    return [
        resolve_binary(config.paths.redsocks),
        "-c",
        str(conf_path),
    ]


def build_redsocks_test_command(config: GatewayConfig, conf_path: Path) -> list[str]:
    return [
        resolve_binary(config.paths.redsocks),
        "-t",
        "-c",
        str(conf_path),
    ]


def build_dnsmasq_command(config: GatewayConfig, conf_path: Path) -> list[str]:
    return [
        resolve_binary(config.paths.dnsmasq),
        "--keep-in-foreground",
        f"--conf-file={conf_path}",
    ]


def build_hostapd_command(config: GatewayConfig, conf_path: Path) -> list[str]:
    return [resolve_binary(config.paths.hostapd), str(conf_path)]


def build_sslocal_command(config: GatewayConfig, conf_path: Path) -> list[str]:
    return [
        resolve_binary(config.paths.sslocal),
        "-c",
        str(conf_path),
        #"--outbound-bind-interface",
        #config.network.egress_interface,
    ]


def build_dnstt_command(config: GatewayConfig) -> list[str]:
    transport_flag = f"-{config.dnstt.transport}"
    command = [
        resolve_binary(config.paths.dnstt_client),
        transport_flag,
        config.dnstt.resolver,
    ]
    if config.dnstt.utls:
        command.extend(["-utls", config.dnstt.utls])
    command.extend(
        [
        "-pubkey-file",
        str(Path(config.dnstt.pubkey_file).expanduser()),
        config.dnstt.domain,
        config.dnstt_local_address,
        ]
    )
    return command


def build_nat_firewall_plan(config: GatewayConfig) -> FirewallPlan:
    iptables = resolve_binary(config.paths.iptables)
    subnet = str(config.subnet)
    hotspot_if = config.ap.interface
    egress_if = config.network.egress_interface

    create = [
        [iptables, "-w", "-t", "filter", "-N", FILTER_INPUT_CHAIN],
        [iptables, "-w", "-t", "filter", "-N", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "nat", "-N", NAT_POSTROUTING_CHAIN],
    ]
    attach = [
        [iptables, "-w", "-t", "filter", "-I", "INPUT", "1", "-i", hotspot_if, "-j", FILTER_INPUT_CHAIN],
        [iptables, "-w", "-t", "filter", "-I", "FORWARD", "1", "-i", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "filter", "-I", "FORWARD", "1", "-o", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "nat", "-I", "POSTROUTING", "1", "-o", egress_if, "-j", NAT_POSTROUTING_CHAIN],
    ]
    rules = [
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "udp", "--dport", "67:68", "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "icmp", "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-j", "DROP"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_FORWARD_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_FORWARD_CHAIN, "-i", hotspot_if, "-o", egress_if, "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_FORWARD_CHAIN, "-j", "DROP"],
        [iptables, "-w", "-t", "nat", "-A", NAT_POSTROUTING_CHAIN, "-s", subnet, "-o", egress_if, "-j", "MASQUERADE"],
    ]
    return FirewallPlan(create=create, attach=attach, rules=rules)


def build_proxy_firewall_plan(config: GatewayConfig) -> FirewallPlan:
    iptables = resolve_binary(config.paths.iptables)
    subnet = str(config.subnet)
    gateway = config.gateway_ip
    hotspot_if = config.ap.interface

    create = [
        [iptables, "-w", "-t", "filter", "-N", FILTER_INPUT_CHAIN],
        [iptables, "-w", "-t", "filter", "-N", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "nat", "-N", NAT_PREROUTING_CHAIN],
    ]
    attach = [
        [iptables, "-w", "-t", "filter", "-I", "INPUT", "1", "-i", hotspot_if, "-j", FILTER_INPUT_CHAIN],
        [iptables, "-w", "-t", "filter", "-I", "FORWARD", "1", "-i", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "filter", "-I", "FORWARD", "1", "-o", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
        [iptables, "-w", "-t", "nat", "-I", "PREROUTING", "1", "-i", hotspot_if, "-j", NAT_PREROUTING_CHAIN],
    ]
    rules = [
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "udp", "--dport", "67:68", "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "tcp", "--dport", str(REDSOCKS_TCP_PORT), "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "icmp", "-j", "ACCEPT"],
        [iptables, "-w", "-t", "filter", "-A", FILTER_FORWARD_CHAIN, "-j", "DROP"],
    ]
    if config.dns.enforce_redirect:
        rules.append(
            [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-p", "udp", "--dport", str(REDSOCKS_DNSTC_PORT), "-j", "ACCEPT"]
        )
        rules.append(
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(REDSOCKS_DNSTC_PORT)]
        )
    rules.extend(
        [
            [iptables, "-w", "-t", "filter", "-A", FILTER_INPUT_CHAIN, "-j", "DROP"],
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-d", gateway, "-j", "RETURN"],
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-d", "255.255.255.255/32", "-j", "RETURN"],
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-d", subnet, "-j", "RETURN"],
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-d", "224.0.0.0/4", "-j", "RETURN"],
            [iptables, "-w", "-t", "nat", "-A", NAT_PREROUTING_CHAIN, "-p", "tcp", "-j", "REDIRECT", "--to-ports", str(REDSOCKS_TCP_PORT)],
        ]
    )
    return FirewallPlan(create=create, attach=attach, rules=rules)


def command_to_text(argv: Iterable[str]) -> str:
    return " ".join(argv)


class GatewayService:
    def __init__(self, config: GatewayConfig):
        self.config = config
        self.runtime_dir = Path(config.runtime.state_dir).expanduser()
        self.pid_file = self.runtime_dir / "blazegate.pid"
        self.state_file = self.runtime_dir / "state.json"
        self.hostapd_conf = self.runtime_dir / "hostapd.conf"
        self.dnsmasq_conf = self.runtime_dir / "dnsmasq.conf"
        self.redsocks_conf = self.runtime_dir / "redsocks.conf"
        self.shadowsocks_conf = self.runtime_dir / "shadowsocks.json"
        self.hostapd_proc: subprocess.Popen[str] | None = None
        self.dnsmasq_proc: subprocess.Popen[str] | None = None
        self.redsocks_proc: subprocess.Popen[str] | None = None
        self.sslocal_proc: subprocess.Popen[str] | None = None
        self.dnstt_proc: subprocess.Popen[str] | None = None
        self._redsocks_stderr_tail: deque[str] = deque(maxlen=REDSOCKS_STDERR_TAIL_LINES)
        self._stopping = False
        self._nmcli_disabled = False
        self._firewall_mode: str | None = None
        self._original_ip_forward: str | None = None
        self.identity: DNSMasqIdentity | None = None

    def run(self) -> int:
        self.ensure_root()
        self.ensure_not_running()
        self.config.validate()
        self.identity = resolve_dnsmasq_identity(
            self.config.runtime.dnsmasq_user,
            self.config.runtime.dnsmasq_group,
        )
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.cleanup_stale_state()
        self.write_runtime_configs()
        self.write_pid()
        self.install_signal_handlers()

        try:
            self.configure_interface()
            self.start_dnsmasq()
            self.start_hostapd()
            if self.config.proxy_enabled:
                self.start_shadowsocks()
                if self.config.dnstt_enabled:
                    self.start_dnstt()
                self.start_redsocks()
                self.install_proxy_firewall()
            else:
                self.install_nat_firewall()
            self.write_state()
            self.monitor_processes()
        except BaseException:
            self.cleanup()
            raise

        self.cleanup()
        return 0

    def stop(self) -> int:
        if not self.pid_file.exists():
            raise RuntimeErrorWithContext(f"no pid file found at {self.pid_file}")
        pid = int(self.pid_file.read_text().strip())
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError as exc:
            self.pid_file.unlink(missing_ok=True)
            raise RuntimeErrorWithContext(f"stale pid file for process {pid}") from exc
        return 0

    def ensure_root(self) -> None:
        if os.geteuid() != 0:
            raise RuntimeErrorWithContext("start and stop must be run as root")

    def ensure_not_running(self) -> None:
        if not self.pid_file.exists():
            return
        pid_text = self.pid_file.read_text().strip()
        if not pid_text:
            self.pid_file.unlink(missing_ok=True)
            return
        pid = int(pid_text)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            self.pid_file.unlink(missing_ok=True)
            return
        raise RuntimeErrorWithContext(f"blazegate already running with pid {pid}")

    def install_signal_handlers(self) -> None:
        def handler(signum: int, _frame: object) -> None:
            LOG.info("received signal %s", signum)
            self._stopping = True

        signal.signal(signal.SIGINT, handler)
        signal.signal(signal.SIGTERM, handler)

    def write_pid(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.pid_file.write_text(f"{os.getpid()}\n")

    def mode_name(self) -> str:
        if self.config.nat_only:
            return "nat"
        if self.config.dnstt_enabled:
            return "shadowsocks+dnstt"
        return "shadowsocks"

    def write_state(self) -> None:
        files = {
            "hostapd_conf": str(self.hostapd_conf),
            "dnsmasq_conf": str(self.dnsmasq_conf),
        }
        if self.config.proxy_enabled:
            files["redsocks_conf"] = str(self.redsocks_conf)
            files["shadowsocks_conf"] = str(self.shadowsocks_conf)

        payload = {
            "pid": os.getpid(),
            "interface": self.config.ap.interface,
            "egress_interface": self.config.network.egress_interface,
            "gateway": self.config.gateway_ip,
            "mode": self.mode_name(),
            "firewall_mode": self._firewall_mode,
            "components": {
                "hostapd": True,
                "dnsmasq": True,
                "redsocks": self.config.proxy_enabled,
                "shadowsocks": self.config.proxy_enabled,
                "dnstt": self.config.dnstt_enabled,
            },
            "files": files,
            "original_ip_forward": self._original_ip_forward,
        }
        self.state_file.write_text(json.dumps(payload, indent=2) + "\n")

    def write_runtime_configs(self) -> None:
        if self.identity is None:
            raise RuntimeErrorWithContext("dnsmasq identity not resolved")
        self.hostapd_conf.write_text(render_hostapd_config(self.config))
        self.dnsmasq_conf.write_text(render_dnsmasq_config(self.config, self.identity))
        if self.config.proxy_enabled:
            self.redsocks_conf.write_text(render_redsocks_config(self.config))
            self.shadowsocks_conf.write_text(render_shadowsocks_config(self.config))
        else:
            self.redsocks_conf.unlink(missing_ok=True)
            self.shadowsocks_conf.unlink(missing_ok=True)

    def run_command(self, argv: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        LOG.debug("running: %s", command_to_text(argv))
        result = subprocess.run(
            argv,
            check=False,
            text=True,
            capture_output=True,
        )
        if result.stdout.strip():
            LOG.debug("stdout from %s: %s", command_to_text(argv), result.stdout.strip())
        if result.stderr.strip():
            LOG.debug("stderr from %s: %s", command_to_text(argv), result.stderr.strip())
        if check and result.returncode != 0:
            details = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
            raise RuntimeErrorWithContext(
                f"command failed ({result.returncode}): {command_to_text(argv)}: {details}"
            )
        return result

    def try_command(self, argv: list[str]) -> None:
        try:
            self.run_command(argv, check=True)
        except RuntimeErrorWithContext:
            LOG.debug("ignoring failed cleanup command: %s", command_to_text(argv))

    def configure_interface(self) -> None:
        if self.config.runtime.manage_network_manager and Path(resolve_binary(self.config.paths.nmcli)).exists():
            result = self.run_command(
                [resolve_binary(self.config.paths.nmcli), "device", "set", self.config.ap.interface, "managed", "no"],
                check=False,
            )
            if result.returncode == 0:
                self._nmcli_disabled = True
            else:
                LOG.warning("nmcli could not take over %s, continuing", self.config.ap.interface)

        ip = resolve_binary(self.config.paths.ip)
        self.run_command([ip, "link", "set", "dev", self.config.ap.interface, "down"])
        self.run_command([ip, "addr", "flush", "dev", self.config.ap.interface])
        self.run_command([ip, "addr", "add", self.config.ap.address, "dev", self.config.ap.interface])
        self.run_command([ip, "link", "set", "dev", self.config.ap.interface, "up"])

    def start_process(
        self,
        name: str,
        command: list[str],
        *,
        capture_stderr: bool = False,
    ) -> subprocess.Popen[str]:
        LOG.info("starting %s", name)
        process = subprocess.Popen(
            command,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture_stderr else subprocess.DEVNULL,
            bufsize=1 if capture_stderr else -1,
        )
        time.sleep(0.5)
        if process.poll() is not None:
            raise RuntimeErrorWithContext(f"{name} exited immediately")
        return process

    def start_redsocks(self) -> None:
        self.validate_redsocks_config()
        command = build_redsocks_command(self.config, self.redsocks_conf)
        self._redsocks_stderr_tail.clear()
        self.redsocks_proc = subprocess.Popen(
            command,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            bufsize=1,
        )
        self.start_redsocks_log_pump()
        time.sleep(0.5)
        if self.redsocks_proc.poll() is not None:
            details = self.format_redsocks_stderr_tail()
            if details:
                raise RuntimeErrorWithContext(f"redsocks exited immediately: {details}")
            raise RuntimeErrorWithContext("redsocks exited immediately")

    def start_shadowsocks(self) -> None:
        command = build_sslocal_command(self.config, self.shadowsocks_conf)
        self.sslocal_proc = self.start_process("sslocal", command)

    def start_dnstt(self) -> None:
        command = build_dnstt_command(self.config)
        self.dnstt_proc = self.start_process("dnstt-client", command)

    def validate_redsocks_config(self) -> None:
        command = build_redsocks_test_command(self.config, self.redsocks_conf)
        result = self.run_command(command, check=False)
        if result.returncode == 0:
            return
        details = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise RuntimeErrorWithContext(f"redsocks config test failed: {details}")

    def start_redsocks_log_pump(self) -> None:
        if self.redsocks_proc is None or self.redsocks_proc.stderr is None:
            return
        thread = threading.Thread(
            target=self.pump_redsocks_stderr,
            args=(self.redsocks_proc.stderr,),
            daemon=True,
        )
        thread.start()

    def pump_redsocks_stderr(self, stream: IO[str]) -> None:
        try:
            for raw_line in stream:
                line = raw_line.strip()
                if not line:
                    continue
                self._redsocks_stderr_tail.append(line)
                if self.is_benign_redsocks_stderr(line):
                    LOG.debug("suppressed benign redsocks stderr: %s", line)
                    continue
                LOG.error("redsocks: %s", line)
        finally:
            stream.close()

    def format_redsocks_stderr_tail(self) -> str:
        if not self._redsocks_stderr_tail:
            return ""
        return " | ".join(self._redsocks_stderr_tail)

    def is_benign_redsocks_stderr(self, line: str) -> bool:
        return (
            "redsplice_write_cb(...)" in line
            and "shutdown(client, SHUT_WR): Transport endpoint is not connected" in line
        )

    def enable_ip_forward(self) -> None:
        current = self.read_ip_forward()
        if current not in {"0", "1"}:
            raise RuntimeErrorWithContext(f"unexpected ip_forward value: {current!r}")
        self._original_ip_forward = current
        if current != "1":
            self.write_ip_forward("1")

    def restore_ip_forward(self) -> None:
        if self._original_ip_forward is None:
            return
        self.write_ip_forward(self._original_ip_forward)
        self._original_ip_forward = None

    def read_ip_forward(self) -> str:
        return IP_FORWARD_PATH.read_text().strip()

    def write_ip_forward(self, value: str) -> None:
        IP_FORWARD_PATH.write_text(f"{value}\n")

    def install_firewall_plan(self, plan: FirewallPlan) -> None:
        for command in plan.create:
            self.run_command(command)
        for command in plan.attach:
            self.run_command(command)
        for command in plan.rules:
            self.run_command(command)

    def install_nat_firewall(self) -> None:
        self.enable_ip_forward()
        self.install_firewall_plan(build_nat_firewall_plan(self.config))
        self._firewall_mode = "nat"

    def install_proxy_firewall(self) -> None:
        self.install_firewall_plan(build_proxy_firewall_plan(self.config))
        self._firewall_mode = "proxy"

    def start_dnsmasq(self) -> None:
        command = build_dnsmasq_command(self.config, self.dnsmasq_conf)
        self.dnsmasq_proc = self.start_process("dnsmasq", command)

    def start_hostapd(self) -> None:
        command = build_hostapd_command(self.config, self.hostapd_conf)
        self.hostapd_proc = self.start_process("hostapd", command)

    def monitor_processes(self) -> None:
        LOG.info(
            "hotspot %s on %s is active, gateway %s, mode %s",
            self.config.ap.ssid,
            self.config.ap.interface,
            self.config.gateway_ip,
            self.mode_name(),
        )
        while not self._stopping:
            for name, process in (
                ("dnsmasq", self.dnsmasq_proc),
                ("hostapd", self.hostapd_proc),
                ("sslocal", self.sslocal_proc),
                ("dnstt-client", self.dnstt_proc),
                ("redsocks", self.redsocks_proc),
            ):
                if process is not None and process.poll() is not None:
                    raise RuntimeErrorWithContext(f"{name} exited with code {process.returncode}")
            time.sleep(self.config.runtime.poll_interval)

    def cleanup(self) -> None:
        self._stopping = True
        self.stop_process(self.redsocks_proc)
        self.stop_process(self.dnstt_proc)
        self.stop_process(self.sslocal_proc)
        self.stop_process(self.hostapd_proc)
        self.stop_process(self.dnsmasq_proc)
        self.remove_firewall(force=True)
        self.restore_ip_forward()
        self.restore_interface()
        self.restore_network_manager()
        self.state_file.unlink(missing_ok=True)
        self.pid_file.unlink(missing_ok=True)
        self.hostapd_conf.unlink(missing_ok=True)
        self.dnsmasq_conf.unlink(missing_ok=True)
        self.redsocks_conf.unlink(missing_ok=True)
        self.shadowsocks_conf.unlink(missing_ok=True)

    def cleanup_stale_state(self) -> None:
        state = self.read_state()
        self.remove_firewall(force=True)
        self.restore_saved_ip_forward(state)
        self.remove_legacy_firewall()
        self.remove_legacy_policy_routing()
        self.state_file.unlink(missing_ok=True)

    def read_state(self) -> dict[str, Any] | None:
        if not self.state_file.exists():
            return None
        try:
            return json.loads(self.state_file.read_text())
        except json.JSONDecodeError:
            LOG.warning("ignoring unreadable state file %s", self.state_file)
            return None

    def restore_saved_ip_forward(self, state: dict[str, Any] | None) -> None:
        if not state:
            return
        original = state.get("original_ip_forward")
        if original in {"0", "1"}:
            self.write_ip_forward(original)

    def stop_process(self, process: subprocess.Popen[str] | None) -> None:
        if process is None:
            return
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def remove_firewall(self, force: bool = False) -> None:
        if self._firewall_mode is None and not force:
            return
        self.remove_proxy_firewall()
        self.remove_nat_firewall()
        self._firewall_mode = None

    def remove_proxy_firewall(self) -> None:
        iptables = resolve_binary(self.config.paths.iptables)
        hotspot_if = self.config.ap.interface
        commands = [
            [iptables, "-w", "-t", "filter", "-D", "INPUT", "-i", hotspot_if, "-j", FILTER_INPUT_CHAIN],
            [iptables, "-w", "-t", "filter", "-D", "FORWARD", "-i", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
            [iptables, "-w", "-t", "filter", "-D", "FORWARD", "-o", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
            [iptables, "-w", "-t", "nat", "-D", "PREROUTING", "-i", hotspot_if, "-j", NAT_PREROUTING_CHAIN],
        ]
        for command in commands:
            self.try_command(command)
        for table, chain in (
            ("filter", FILTER_INPUT_CHAIN),
            ("filter", FILTER_FORWARD_CHAIN),
            ("nat", NAT_PREROUTING_CHAIN),
        ):
            self.try_command([iptables, "-w", "-t", table, "-F", chain])
            self.try_command([iptables, "-w", "-t", table, "-X", chain])

    def remove_nat_firewall(self) -> None:
        iptables = resolve_binary(self.config.paths.iptables)
        hotspot_if = self.config.ap.interface
        egress_if = self.config.network.egress_interface
        commands = [
            [iptables, "-w", "-t", "filter", "-D", "INPUT", "-i", hotspot_if, "-j", FILTER_INPUT_CHAIN],
            [iptables, "-w", "-t", "filter", "-D", "FORWARD", "-i", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
            [iptables, "-w", "-t", "filter", "-D", "FORWARD", "-o", hotspot_if, "-j", FILTER_FORWARD_CHAIN],
            [iptables, "-w", "-t", "nat", "-D", "POSTROUTING", "-o", egress_if, "-j", NAT_POSTROUTING_CHAIN],
        ]
        for command in commands:
            self.try_command(command)
        for table, chain in (
            ("filter", FILTER_INPUT_CHAIN),
            ("filter", FILTER_FORWARD_CHAIN),
            ("nat", NAT_POSTROUTING_CHAIN),
        ):
            self.try_command([iptables, "-w", "-t", table, "-F", chain])
            self.try_command([iptables, "-w", "-t", table, "-X", chain])

    def remove_legacy_firewall(self) -> None:
        iptables = resolve_binary(self.config.paths.iptables)
        hotspot_if = self.config.ap.interface
        subnet = str(self.config.subnet)
        commands = [
            [iptables, "-w", "-t", "nat", "-D", "PREROUTING", "-i", hotspot_if, "-j", LEGACY_NAT_PREROUTING_CHAIN],
            [iptables, "-w", "-t", "mangle", "-D", "PREROUTING", "-i", hotspot_if, "-s", subnet, "-j", LEGACY_MANGLE_PREROUTING_CHAIN],
            [iptables, "-w", "-t", "mangle", "-D", "OUTPUT", "-j", LEGACY_MANGLE_OUTPUT_CHAIN],
        ]
        for command in commands:
            self.try_command(command)
        for table, chain in (
            ("nat", LEGACY_NAT_PREROUTING_CHAIN),
            ("mangle", LEGACY_MANGLE_PREROUTING_CHAIN),
            ("mangle", LEGACY_MANGLE_OUTPUT_CHAIN),
        ):
            self.try_command([iptables, "-w", "-t", table, "-F", chain])
            self.try_command([iptables, "-w", "-t", table, "-X", chain])

    def remove_legacy_policy_routing(self) -> None:
        ip = resolve_binary(self.config.paths.ip)
        table = str(LEGACY_ROUTE_TABLE)
        priority = str(LEGACY_RULE_PRIORITY)
        mark = str(LEGACY_MARK)
        self.try_command([ip, "rule", "del", "fwmark", mark, "table", table, "priority", priority])
        self.try_command([ip, "route", "flush", "table", table])

    def restore_interface(self) -> None:
        ip = resolve_binary(self.config.paths.ip)
        self.try_command([ip, "link", "set", "dev", self.config.ap.interface, "down"])
        self.try_command([ip, "addr", "flush", "dev", self.config.ap.interface])

    def restore_network_manager(self) -> None:
        if not self._nmcli_disabled:
            return
        nmcli = resolve_binary(self.config.paths.nmcli)
        self.try_command([nmcli, "device", "set", self.config.ap.interface, "managed", "yes"])
        self._nmcli_disabled = False


@dataclass(slots=True)
class CheckResult:
    ok: bool
    lines: list[str]


def run_checks(config: GatewayConfig) -> CheckResult:
    lines: list[str] = []
    ok = True

    def add(status: bool, message: str) -> None:
        nonlocal ok
        lines.append(f"[{'ok' if status else 'fail'}] {message}")
        ok = ok and status

    try:
        config.validate()
        add(True, "configuration is valid")
    except ConfigError as exc:
        add(False, f"configuration error: {exc}")
        return CheckResult(ok=False, lines=lines)

    add(os.geteuid() == 0, "running as root")

    required_binaries = [
        ("hostapd", config.paths.hostapd),
        ("dnsmasq", config.paths.dnsmasq),
        ("iptables", config.paths.iptables),
        ("ip", config.paths.ip),
    ]
    if config.proxy_enabled:
        required_binaries.extend(
            [
                ("redsocks", config.paths.redsocks),
                ("sslocal", config.paths.sslocal),
            ]
        )
    if config.dnstt_enabled:
        required_binaries.append(("dnstt-client", config.paths.dnstt_client))

    for label, path_hint in required_binaries:
        binary = resolve_binary(path_hint)
        add(Path(binary).exists(), f"{label} present at {binary}")

    if config.runtime.manage_network_manager:
        nmcli = resolve_binary(config.paths.nmcli)
        add(Path(nmcli).exists(), f"nmcli present at {nmcli}")

    try:
        identity = resolve_dnsmasq_identity(
            config.runtime.dnsmasq_user,
            config.runtime.dnsmasq_group,
        )
        add(True, f"dnsmasq runtime identity {identity.user}:{identity.group}")
    except RuntimeErrorWithContext as exc:
        add(False, str(exc))

    ip = resolve_binary(config.paths.ip)
    for label, interface in (
        ("access-point", config.ap.interface),
        ("egress", config.network.egress_interface),
    ):
        result = subprocess.run(
            [ip, "link", "show", "dev", interface],
            text=True,
            capture_output=True,
        )
        add(result.returncode == 0, f"{label} interface {interface} is visible to ip")

    if config.dnstt_enabled:
        pubkey = Path(config.dnstt.pubkey_file).expanduser()
        add(pubkey.exists(), f"dnstt pubkey file present at {pubkey}")

    return CheckResult(ok=ok, lines=lines)
