from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from typing import Callable, IO, Any, Iterable, Iterator

if sys.platform == "linux":
    import fcntl
    import grp
    import pwd

from blazegate.config import ConfigError, GatewayConfig


LOG = logging.getLogger(__name__)

FILTER_INPUT_CHAIN = "BLAZEGATE_INPUT"
FILTER_FORWARD_CHAIN = "BLAZEGATE_FORWARD"
NAT_PREROUTING_CHAIN = "BLAZEGATE_REDIRECT"
NAT_POSTROUTING_CHAIN = "BLAZEGATE_POSTROUTING"
IP_FORWARD_PATH = Path("/proc/sys/net/ipv4/ip_forward")
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
GATEWAY_LOCK_PATH = Path("/run/blazegate.lock")
COMMAND_TIMEOUT = 15.0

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
    ensure_linux()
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

    if user.pw_uid == 0 or group_obj.gr_gid == 0:
        raise RuntimeErrorWithContext("dnsmasq runtime user and group must not be root")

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


def ensure_linux() -> None:
    if sys.platform != "linux":
        raise RuntimeErrorWithContext("gateway orchestration requires Linux")


def process_start_ticks(pid: int) -> int:
    # The parenthesized comm field can itself contain spaces and parentheses.
    fields = Path(f"/proc/{pid}/stat").read_text(errors="replace").rsplit(")", 1)[1].split()
    return int(fields[19])


def write_private_file(path: Path, text: str) -> None:
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temp_path = Path(handle.name)
            handle.write(text)
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def execute_command(argv: list[str], timeout: float = COMMAND_TIMEOUT) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, text=True, errors="replace", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeErrorWithContext(f"command timed out after {timeout:g}s: {command_to_text(argv)}") from exc
    except OSError as exc:
        raise RuntimeErrorWithContext(f"could not run {command_to_text(argv)}: {exc}") from exc


class GatewayService:
    def __init__(self, config: GatewayConfig):
        self.config = config
        self.runtime_dir = Path(os.path.abspath(Path(config.runtime.state_dir).expanduser()))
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
        self._redsocks_stderr_lock = threading.Lock()
        self._stopping = False
        self._rollback: list[tuple[str, Callable[[], None]]] = []
        self._children: list[tuple[str, subprocess.Popen[str]]] = []
        self._firewall_mode: str | None = None
        self._original_ip_forward: str | None = None
        self._start_ticks: int | None = None
        self._boot_id: str | None = None
        self.identity: DNSMasqIdentity | None = None

    def run(self) -> int:
        self.ensure_root()
        self.config.validate()
        with self.exclusive_start(), self.signal_handlers():
            self.prepare_runtime_dir(create=True)
            if os.path.lexists(self.state_file) or os.path.lexists(self.pid_file):
                raise RuntimeErrorWithContext(
                    f"gateway state or PID file already exists in {self.runtime_dir}; verify that no old gateway is running "
                    "and recover any leftover host changes before removing it"
                )
            self.identity = resolve_dnsmasq_identity(
                self.config.runtime.dnsmasq_user,
                self.config.runtime.dnsmasq_group,
            )
            self._start_ticks = process_start_ticks(os.getpid())
            self._boot_id = BOOT_ID_PATH.read_text().strip()
            try:
                self.write_state(active=False)
                self.write_pid()
                startup = [self.write_runtime_configs, self.configure_interface, self.start_dnsmasq]
                if self.config.proxy_enabled:
                    startup.append(self.start_shadowsocks)
                    if self.config.dnstt_enabled:
                        startup.append(self.start_dnstt)
                    startup.extend([self.start_redsocks, self.install_proxy_firewall])
                else:
                    startup.append(self.install_nat_firewall)
                startup.append(self.start_hostapd)
                for step in startup:
                    if self._stopping:
                        break
                    self.check_children()
                    step()
                if not self._stopping:
                    self.check_children()
                    self.write_state(active=True)
                    self.monitor_processes()
            except BaseException as exc:
                try:
                    self.cleanup()
                except RuntimeErrorWithContext as cleanup_error:
                    exc.add_note(str(cleanup_error))
                    LOG.error("%s", cleanup_error)
                raise
            else:
                self.cleanup()
        return 0

    def stop(self) -> int:
        self.ensure_root()
        self.prepare_runtime_dir(create=False)
        state = self.read_state()
        try:
            pid_info = self.pid_file.lstat()
        except FileNotFoundError:
            pid_info = None
        if not state or pid_info is None or not self.is_private_file(pid_info):
            raise RuntimeErrorWithContext(f"no verifiable running gateway in {self.runtime_dir}")
        pid = state.get("pid")
        ticks = state.get("pid_start_ticks")
        if (type(pid) is not int or not 1 < pid <= 2**31 - 1 or
                type(ticks) is not int or ticks < 0 or
                self.pid_file.read_text(encoding="utf-8").strip() != str(pid) or
                state.get("boot_id") != BOOT_ID_PATH.read_text().strip()):
            raise RuntimeErrorWithContext("invalid or stale gateway process identity; refusing to signal")
        if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            raise RuntimeErrorWithContext("safe shutdown requires Linux pidfd support; no signal sent")
        try:
            fd = os.pidfd_open(pid)
            try:
                if process_start_ticks(pid) != ticks:
                    raise RuntimeErrorWithContext(f"stale gateway process identity for PID {pid}; refusing to signal")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            finally:
                os.close(fd)
        except (ProcessLookupError, FileNotFoundError) as exc:
            raise RuntimeErrorWithContext(f"gateway process {pid} is no longer running") from exc
        except OSError as exc:
            raise RuntimeErrorWithContext(f"could not safely signal gateway process {pid}: {exc}") from exc
        return 0

    def ensure_root(self) -> None:
        ensure_linux()
        if os.geteuid() != 0:
            raise RuntimeErrorWithContext("start and stop must be run as root")

    @staticmethod
    def is_private_file(info: os.stat_result) -> bool:
        return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022

    def prepare_runtime_dir(self, *, create: bool) -> None:
        for parent in reversed(self.runtime_dir.parents):
            info = parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                    (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise RuntimeErrorWithContext(f"untrusted gateway state directory parent: {parent}")
        if create:
            self.runtime_dir.mkdir(mode=0o700, exist_ok=True)
        info = self.runtime_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeErrorWithContext(f"gateway state directory must be root-owned and private (0700): {self.runtime_dir}")

    @contextmanager
    def exclusive_start(self) -> Iterator[None]:
        # Firewall chain names and ip_forward are shared across state directories.
        fd = os.open(GATEWAY_LOCK_PATH, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeErrorWithContext(f"untrusted gateway lock: {GATEWAY_LOCK_PATH}")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeErrorWithContext("another BlazeGate instance is running") from exc
            yield
        finally:
            os.close(fd)

    @contextmanager
    def signal_handlers(self) -> Iterator[None]:
        def handler(_signum: int, _frame: object) -> None:
            self._stopping = True

        previous = {}
        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous[signum] = signal.getsignal(signum)
                signal.signal(signum, handler)
            yield
        finally:
            for signum, old_handler in previous.items():
                signal.signal(signum, old_handler)

    def write_pid(self) -> None:
        write_private_file(self.pid_file, f"{os.getpid()}\n")

    def mode_name(self) -> str:
        if self.config.nat_only:
            return "nat"
        if self.config.dnstt_enabled:
            return "shadowsocks+dnstt"
        return "shadowsocks"

    def write_state(self, *, active: bool) -> None:
        files = {
            "hostapd_conf": str(self.hostapd_conf),
            "dnsmasq_conf": str(self.dnsmasq_conf),
        }
        if self.config.proxy_enabled:
            files["redsocks_conf"] = str(self.redsocks_conf)
            files["shadowsocks_conf"] = str(self.shadowsocks_conf)

        payload = {
            "pid": os.getpid(),
            "pid_start_ticks": self._start_ticks,
            "boot_id": self._boot_id,
            "active": active,
            "interface": self.config.ap.interface,
            "egress_interface": self.config.network.egress_interface,
            "gateway": self.config.gateway_ip,
            "mode": self.mode_name(),
            "firewall_mode": self._firewall_mode,
            "components": {
                "hostapd": active,
                "dnsmasq": active,
                "redsocks": active and self.config.proxy_enabled,
                "shadowsocks": active and self.config.proxy_enabled,
                "dnstt": active and self.config.dnstt_enabled,
            },
            "files": files,
            "original_ip_forward": self._original_ip_forward,
        }
        write_private_file(self.state_file, json.dumps(payload, indent=2) + "\n")

    def write_runtime_configs(self) -> None:
        if self.identity is None:
            raise RuntimeErrorWithContext("dnsmasq identity not resolved")
        write_private_file(self.hostapd_conf, render_hostapd_config(self.config))
        write_private_file(self.dnsmasq_conf, render_dnsmasq_config(self.config, self.identity))
        if self.config.proxy_enabled:
            write_private_file(self.redsocks_conf, render_redsocks_config(self.config))
            write_private_file(self.shadowsocks_conf, render_shadowsocks_config(self.config))
        else:
            self.redsocks_conf.unlink(missing_ok=True)
            self.shadowsocks_conf.unlink(missing_ok=True)

    def run_command(self, argv: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        LOG.debug("running: %s", command_to_text(argv))
        result = execute_command(argv)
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

    def remember_command(self, argv: list[str]) -> None:
        self._rollback.append((command_to_text(argv), lambda: self.run_command(argv)))

    def configure_interface(self) -> None:
        ip = resolve_binary(self.config.paths.ip)
        interface = self.config.ap.interface
        link = self.run_command([ip, "-j", "link", "show", "dev", interface])
        try:
            flags = json.loads(link.stdout)[0]["flags"]
            if not isinstance(flags, list):
                raise ValueError("expected interface flags")
        except (ValueError, TypeError, KeyError, IndexError) as exc:
            raise RuntimeErrorWithContext(f"could not determine link state for {interface}") from exc
        was_up = "UP" in flags

        if self.config.runtime.manage_network_manager:
            nmcli = resolve_binary(self.config.paths.nmcli)
            managed = self.run_command([nmcli, "-g", "GENERAL.NM-MANAGED", "device", "show", interface]).stdout.strip()
            if managed not in {"yes", "no"}:
                raise RuntimeErrorWithContext(f"could not determine NetworkManager state for {interface}")
            if managed == "yes":
                manage = [nmcli, "device", "set", interface, "managed"]
                self.remember_command([*manage, "yes"])
                self.run_command([*manage, "no"])

        link_set = [ip, "link", "set", "dev", interface]
        self.remember_command([*link_set, "up" if was_up else "down"])
        address = [self.config.ap_interface.with_prefixlen, "dev", interface]
        self.run_command([ip, "-4", "addr", "add", *address])
        self.remember_command([ip, "-4", "addr", "del", *address])
        self.run_command([*link_set, "up"])

    def start_process(
        self,
        name: str,
        command: list[str],
        *,
        capture_stderr: bool = False,
    ) -> subprocess.Popen[str]:
        LOG.info("starting %s", name)
        try:
            process = subprocess.Popen(
                command,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE if capture_stderr else None,
                start_new_session=True,
                bufsize=1 if capture_stderr else -1,
            )
        except OSError as exc:
            raise RuntimeErrorWithContext(f"could not start {name}: {exc}") from exc
        self._children.append((name, process))
        if capture_stderr:
            self.start_redsocks_log_pump(process)
        # Early-exit detection only; this does not prove the daemon is ready.
        self.wait_or_stop(min(0.5, self.config.runtime.readiness_timeout))
        if not self._stopping:
            self.check_children()
        return process

    def start_redsocks(self) -> None:
        self.validate_redsocks_config()
        command = build_redsocks_command(self.config, self.redsocks_conf)
        self.redsocks_proc = self.start_process("redsocks", command, capture_stderr=True)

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

    def start_redsocks_log_pump(self, process: subprocess.Popen[str]) -> None:
        if process.stderr is None:
            return
        thread = threading.Thread(
            target=self.pump_redsocks_stderr,
            args=(process.stderr,),
            daemon=True,
        )
        thread.start()

    def pump_redsocks_stderr(self, stream: IO[str]) -> None:
        try:
            for raw_line in stream:
                line = raw_line.strip()
                if not line:
                    continue
                with self._redsocks_stderr_lock:
                    self._redsocks_stderr_tail.append(line)
                if self.is_benign_redsocks_stderr(line):
                    LOG.debug("suppressed benign redsocks stderr: %s", line)
                    continue
                LOG.error("redsocks: %s", line)
        finally:
            stream.close()

    def format_redsocks_stderr_tail(self) -> str:
        with self._redsocks_stderr_lock:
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
        if current != "1":
            self._original_ip_forward = current
            self.write_state(active=False)
            self._rollback.append(("restore ip_forward", self.restore_ip_forward))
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
            self.remember_command([*command[:4], "-X", *command[5:]])
        for command in plan.rules:
            self.run_command(command)
            self.remember_command([*command[:4], "-D", *command[5:]])
        for command in plan.attach:
            self.run_command(command)
            self.remember_command([*command[:4], "-D", command[5], *command[7:]])

    def install_nat_firewall(self) -> None:
        self.install_firewall_plan(build_nat_firewall_plan(self.config))
        self.enable_ip_forward()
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

    def check_children(self) -> None:
        for name, process in self._children:
            code = process.poll()
            if code is not None:
                details = self.format_redsocks_stderr_tail() if name == "redsocks" else ""
                suffix = f": {details}" if details else ""
                raise RuntimeErrorWithContext(f"{name} exited with code {code}{suffix}")

    def wait_or_stop(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while not self._stopping:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 0.1))

    def monitor_processes(self) -> None:
        LOG.info(
            "hotspot %s on %s is active, gateway %s, mode %s",
            self.config.ap.ssid,
            self.config.ap.interface,
            self.config.gateway_ip,
            self.mode_name(),
        )
        while not self._stopping:
            self.check_children()
            self.wait_or_stop(self.config.runtime.poll_interval)

    def cleanup(self) -> None:
        self._stopping = True
        failures: list[str] = []

        def attempt(label: str, action: Callable[[], None]) -> None:
            try:
                action()
            except (RuntimeErrorWithContext, OSError, subprocess.SubprocessError) as exc:
                failures.append(f"{label}: {exc}")

        for name, child in reversed(self._children):
            attempt(f"stop {name}", lambda: self.stop_process(child))
        for label, undo in reversed(self._rollback):
            attempt(label, undo)
        for path in (self.pid_file, self.hostapd_conf, self.dnsmasq_conf, self.redsocks_conf, self.shadowsocks_conf):
            attempt(f"remove {path}", lambda: path.unlink(missing_ok=True))
        if not failures:
            attempt(f"remove {self.state_file}", lambda: self.state_file.unlink(missing_ok=True))
        if failures:
            raise RuntimeErrorWithContext("gateway cleanup incomplete: " + "; ".join(failures))

    def read_state(self) -> dict[str, Any] | None:
        try:
            if not self.is_private_file(self.state_file.lstat()):
                LOG.warning("ignoring untrusted state file %s", self.state_file)
                return None
            state = json.loads(self.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            state = None
        if not isinstance(state, dict):
            LOG.warning("ignoring invalid state file %s", self.state_file)
            return None
        return state

    def stop_process(self, process: subprocess.Popen[str]) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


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

    if sys.platform != "linux":
        add(False, "gateway orchestration requires Linux")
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

    if config.runtime.manage_network_manager:
        required_binaries.append(("nmcli", config.paths.nmcli))
    binaries = {}
    for label, path_hint in required_binaries:
        binary = resolve_binary(path_hint)
        available = bool(path_hint) and Path(binary).is_file() and os.access(binary, os.X_OK)
        add(available, f"{label} executable at {binary!r}")
        if available:
            binaries[label] = binary

    try:
        identity = resolve_dnsmasq_identity(
            config.runtime.dnsmasq_user,
            config.runtime.dnsmasq_group,
        )
        add(True, f"dnsmasq runtime identity {identity.user}:{identity.group}")
    except RuntimeErrorWithContext as exc:
        add(False, str(exc))

    if ip := binaries.get("ip"):
        for label, interface in (
            ("access-point", config.ap.interface),
            ("egress", config.network.egress_interface),
        ):
            try:
                result = execute_command([ip, "link", "show", "dev", interface])
                add(result.returncode == 0, f"{label} interface {interface} is visible to ip")
            except RuntimeErrorWithContext as exc:
                add(False, f"{label} interface {interface}: {exc}")

    if config.dnstt_enabled:
        pubkey = Path(config.dnstt.pubkey_file).expanduser()
        add(pubkey.is_file(), f"dnstt pubkey file present at {pubkey}")

    return CheckResult(ok=ok, lines=lines)
