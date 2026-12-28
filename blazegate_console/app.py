from __future__ import annotations

from dataclasses import dataclass
import hmac
import ipaddress
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from threading import Lock, Thread
import time
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, session, url_for

from blazegate.config import (
    ConfigError,
    GatewayConfig,
    deep_merge,
    load_config,
    load_config_file,
    render_sample_config,
)
from blazegate.runtime import BOOT_ID_PATH, GatewayService, RuntimeErrorWithContext, process_start_ticks


APP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = APP_ROOT.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "blazegate.toml"
INTERFACE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
MAC_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
MAX_PID = 2**31 - 1
MAX_COUNTER = 2**64 - 1
DEFAULT_LEASE_PATHS = (
    Path("/var/lib/misc/dnsmasq.leases"),
    Path("/var/lib/dnsmasq/dnsmasq.leases"),
)
MODE_LABELS = {
    "nat": "NAT Router",
    "shadowsocks": "Shadowsocks",
    "shadowsocks+dnstt": "Shadowsocks + DNSTT",
}


@dataclass(frozen=True, slots=True)
class FieldSpec:
    key: str
    label: str
    kind: str = "text"
    value_type: str = "str"
    description: str = ""
    placeholder: str = ""
    options: tuple[tuple[str, str], ...] = ()
    step: str | None = None
    empty_value: Any = ""


CONFIG_SECTIONS: list[dict[str, Any]] = [
    {
        "key": "ap",
        "title": "Access Point",
        "description": "Wi-Fi hotspot identity and radio settings.",
        "advanced": False,
        "fields": [
            FieldSpec("interface", "Interface", description="Wireless NIC that becomes the hotspot."),
            FieldSpec("address", "Gateway CIDR", description="Hotspot gateway address and subnet."),
            FieldSpec("ssid", "SSID", description="Broadcast name clients will join."),
            FieldSpec("passphrase", "Passphrase", kind="password", description="WPA2 password for clients."),
            FieldSpec("channel", "Channel", kind="number", value_type="int", empty_value=0),
            FieldSpec("country_code", "Country Code", description="hostapd regulatory domain."),
            FieldSpec("driver", "Driver"),
            FieldSpec(
                "hw_mode",
                "Hardware Mode",
                kind="select",
                options=(("g", "802.11g"), ("a", "802.11a"), ("b", "802.11b")),
            ),
            FieldSpec("wmm_enabled", "WMM Enabled", kind="checkbox", value_type="bool"),
        ],
    },
    {
        "key": "network",
        "title": "Uplink",
        "description": "How the hotspot exits to the internet.",
        "advanced": False,
        "fields": [
            FieldSpec("egress_interface", "Egress Interface", description="Outbound NIC for NAT and proxy egress."),
        ],
    },
    {
        "key": "dhcp",
        "title": "DHCP",
        "description": "Address lease range for hotspot clients.",
        "advanced": False,
        "fields": [
            FieldSpec("range_start", "Range Start"),
            FieldSpec("range_end", "Range End"),
            FieldSpec("lease_time", "Lease Time", description="dnsmasq lease duration like 12h or 1d."),
        ],
    },
    {
        "key": "dns",
        "title": "DNS",
        "description": "Gateway DNS listener and upstream resolvers.",
        "advanced": False,
        "fields": [
            FieldSpec("listen", "Listen Address"),
            FieldSpec(
                "upstreams",
                "Upstream Resolvers",
                kind="textarea",
                value_type="list",
                description="One resolver per line or comma-separated.",
            ),
            FieldSpec(
                "enforce_redirect",
                "Force Client DNS Redirect",
                kind="checkbox",
                value_type="bool",
                description="Capture UDP/53 and redirect it through BlazeGate.",
            ),
        ],
    },
    {
        "key": "shadowsocks",
        "title": "Shadowsocks",
        "description": "Proxy hop for redirected TCP traffic.",
        "advanced": False,
        "fields": [
            FieldSpec("enabled", "Enable Shadowsocks", kind="checkbox", value_type="bool"),
            FieldSpec("server_host", "Server Host", description="Leave blank when DNSTT is enabled."),
            FieldSpec("server_port", "Server Port", kind="number", value_type="int", empty_value=0),
            FieldSpec("password", "Password", kind="password"),
            FieldSpec("method", "Method", description="Cipher such as chacha20-ietf-poly1305."),
            FieldSpec("local_port", "Local Port", kind="number", value_type="int", empty_value=0),
            FieldSpec(
                "mode",
                "Mode",
                kind="select",
                options=(
                    ("tcp_only", "TCP Only"),
                    ("udp_only", "UDP Only"),
                    ("tcp_and_udp", "TCP and UDP"),
                ),
            ),
            FieldSpec("timeout", "Timeout", kind="number", value_type="int", empty_value=0),
            FieldSpec(
                "no_delay",
                "TCP No Delay",
                kind="checkbox",
                value_type="bool",
                description="Reduce latency for small interactive TCP writes.",
            ),
            FieldSpec(
                "keep_alive",
                "TCP Keep Alive",
                kind="number",
                value_type="int",
                empty_value=None,
                description="Optional keepalive interval in seconds for long-lived TCP sessions.",
            ),
        ],
    },
    {
        "key": "dnstt",
        "title": "DNSTT",
        "description": "Optional DNS tunnel hop between BlazeGate and Shadowsocks.",
        "advanced": False,
        "fields": [
            FieldSpec("enabled", "Enable DNSTT", kind="checkbox", value_type="bool"),
            FieldSpec(
                "transport",
                "Transport",
                kind="select",
                options=(("udp", "UDP"), ("dot", "DoT"), ("doh", "DoH")),
            ),
            FieldSpec("resolver", "Resolver"),
            FieldSpec("domain", "Domain"),
            FieldSpec("pubkey_file", "Pubkey File"),
            FieldSpec("local_port", "Local Port", kind="number", value_type="int", empty_value=0),
            FieldSpec(
                "utls",
                "uTLS Fingerprint",
                empty_value="",
                description="Optional TLS fingerprint for DoH or DoT transports.",
            ),
        ],
    },
    {
        "key": "paths",
        "title": "Binary Paths",
        "description": "Absolute paths to BlazeGate dependencies.",
        "advanced": True,
        "fields": [
            FieldSpec("hostapd", "hostapd"),
            FieldSpec("dnsmasq", "dnsmasq"),
            FieldSpec("iptables", "iptables"),
            FieldSpec("ip", "ip"),
            FieldSpec("redsocks", "redsocks"),
            FieldSpec("sslocal", "sslocal"),
            FieldSpec("dnstt_client", "dnstt-client"),
            FieldSpec("nmcli", "nmcli"),
        ],
    },
    {
        "key": "runtime",
        "title": "Runtime",
        "description": "State paths, polling, and service management behaviour.",
        "advanced": True,
        "fields": [
            FieldSpec("state_dir", "State Directory"),
            FieldSpec("manage_network_manager", "Manage NetworkManager", kind="checkbox", value_type="bool"),
            FieldSpec("dnsmasq_user", "dnsmasq User"),
            FieldSpec("dnsmasq_group", "dnsmasq Group", empty_value=None, description="Optional override."),
            FieldSpec("readiness_timeout", "Readiness Timeout", kind="number", value_type="float", empty_value=0.0, step="0.1"),
            FieldSpec("poll_interval", "Poll Interval", kind="number", value_type="float", empty_value=0.0, step="0.1"),
        ],
    },
    {
        "key": "logging",
        "title": "Logging",
        "description": "Verbosity for the underlying BlazeGate process.",
        "advanced": True,
        "fields": [
            FieldSpec(
                "level",
                "Log Level",
                kind="select",
                options=(
                    ("DEBUG", "DEBUG"),
                    ("INFO", "INFO"),
                    ("WARNING", "WARNING"),
                    ("ERROR", "ERROR"),
                ),
            ),
        ],
    },
]


def configured_path(env_name: str, fallback: Path) -> Path:
    raw = os.environ.get(env_name)
    if not raw:
        return fallback
    return Path(raw).expanduser()


def resolve_config_path() -> Path:
    return configured_path("BLAZEGATE_CONFIG_PATH", DEFAULT_CONFIG_PATH)


def resolve_console_log_path(config_path: Path) -> Path:
    raw = os.environ.get("BLAZEGATE_DASHBOARD_LOG")
    if raw:
        return Path(raw).expanduser()
    return config_path.with_suffix(".dashboard.log")


def resolve_lease_path() -> Path | None:
    raw = os.environ.get("BLAZEGATE_DNSMASQ_LEASES")
    candidates = (Path(raw).expanduser(),) if raw else DEFAULT_LEASE_PATHS
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def config_file_info(config_path: Path) -> os.stat_result | None:
    try:
        info = config_path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError("the configuration path must be a regular file, not a symlink")
    return info


def load_candidate_config(config_path: Path) -> tuple[GatewayConfig, str | None]:
    try:
        if config_file_info(config_path) is None:
            return GatewayConfig(), "Configuration file does not exist yet."
        candidate = GatewayConfig.from_mapping(load_config_file(config_path))
    except (ConfigError, OSError, RecursionError) as exc:
        return GatewayConfig(), f"Could not read configuration: {exc}"
    try:
        candidate.validate()
    except ConfigError as exc:
        return candidate, str(exc)
    return candidate, None


def config_to_form_values(config: GatewayConfig) -> dict[str, dict[str, Any]]:
    source = config.to_dict()
    values: dict[str, dict[str, Any]] = {}
    for section in CONFIG_SECTIONS:
        section_key = section["key"]
        section_values: dict[str, Any] = {}
        data = source.get(section_key, {})
        for field in section["fields"]:
            value = data.get(field.key)
            if field.kind == "checkbox":
                section_values[field.key] = bool(value)
            elif field.value_type == "list":
                section_values[field.key] = "\n".join(map(str, value)) if isinstance(value, list) else ""
            elif value is None:
                section_values[field.key] = ""
            else:
                section_values[field.key] = str(value)
        values[section_key] = section_values
    return values


def is_full_config_form(form_data: Any) -> bool:
    return all(
        f'{section["key"]}.{field.key}' in form_data
        for section in CONFIG_SECTIONS
        for field in section["fields"]
        if field.kind != "checkbox"
    )


def request_to_form_values(form_data: Any, config: GatewayConfig) -> dict[str, dict[str, Any]]:
    values = config_to_form_values(config)
    full_form = is_full_config_form(form_data)
    for section in CONFIG_SECTIONS:
        section_values = values[section["key"]]
        for field in section["fields"]:
            form_key = f'{section["key"]}.{field.key}'
            if field.kind == "checkbox":
                if full_form or form_key in form_data:
                    section_values[field.key] = checkbox_checked(form_data.get(form_key, "off"))
            elif form_key in form_data:
                section_values[field.key] = form_data[form_key]
    return values


def checkbox_checked(value: str) -> bool:
    return value.lower() in {"on", "true", "1"}


def coerce_value(field: FieldSpec, raw_value: str) -> Any:
    text = raw_value.strip()
    if field.value_type == "bool":
        return bool(raw_value)
    if field.value_type == "int":
        if text == "":
            return field.empty_value
        try:
            return int(text)
        except ValueError as exc:
            raise ConfigError(f"{field.label} must be an integer") from exc
    if field.value_type == "float":
        if text == "":
            return field.empty_value
        try:
            return float(text)
        except ValueError as exc:
            raise ConfigError(f"{field.label} must be a number") from exc
    if field.value_type == "list":
        if not text:
            return []
        normalized = text.replace(",", "\n")
        return [line.strip() for line in normalized.splitlines() if line.strip()]
    if text == "" and field.empty_value is None:
        return None
    return raw_value


def parse_form_config(form_data: Any, existing: dict[str, Any] | None = None) -> GatewayConfig:
    payload = deep_merge(GatewayConfig().to_dict(), existing or {})
    # Browsers omit unchecked boxes; sparse submissions must not clear omitted fields.
    full_form = is_full_config_form(form_data)
    updated = False
    for section in CONFIG_SECTIONS:
        section_key = section["key"]
        for field in section["fields"]:
            form_key = f"{section_key}.{field.key}"
            values = form_data.getlist(form_key)
            if len(values) > 1:
                raise ConfigError(f"Multiple values submitted for {form_key}")
            if not values and not (full_form and field.kind == "checkbox"):
                continue
            if not isinstance(payload[section_key], dict):
                raise ConfigError(f"{section_key} must be a table; repair the existing file first")
            if field.kind == "checkbox":
                value = values[0].lower() if values else "off"
                if value not in {"on", "off", "true", "false", "1", "0"}:
                    raise ConfigError(f"Invalid checkbox value for {form_key}")
                payload[section_key][field.key] = checkbox_checked(value)
            else:
                payload[section_key][field.key] = coerce_value(field, values[0])
            updated = True
    if not updated:
        raise ConfigError("No configuration fields were submitted")
    return GatewayConfig.from_mapping(payload).validate()


def config_file_version(info: os.stat_result | None) -> tuple[int, ...] | None:
    if info is None:
        return None
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def write_config(config: GatewayConfig, config_path: Path, original: os.stat_result | None) -> None:
    text = render_sample_config(config)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=config_path.parent, delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            if os.name == "posix" and original is not None:
                temp_info = os.fstat(handle.fileno())
                if (temp_info.st_uid, temp_info.st_gid) != (original.st_uid, original.st_gid):
                    os.fchown(handle.fileno(), original.st_uid, original.st_gid)
                os.fchmod(handle.fileno(), 0o600)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if config_file_version(config_file_info(config_path)) != config_file_version(original):
            raise ConfigError("Configuration changed during the save. Reload and try again.")
        os.replace(temp_path, config_path)
        temp_path = None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def read_runtime_status(service: GatewayService) -> tuple[dict[str, Any], int | None, int | None, str | None]:
    try:
        service.prepare_runtime_dir(create=False)
    except FileNotFoundError:
        return {}, None, None, None
    except (OSError, RuntimeErrorWithContext, ValueError):
        return {}, None, None, "Gateway runtime status is unavailable."
    try:
        state = service.read_state()
        if state is None:
            if service.pid_file.exists():
                return {}, None, None, "Gateway process identity could not be verified."
            return {}, None, None, None
        pid_info = service.pid_file.lstat()
        if not service.is_private_file(pid_info):
            return {}, None, None, "Gateway process identity could not be verified."
        pid = state.get("pid")
        ticks = state.get("pid_start_ticks")
        boot_id = state.get("boot_id")
        if (
            type(pid) is not int or not 1 < pid <= MAX_PID
            or type(ticks) is not int or ticks < 0
            or not isinstance(boot_id, str) or not boot_id
            or service.pid_file.read_text(encoding="utf-8").strip() != str(pid)
            or BOOT_ID_PATH.read_text(encoding="ascii").strip() != boot_id
            or process_start_ticks(pid) != ticks
        ):
            return {}, None, None, "Gateway process identity is invalid or stale."
    except FileNotFoundError:
        return {}, None, None, "Gateway process identity is invalid or stale."
    except (OSError, ValueError, IndexError, RecursionError):
        return {}, None, None, "Gateway runtime status is unavailable."

    # Export only the documented state fields, with safe types for JSON and the UI.
    verified = {"pid": pid, "pid_start_ticks": ticks, "boot_id": boot_id, "active": state.get("active") is True}
    for key in ("mode", "gateway", "interface", "egress_interface", "firewall_mode", "original_ip_forward"):
        value = state.get(key)
        if isinstance(value, str) or value is None and key in {"firewall_mode", "original_ip_forward"}:
            verified[key] = value
    components = state.get("components")
    verified["components"] = {
        name: verified["active"] and components[name]
        for name in ("hostapd", "dnsmasq", "redsocks", "shadowsocks", "dnstt")
        if isinstance(components, dict) and type(components.get(name)) is bool
    }
    files = state.get("files")
    verified["files"] = {name: value for name, value in files.items() if isinstance(value, str)} if isinstance(files, dict) else {}
    return verified, pid, read_process_elapsed_seconds(ticks), None


def read_process_elapsed_seconds(start_ticks: int) -> int | None:
    try:
        uptime = float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
        hz = os.sysconf("SC_CLK_TCK")
        if hz > 0 and math.isfinite(uptime):
            return max(0, int(uptime - start_ticks / hz))
    except (OSError, AttributeError, IndexError, ValueError, OverflowError):
        pass
    return None


def format_duration(seconds: int | None) -> str:
    if seconds is None:
        return "Unknown"
    minutes, sec = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {sec}s"
    return f"{sec}s"


def format_bytes(value: int | None) -> str:
    if value is None:
        return "Unavailable"
    units = ("B", "KB", "MB", "GB", "TB")
    amount = float(value)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(amount)} {unit}"
            return f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{value} B"


def safe_gateway(config: GatewayConfig) -> str:
    try:
        return config.gateway_ip
    except (ConfigError, TypeError, OverflowError):
        return "Unavailable"


def safe_subnet(config: GatewayConfig) -> ipaddress.IPv4Network | None:
    try:
        return config.subnet
    except (ConfigError, TypeError, OverflowError):
        return None


def parse_dnsmasq_leases(lease_path: Path | None, subnet: ipaddress.IPv4Network | None = None) -> list[dict[str, Any]]:
    if lease_path is None:
        return []
    try:
        with os.fdopen(os.open(lease_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return []
            data = handle.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            return []
        lines = data.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    leases: list[dict[str, Any]] = []
    now = int(time.time())
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            expires_at = int(parts[0])
            address = ipaddress.IPv4Address(parts[2])
        except ValueError:
            continue
        if not 0 <= expires_at <= MAX_COUNTER or not MAC_ADDRESS.fullmatch(parts[1]):
            continue
        if subnet is not None and address not in subnet:
            continue
        hostname = "" if parts[3] == "*" else parts[3]
        lease = {
            "mac": parts[1].lower(),
            "ip": str(address),
            "hostname": hostname,
            "lease_expires_at": expires_at,
            "lease_remaining_seconds": max(0, expires_at - now) if expires_at else None,
            "lease_expired": 0 < expires_at <= now,
        }
        leases.append(lease)
    return leases


def parse_station_dump(raw_output: str) -> list[dict[str, Any]]:
    stations: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if parts[0] == "Station":
            if current is not None:
                stations.append(current)
            current = None
            if len(parts) >= 2 and MAC_ADDRESS.fullmatch(parts[1]):
                current = {"mac": parts[1].lower()}
            continue
        if current is None or ":" not in stripped:
            continue
        key, value = [part.strip() for part in stripped.split(":", 1)]
        tokens = value.split()
        if not tokens:
            continue
        try:
            number = int(tokens[0])
        except ValueError:
            continue
        if key in {"rx bytes", "tx bytes", "rx packets", "tx packets", "connected time", "inactive time"}:
            if 0 <= number <= MAX_COUNTER:
                current[key.replace(" ", "_")] = number
        elif key == "signal" and -128 <= number <= 127:
            current["signal_dbm"] = number
    if current:
        stations.append(current)
    return stations


def valid_interface(interface: Any) -> bool:
    return isinstance(interface, str) and INTERFACE_NAME.fullmatch(interface) is not None


def read_connected_stations(interface: str) -> list[dict[str, Any]]:
    if not valid_interface(interface):
        return []
    iw_binary = shutil.which("iw")
    if not iw_binary:
        return []
    try:
        result = subprocess.run(
            [iw_binary, "dev", interface, "station", "dump"],
            text=True,
            errors="replace",
            capture_output=True,
            check=False,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    return parse_station_dump(result.stdout)


def merge_client_records(leaselist: list[dict[str, Any]], stationlist: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for lease in leaselist:
        merged.setdefault(lease["mac"], {}).update(lease)
    for station in stationlist:
        client = merged.setdefault(station["mac"], {})
        client.update(station)
        client["connected"] = True
    for mac, client in merged.items():
        client.setdefault("mac", mac)
        client.setdefault("hostname", "")
        client.setdefault("ip", "")
        client.setdefault("connected", False)
        client["display_name"] = client["hostname"] or client["mac"]
        client["lease_remaining_label"] = (
            "Permanent" if client.get("lease_expires_at") == 0 else format_duration(client.get("lease_remaining_seconds"))
        )
        client["signal_label"] = (
            f'{client["signal_dbm"]} dBm' if client.get("signal_dbm") is not None else "Unknown"
        )
        client["rx_label"] = format_bytes(client.get("rx_bytes"))
        client["tx_label"] = format_bytes(client.get("tx_bytes"))
        client["connected_label"] = format_duration(client.get("connected_time"))
    return sorted(
        merged.values(),
        key=lambda item: (
            not item.get("connected", False),
            item.get("hostname") == "",
            item.get("hostname") or item["mac"],
        ),
    )


def read_interface_counters(interface: str) -> dict[str, Any]:
    stats_root = Path("/sys/class/net") / interface / "statistics" if valid_interface(interface) else None
    try:
        present = stats_root is not None and stats_root.is_dir()
    except OSError:
        present = False

    def read_counter(name: str) -> int | None:
        if not present or stats_root is None:
            return None
        try:
            value = int((stats_root / name).read_text(encoding="ascii").strip())
            return value if 0 <= value <= MAX_COUNTER else None
        except (OSError, ValueError):
            return None

    rx_bytes = read_counter("rx_bytes")
    tx_bytes = read_counter("tx_bytes")
    return {
        "interface": interface,
        "present": present,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "rx_packets": read_counter("rx_packets"),
        "tx_packets": read_counter("tx_packets"),
        "rx_label": format_bytes(rx_bytes),
        "tx_label": format_bytes(tx_bytes),
    }


def read_log_tail(log_path: Path, limit: int = 80) -> list[str]:
    if limit <= 0:
        return []
    try:
        if not stat.S_ISREG(log_path.lstat().st_mode):
            return []
        with log_path.open("rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - 64 * 1024))
            start = handle.tell()
            data = handle.read(64 * 1024)
    except OSError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if start and len(lines) > 1:
        lines = lines[1:]
    return lines[-limit:]


def resolve_command_prefix() -> list[str]:
    # Do not silently elevate requests using whatever sudo policy is installed.
    return shlex.split(os.environ.get("BLAZEGATE_COMMAND_PREFIX", ""))


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def build_cli_command(action: str, config_path: Path) -> list[str]:
    return resolve_command_prefix() + [
        sys.executable,
        "-m",
        "blazegate",
        "--config",
        str(config_path),
        action,
    ]


def run_control_command(action: str, config_path: Path, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        build_cli_command(action, config_path),
        cwd=PROJECT_ROOT,
        text=True,
        errors="replace",
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def start_blazegate(config_path: Path, log_path: Path) -> tuple[bool, str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    command = build_cli_command("start", config_path)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if log_path.is_symlink():
        raise OSError("Refusing to append to a symlinked dashboard log")
    with os.fdopen(os.open(log_path, flags, 0o600), "a", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("Dashboard log must be a regular file with one link")
        if os.name == "posix":
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise PermissionError("Dashboard log must be owned by the console user and not writable by others")
            os.fchmod(handle.fileno(), 0o600)
        handle.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] launching: {shlex.join(command)}\n")
        handle.flush()
        process = subprocess.Popen(
            command,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            text=True,
        )
    time.sleep(1.0)
    if process.poll() is None:
        # Reap the detached child even when no later control request occurs.
        Thread(target=process.wait, daemon=True).start()
        return True, "BlazeGate launch requested."
    tail = read_log_tail(log_path, limit=12)
    message = tail[-1] if tail else "BlazeGate exited immediately."
    return False, message


def collect_check_lines(config_path: Path) -> list[str]:
    result = run_control_command("check", config_path)
    lines = []
    for chunk in (result.stdout, result.stderr):
        if not chunk:
            continue
        lines.extend(line for line in chunk.splitlines() if line.strip())
    if not lines:
        lines.append("No output was returned by the check command.")
    if result.returncode != 0:
        lines.append(f"Check exited with status {result.returncode}.")
    return lines


def build_dashboard_snapshot(
    config_path: Path, candidate: tuple[GatewayConfig, str | None] | None = None,
) -> dict[str, Any]:
    config, config_error = candidate if candidate is not None else load_candidate_config(config_path)
    subnet = safe_subnet(config)
    log_path = resolve_console_log_path(config_path)
    warnings: list[str] = []
    if config_error:
        warnings.append(f"Configuration needs attention: {config_error}")
    try:
        service = GatewayService(config)
        state, pid, uptime_seconds, runtime_warning = read_runtime_status(service)
    except (OSError, RuntimeError, TypeError, ValueError):
        service = GatewayService(GatewayConfig())
        state, pid, uptime_seconds = {}, None, None
        runtime_warning = "Gateway runtime status is unavailable."
    if runtime_warning:
        warnings.append(runtime_warning)
    mode_key = state.get("mode") or service.mode_name()
    interface = state.get("interface") or config.ap.interface
    egress = state.get("egress_interface") or config.network.egress_interface
    interface = interface if isinstance(interface, str) else ""
    egress = egress if isinstance(egress, str) else ""
    configured_gateway = safe_gateway(config)
    gateway = state.get("gateway") or configured_gateway
    if gateway != configured_gateway:
        # The saved subnet may differ from the one in use; avoid showing unrelated leases.
        subnet = None
    leases = parse_dnsmasq_leases(resolve_lease_path(), subnet) if subnet is not None else []
    stations = read_connected_stations(interface)
    clients = merge_client_records(leases, stations)
    try:
        if not is_root() and not resolve_command_prefix():
            warnings.append("Start and stop require root or an explicitly configured command prefix.")
    except ValueError:
        warnings.append("BLAZEGATE_COMMAND_PREFIX is not valid shell quoting.")

    snapshot = {
        "config_path": str(config_path),
        "log_path": str(log_path),
        "running": pid is not None,
        "runtime_status": (
            "Unavailable" if runtime_warning else
            "Running" if state.get("active") else
            "Starting" if pid is not None else "Stopped"
        ),
        "pid": pid,
        "mode": mode_key,
        "mode_label": MODE_LABELS.get(mode_key, mode_key.title()),
        "gateway": gateway,
        "interface": interface,
        "egress_interface": egress,
        "ssid": config.ap.ssid if isinstance(config.ap.ssid, str) else "",
        "uptime_seconds": uptime_seconds,
        "uptime_label": format_duration(uptime_seconds),
        "config_valid": config_error is None,
        "config_error": config_error,
        "client_count": len(clients),
        "connected_count": sum(1 for client in clients if client.get("connected")),
        "lease_count": len(leases),
        "clients": clients,
        "components": state.get("components", {}),
        "state": state,
        "traffic": {
            "ap": read_interface_counters(interface),
            "egress": read_interface_counters(egress),
        },
        "logs": read_log_tail(log_path),
        "warnings": warnings,
    }
    return snapshot


def make_context(
    config_path: Path,
    *,
    form_values: dict[str, dict[str, Any]] | None = None,
    submitted_form: Any = None,
    check_lines: list[str] | None = None,
    active_tab: str = "dashboard",
) -> dict[str, Any]:
    candidate = load_candidate_config(config_path)
    config, _ = candidate
    if submitted_form is not None:
        form_values = request_to_form_values(submitted_form, config)
    return {
        "config_path": config_path,
        "sections": CONFIG_SECTIONS,
        "form_values": form_values or config_to_form_values(config),
        "snapshot": build_dashboard_snapshot(config_path, candidate),
        "check_lines": check_lines,
        "active_tab": active_tab if active_tab in {"dashboard", "settings"} else "dashboard",
    }


def is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def create_app(config_path: str | Path | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = os.environ.get("BLAZEGATE_DASHBOARD_SECRET") or secrets.token_hex(32)
    privileged = is_root() or bool(os.environ.get("BLAZEGATE_COMMAND_PREFIX", "").strip())
    password = os.environ.get("BLAZEGATE_DASHBOARD_PASSWORD")
    if privileged and not password:
        raise RuntimeError("Set BLAZEGATE_DASHBOARD_PASSWORD before running a privileged console.")
    app.config.update(
        BLAZEGATE_CONFIG_PATH=str((Path(config_path).expanduser() if config_path else resolve_config_path()).absolute()),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )
    config_lock = Lock()

    @app.template_global()
    def csrf_token() -> str:
        token = session.get("csrf_token")
        if not isinstance(token, str):
            token = session["csrf_token"] = secrets.token_urlsafe(32)
        return token

    @app.before_request
    def protect_console() -> Any:
        # Local-only even when served through a different WSGI entry point.
        try:
            host = urlsplit(f"//{request.host}")
            local_host = is_loopback(host.hostname) and host.netloc == request.host and host.username is None
        except ValueError:
            local_host = False
        if not local_host or not is_loopback(request.remote_addr) or request.remote_addr == "localhost":
            abort(403)
        if password:
            auth = request.authorization
            if (
                auth is None or auth.type != "basic" or auth.username != "admin"
                or not hmac.compare_digest((auth.password or "").encode(), password.encode())
            ):
                return app.response_class(
                    "BlazeGate console authentication is required.", status=401,
                    headers={"WWW-Authenticate": 'Basic realm="BlazeGate Console", charset="UTF-8"'},
                )
        if request.method != "POST":
            return
        origin = request.headers.get("Origin")
        if origin is not None and origin != request.host_url.rstrip("/"):
            abort(403)
        if request.mimetype not in {"application/x-www-form-urlencoded", "multipart/form-data"}:
            abort(415)
        supplied = request.form.getlist("csrf_token")
        expected = session.get("csrf_token")
        if (
            len(supplied) != 1 or not supplied[0].isascii() or not isinstance(expected, str)
            or not hmac.compare_digest(supplied[0], expected)
        ):
            abort(403, description="Missing or invalid CSRF token. Reload the page and try again.")

    @app.after_request
    def prevent_sensitive_caching(response: Any) -> Any:
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index() -> str:
        active_tab = request.args.get("tab", "dashboard")
        context = make_context(Path(app.config["BLAZEGATE_CONFIG_PATH"]), active_tab=active_tab)
        return render_template("dashboard.html", **context)

    @app.get("/api/status")
    def api_status() -> Any:
        snapshot = build_dashboard_snapshot(Path(app.config["BLAZEGATE_CONFIG_PATH"]))
        return jsonify(snapshot)

    @app.post("/config")
    def save_config_route() -> Any:
        config_file = Path(app.config["BLAZEGATE_CONFIG_PATH"])
        try:
            with config_lock:
                original = config_file_info(config_file)
                existing = load_config_file(config_file) if original is not None else {}
                config = parse_form_config(request.form, existing)
                write_config(config, config_file, original)
        except (ConfigError, RecursionError) as exc:
            flash(f"Configuration was not saved: {exc}"[:400], "error")
            context = make_context(config_file, submitted_form=request.form, active_tab="settings")
            return render_template("dashboard.html", **context), 400
        except OSError:
            app.logger.exception("Could not save dashboard configuration to %s", config_file)
            flash("Configuration was not saved. Check the file and directory permissions.", "error")
            context = make_context(config_file, submitted_form=request.form, active_tab="settings")
            return render_template("dashboard.html", **context), 500

        flash(f"Configuration saved to {config_file}.", "success")
        return redirect(url_for("index", tab="settings"), code=303)

    @app.post("/control/<action>")
    def control(action: str) -> Any:
        if action not in {"start", "stop", "check"}:
            abort(404)
        config_file = Path(app.config["BLAZEGATE_CONFIG_PATH"])

        try:
            if action in {"start", "stop"} and not is_root() and not resolve_command_prefix():
                raise PermissionError("Start and stop require root or an explicitly configured command prefix.")
            if config_file_info(config_file) is None:
                raise ConfigError("Configuration file does not exist.")
            load_config(config_file)
            if action == "start":
                ok, message = start_blazegate(config_file, resolve_console_log_path(config_file))
                flash(message[:400], "success" if ok else "error")
            elif action == "stop":
                result = run_control_command("stop", config_file)
                fallback = "Stop signal sent." if result.returncode == 0 else f"Stop exited with status {result.returncode}."
                message = (result.stderr or result.stdout or "").strip() or fallback
                flash(message[:400], "success" if result.returncode == 0 else "error")
            else:
                check_lines = collect_check_lines(config_file)
                return render_template("dashboard.html", **make_context(config_file, check_lines=check_lines))
        except subprocess.TimeoutExpired:
            message = f"{action.title()} command timed out."
        except (OSError, ValueError, RecursionError) as exc:
            message = f"Cannot {action} BlazeGate: {exc}"[:400]
        else:
            return redirect(url_for("index"), code=303)

        flash(message, "error")
        if action == "check":
            return render_template("dashboard.html", **make_context(config_file, check_lines=[message])), 400
        return redirect(url_for("index"), code=303)

    return app


def main() -> None:
    host = os.environ.get("BLAZEGATE_DASHBOARD_HOST", "127.0.0.1")
    if not is_loopback(host):
        raise SystemExit("The BlazeGate console must bind to a loopback address.")
    try:
        app = create_app()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    port = int(os.environ.get("BLAZEGATE_DASHBOARD_PORT", "8080"))
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
