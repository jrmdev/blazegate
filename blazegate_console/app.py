from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for

from blazegate.config import (
    ConfigError,
    GatewayConfig,
    deep_merge,
    load_config,
    load_config_file,
    render_sample_config,
)
from blazegate.runtime import GatewayService


APP_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = APP_ROOT.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "blazegate.toml"
DEFAULT_SECRET = "blazegate-console"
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
    if raw:
        candidate = Path(raw).expanduser()
        return candidate if candidate.exists() else None
    for candidate in DEFAULT_LEASE_PATHS:
        if candidate.exists():
            return candidate
    return None


def load_candidate_config(config_path: Path) -> tuple[GatewayConfig, str | None]:
    merged = GatewayConfig().to_dict()
    if config_path.exists():
        merged = deep_merge(merged, load_config_file(config_path))
    candidate = GatewayConfig.from_mapping(merged)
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
                section_values[field.key] = "\n".join(value or [])
            elif value is None:
                section_values[field.key] = ""
            else:
                section_values[field.key] = str(value)
        values[section_key] = section_values
    return values


def request_to_form_values(form_data: Any) -> dict[str, dict[str, Any]]:
    values: dict[str, dict[str, Any]] = {}
    for section in CONFIG_SECTIONS:
        section_key = section["key"]
        section_values: dict[str, Any] = {}
        for field in section["fields"]:
            form_key = f"{section_key}.{field.key}"
            if field.kind == "checkbox":
                section_values[field.key] = form_key in form_data
            else:
                section_values[field.key] = form_data.get(form_key, "")
        values[section_key] = section_values
    return values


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
    return text


def parse_form_config(form_data: Any) -> GatewayConfig:
    payload = GatewayConfig().to_dict()
    for section in CONFIG_SECTIONS:
        section_key = section["key"]
        section_payload = payload[section_key]
        for field in section["fields"]:
            form_key = f"{section_key}.{field.key}"
            if field.kind == "checkbox":
                section_payload[field.key] = form_key in form_data
            else:
                section_payload[field.key] = coerce_value(field, form_data.get(form_key, ""))
    return GatewayConfig.from_mapping(payload).validate()


def write_config(config: GatewayConfig, config_path: Path) -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(render_sample_config(config))


def process_is_alive(pid: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_pid(pid_file: Path) -> int | None:
    if not pid_file.exists():
        return None
    try:
        return int(pid_file.read_text().strip())
    except ValueError:
        return None


def read_process_elapsed_seconds(pid: int | None) -> int | None:
    if not process_is_alive(pid):
        return None
    stat_path = Path(f"/proc/{pid}/stat")
    uptime_path = Path("/proc/uptime")
    if not stat_path.exists() or not uptime_path.exists():
        return None
    try:
        start_ticks = int(stat_path.read_text().split()[21])
        uptime = float(uptime_path.read_text().split()[0])
    except (IndexError, ValueError):
        return None
    hz = os.sysconf("SC_CLK_TCK")
    elapsed = uptime - (start_ticks / hz)
    return max(0, int(elapsed))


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
    except ConfigError:
        return "Unavailable"


def safe_subnet(config: GatewayConfig) -> ipaddress.IPv4Network | None:
    try:
        return config.subnet
    except ConfigError:
        return None


def parse_dnsmasq_leases(lease_path: Path | None, subnet: ipaddress.IPv4Network | None = None) -> list[dict[str, Any]]:
    if lease_path is None or not lease_path.exists():
        return []
    leases: list[dict[str, Any]] = []
    now = int(time.time())
    for line in lease_path.read_text().splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            expires_at = int(parts[0])
            ip = parts[2]
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if subnet is not None and address not in subnet:
            continue
        hostname = "" if parts[3] == "*" else parts[3]
        lease = {
            "mac": parts[1].lower(),
            "ip": ip,
            "hostname": hostname,
            "lease_expires_at": expires_at,
            "lease_remaining_seconds": max(0, expires_at - now),
            "lease_expired": expires_at < now,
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
        if stripped.startswith("Station "):
            if current:
                stations.append(current)
            mac = stripped.split()[1].lower()
            current = {"mac": mac}
            continue
        if current is None or ":" not in stripped:
            continue
        key, value = [part.strip() for part in stripped.split(":", 1)]
        if key in {"rx bytes", "tx bytes", "rx packets", "tx packets", "connected time", "inactive time"}:
            token = value.split()[0]
            try:
                current[key.replace(" ", "_")] = int(token)
            except ValueError:
                continue
        elif key == "signal":
            token = value.split()[0]
            try:
                current["signal_dbm"] = int(token)
            except ValueError:
                continue
    if current:
        stations.append(current)
    return stations


def read_connected_stations(interface: str) -> list[dict[str, Any]]:
    iw_binary = shutil.which("iw")
    if not iw_binary or not interface:
        return []
    result = subprocess.run(
        [iw_binary, "dev", interface, "station", "dump"],
        text=True,
        capture_output=True,
        check=False,
        timeout=3,
    )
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
        client["lease_remaining_label"] = format_duration(client.get("lease_remaining_seconds"))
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
    stats_root = Path("/sys/class/net") / interface / "statistics"
    if not stats_root.exists():
        return {
            "interface": interface,
            "present": False,
            "rx_bytes": None,
            "tx_bytes": None,
            "rx_packets": None,
            "tx_packets": None,
            "rx_label": "Unavailable",
            "tx_label": "Unavailable",
        }

    def read_counter(name: str) -> int | None:
        try:
            return int((stats_root / name).read_text().strip())
        except (FileNotFoundError, ValueError):
            return None

    rx_bytes = read_counter("rx_bytes")
    tx_bytes = read_counter("tx_bytes")
    return {
        "interface": interface,
        "present": True,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "rx_packets": read_counter("rx_packets"),
        "tx_packets": read_counter("tx_packets"),
        "rx_label": format_bytes(rx_bytes),
        "tx_label": format_bytes(tx_bytes),
    }


def read_log_tail(log_path: Path, limit: int = 80) -> list[str]:
    if not log_path.exists():
        return []
    lines = log_path.read_text(errors="replace").splitlines()
    return lines[-limit:]


def resolve_command_prefix() -> list[str]:
    configured = os.environ.get("BLAZEGATE_COMMAND_PREFIX", "").strip()
    if configured:
        return shlex.split(configured)
    if os.geteuid() == 0:
        return []
    sudo_binary = shutil.which("sudo")
    if not sudo_binary:
        return []
    probe = subprocess.run(
        [sudo_binary, "-n", "true"],
        text=True,
        capture_output=True,
        check=False,
        timeout=2,
    )
    if probe.returncode == 0:
        return [sudo_binary, "-n"]
    return []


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
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def start_blazegate(config_path: Path, log_path: Path) -> tuple[bool, str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    command = build_cli_command("start", config_path)
    with log_path.open("a") as handle:
        handle.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] launching: {' '.join(command)}\n")
        process = subprocess.Popen(
            command,
            cwd=PROJECT_ROOT,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            text=True,
        )
    time.sleep(1.0)
    if process.poll() is None:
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
    return lines


def build_dashboard_snapshot(config_path: Path) -> dict[str, Any]:
    config, config_error = load_candidate_config(config_path)
    service = GatewayService(config)
    state = service.read_state() or {}
    pid = read_pid(service.pid_file) or state.get("pid")
    running = process_is_alive(pid)
    uptime_seconds = read_process_elapsed_seconds(pid)
    leases = parse_dnsmasq_leases(resolve_lease_path(), safe_subnet(config))
    stations = read_connected_stations(config.ap.interface)
    clients = merge_client_records(leases, stations)
    log_path = resolve_console_log_path(config_path)
    mode_key = state.get("mode") or service.mode_name()
    warnings: list[str] = []
    if config_error:
        warnings.append(f"Configuration needs attention: {config_error}")
    if os.geteuid() != 0 and not resolve_command_prefix():
        warnings.append(
            "Start and stop actions usually need root access. Run the dashboard as root or set "
            "BLAZEGATE_COMMAND_PREFIX='sudo -n'."
        )
    if not running and service.pid_file.exists():
        warnings.append("A pid file exists but the BlazeGate process is not running. Start will replace stale state.")

    snapshot = {
        "config_path": str(config_path),
        "log_path": str(log_path),
        "running": running,
        "pid": pid,
        "mode": mode_key,
        "mode_label": MODE_LABELS.get(mode_key, mode_key.title()),
        "gateway": state.get("gateway") or safe_gateway(config),
        "interface": state.get("interface") or config.ap.interface,
        "egress_interface": state.get("egress_interface") or config.network.egress_interface,
        "ssid": config.ap.ssid,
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
            "ap": read_interface_counters(config.ap.interface),
            "egress": read_interface_counters(config.network.egress_interface),
        },
        "logs": read_log_tail(log_path),
        "warnings": warnings,
    }
    return snapshot


def make_context(
    config_path: Path,
    *,
    form_values: dict[str, dict[str, Any]] | None = None,
    check_lines: list[str] | None = None,
    active_tab: str = "dashboard",
) -> dict[str, Any]:
    config, _ = load_candidate_config(config_path)
    return {
        "config_path": config_path,
        "sections": CONFIG_SECTIONS,
        "form_values": form_values or config_to_form_values(config),
        "snapshot": build_dashboard_snapshot(config_path),
        "check_lines": check_lines,
        "active_tab": active_tab if active_tab in {"dashboard", "settings"} else "dashboard",
    }


def create_app(config_path: str | Path | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = os.environ.get("BLAZEGATE_DASHBOARD_SECRET", DEFAULT_SECRET)
    app.config["BLAZEGATE_CONFIG_PATH"] = str(Path(config_path).expanduser()) if config_path else str(resolve_config_path())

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
        form_values = request_to_form_values(request.form)
        try:
            config = parse_form_config(request.form)
        except (ConfigError, ValueError) as exc:
            flash(str(exc), "error")
            context = make_context(config_file, form_values=form_values, active_tab="settings")
            return render_template("dashboard.html", **context), 400

        write_config(config, config_file)
        flash(f"Configuration saved to {config_file}.", "success")
        return redirect(url_for("index", tab="settings"))

    @app.post("/control/<action>")
    def control(action: str) -> Any:
        config_file = Path(app.config["BLAZEGATE_CONFIG_PATH"])
        log_path = resolve_console_log_path(config_file)

        if action == "start":
            try:
                load_config(config_file)
            except (ConfigError, FileNotFoundError, ValueError) as exc:
                flash(f"Cannot start BlazeGate: {exc}", "error")
                return redirect(url_for("index"))
            ok, message = start_blazegate(config_file, log_path)
            flash(message, "success" if ok else "error")
            return redirect(url_for("index"))

        if action == "stop":
            try:
                result = run_control_command("stop", config_file)
            except subprocess.TimeoutExpired:
                flash("Stop command timed out.", "error")
                return redirect(url_for("index"))
            message = (result.stderr or result.stdout).strip() or "Stop signal sent."
            flash(message, "success" if result.returncode == 0 else "error")
            return redirect(url_for("index"))

        if action == "check":
            try:
                load_config(config_file)
            except (ConfigError, FileNotFoundError, ValueError) as exc:
                flash(f"Configuration check failed before execution: {exc}", "error")
                context = make_context(config_file)
                return render_template("dashboard.html", **context), 400
            try:
                check_lines = collect_check_lines(config_file)
            except subprocess.TimeoutExpired:
                flash("Check command timed out.", "error")
                check_lines = ["Check command timed out."]
            context = make_context(config_file, check_lines=check_lines)
            return render_template("dashboard.html", **context)

        flash(f"Unknown action {action}.", "error")
        return redirect(url_for("index"))

    return app


def main() -> None:
    app = create_app()
    host = os.environ.get("BLAZEGATE_DASHBOARD_HOST", "127.0.0.1")
    port = int(os.environ.get("BLAZEGATE_DASHBOARD_PORT", "8080"))
    debug = os.environ.get("BLAZEGATE_DASHBOARD_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    main()
