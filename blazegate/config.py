from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
import copy
import ipaddress
import json
from pathlib import Path
from typing import Any, Mapping
import tomllib


DEFAULT_SAMPLE_PATH = "blazegate.sample.toml"


class ConfigError(ValueError):
    """Configuration validation error."""


@dataclass(slots=True)
class APConfig:
    interface: str = "wlp3s0"
    address: str = "10.77.0.1/24"
    ssid: str = "BlazeGate"
    passphrase: str = "ChangeMe1234"
    channel: int = 6
    country_code: str = "AU"
    driver: str = "nl80211"
    hw_mode: str = "g"
    wmm_enabled: bool = True


@dataclass(slots=True)
class DHCPConfig:
    range_start: str = "10.77.0.50"
    range_end: str = "10.77.0.150"
    lease_time: str = "12h"


@dataclass(slots=True)
class NetworkConfig:
    egress_interface: str = ""


@dataclass(slots=True)
class DNSConfig:
    listen: str = "10.77.0.1"
    upstreams: list[str] = field(default_factory=lambda: ["1.1.1.1", "1.0.0.1"])
    enforce_redirect: bool = True


@dataclass(slots=True)
class ShadowsocksConfig:
    enabled: bool = False
    server_host: str = ""
    server_port: int = 0
    password: str = ""
    method: str = ""
    local_port: int = 8000
    mode: str = "tcp_and_udp"
    timeout: int = 300
    no_delay: bool = False
    keep_alive: int | None = None


@dataclass(slots=True)
class DNSTTConfig:
    enabled: bool = False
    transport: str = "udp"
    resolver: str = ""
    domain: str = ""
    pubkey_file: str = ""
    local_port: int = 1080
    utls: str = ""


@dataclass(slots=True)
class PathsConfig:
    hostapd: str = "/usr/sbin/hostapd"
    dnsmasq: str = "/usr/sbin/dnsmasq"
    iptables: str = "/usr/sbin/iptables"
    ip: str = "/usr/sbin/ip"
    redsocks: str = "/usr/sbin/redsocks"
    sslocal: str = "/usr/sbin/sslocal"
    dnstt_client: str = "/usr/sbin/dnstt-client"
    nmcli: str = "/usr/bin/nmcli"


@dataclass(slots=True)
class RuntimeConfig:
    state_dir: str = "/tmp/blazegate"
    manage_network_manager: bool = True
    dnsmasq_user: str = "dnsmasq"
    dnsmasq_group: str | None = None
    readiness_timeout: float = 10.0
    poll_interval: float = 1.0


@dataclass(slots=True)
class LoggingConfig:
    level: str = "INFO"


@dataclass(slots=True)
class GatewayConfig:
    ap: APConfig = field(default_factory=APConfig)
    dhcp: DHCPConfig = field(default_factory=DHCPConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    dns: DNSConfig = field(default_factory=DNSConfig)
    shadowsocks: ShadowsocksConfig = field(default_factory=ShadowsocksConfig)
    dnstt: DNSTTConfig = field(default_factory=DNSTTConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any] | None) -> "GatewayConfig":
        mapping = mapping or {}
        allowed_sections = {field.name for field in fields(cls)}
        unknown_sections = sorted(set(mapping) - allowed_sections)
        if unknown_sections:
            sections = ", ".join(unknown_sections)
            raise ConfigError(f"unknown config section(s): {sections}")
        return cls(
            ap=_load_section("ap", APConfig, mapping.get("ap", {})),
            dhcp=_load_section("dhcp", DHCPConfig, mapping.get("dhcp", {})),
            network=_load_section("network", NetworkConfig, mapping.get("network", {})),
            dns=_load_section("dns", DNSConfig, mapping.get("dns", {})),
            shadowsocks=_load_section("shadowsocks", ShadowsocksConfig, mapping.get("shadowsocks", {})),
            dnstt=_load_section("dnstt", DNSTTConfig, mapping.get("dnstt", {})),
            paths=_load_section("paths", PathsConfig, mapping.get("paths", {})),
            runtime=_load_section("runtime", RuntimeConfig, mapping.get("runtime", {})),
            logging=_load_section("logging", LoggingConfig, mapping.get("logging", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def ap_interface(self) -> ipaddress.IPv4Interface:
        try:
            iface = ipaddress.ip_interface(self.ap.address)
        except ValueError as exc:
            raise ConfigError(f"invalid AP address {self.ap.address!r}: {exc}") from exc
        if iface.version != 4:
            raise ConfigError("only IPv4 hotspot addresses are supported in v1")
        return iface

    @property
    def subnet(self) -> ipaddress.IPv4Network:
        return self.ap_interface.network

    @property
    def gateway_ip(self) -> str:
        return str(self.ap_interface.ip)

    @property
    def nat_only(self) -> bool:
        return not self.shadowsocks.enabled and not self.dnstt.enabled

    @property
    def proxy_enabled(self) -> bool:
        return self.shadowsocks.enabled

    @property
    def dnstt_enabled(self) -> bool:
        return self.dnstt.enabled

    @property
    def dnstt_local_address(self) -> str:
        return f"{self.gateway_ip}:{self.dnstt.local_port}"

    @property
    def shadowsocks_server_host(self) -> str:
        if self.dnstt_enabled:
            return self.gateway_ip
        return self.shadowsocks.server_host

    @property
    def shadowsocks_server_port(self) -> int:
        if self.dnstt_enabled:
            return self.dnstt.local_port
        return self.shadowsocks.server_port

    def validate(self) -> "GatewayConfig":
        subnet = self.subnet
        gateway = ipaddress.ip_address(self.gateway_ip)

        if not self.ap.interface:
            raise ConfigError("ap.interface must not be empty")
        if not self.ap.ssid:
            raise ConfigError("ap.ssid must not be empty")
        if not 8 <= len(self.ap.passphrase) <= 63:
            raise ConfigError("ap.passphrase must be between 8 and 63 characters")
        if self.ap.channel <= 0:
            raise ConfigError("ap.channel must be positive")
        if not self.network.egress_interface:
            raise ConfigError("network.egress_interface must not be empty")

        listen_ip = ipaddress.ip_address(self.dns.listen)
        if listen_ip != gateway:
            raise ConfigError("dns.listen must match the hotspot gateway address")

        start_ip = ipaddress.ip_address(self.dhcp.range_start)
        end_ip = ipaddress.ip_address(self.dhcp.range_end)
        if start_ip not in subnet or end_ip not in subnet:
            raise ConfigError("dhcp range must fall inside the hotspot subnet")
        if int(start_ip) > int(end_ip):
            raise ConfigError("dhcp.range_start must not be after dhcp.range_end")
        if gateway in {start_ip, end_ip}:
            raise ConfigError("dhcp range must not include the gateway address")

        if not self.dns.upstreams:
            raise ConfigError("dns.upstreams must contain at least one resolver")
        for resolver in self.dns.upstreams:
            try:
                ipaddress.ip_address(resolver)
            except ValueError as exc:
                raise ConfigError(
                    f"dns upstream {resolver!r} must be an IP address"
                ) from exc

        if self.shadowsocks.local_port <= 0:
            raise ConfigError("shadowsocks.local_port must be positive")
        if self.shadowsocks.timeout <= 0:
            raise ConfigError("shadowsocks.timeout must be positive")
        if self.shadowsocks.mode not in {"tcp_only", "udp_only", "tcp_and_udp"}:
            raise ConfigError("shadowsocks.mode must be tcp_only, udp_only, or tcp_and_udp")
        if self.shadowsocks.keep_alive is not None and self.shadowsocks.keep_alive <= 0:
            raise ConfigError("shadowsocks.keep_alive must be positive when set")

        if self.dnstt.local_port <= 0:
            raise ConfigError("dnstt.local_port must be positive")
        if self.dnstt.transport not in {"udp", "dot", "doh"}:
            raise ConfigError("dnstt.transport must be udp, dot, or doh")

        if self.dnstt.enabled and not self.shadowsocks.enabled:
            raise ConfigError("dnstt.enabled requires shadowsocks.enabled")

        if self.shadowsocks.enabled:
            if not self.shadowsocks.password:
                raise ConfigError("shadowsocks.password must not be empty when enabled")
            if not self.shadowsocks.method:
                raise ConfigError("shadowsocks.method must not be empty when enabled")
            if self.dnstt.enabled:
                if self.shadowsocks.server_host or self.shadowsocks.server_port:
                    raise ConfigError(
                        "shadowsocks.server_host/server_port must be omitted when dnstt.enabled"
                    )
                if not self.dnstt.resolver:
                    raise ConfigError("dnstt.resolver must not be empty when enabled")
                if not self.dnstt.domain:
                    raise ConfigError("dnstt.domain must not be empty when enabled")
                if not self.dnstt.pubkey_file:
                    raise ConfigError("dnstt.pubkey_file must not be empty when enabled")
            else:
                if not self.shadowsocks.server_host:
                    raise ConfigError("shadowsocks.server_host must not be empty when enabled")
                if self.shadowsocks.server_port <= 0:
                    raise ConfigError("shadowsocks.server_port must be positive when enabled")

        if self.runtime.poll_interval <= 0:
            raise ConfigError("runtime.poll_interval must be positive")
        if self.runtime.readiness_timeout <= 0:
            raise ConfigError("runtime.readiness_timeout must be positive")
        if not self.runtime.state_dir:
            raise ConfigError("runtime.state_dir must not be empty")

        return self


def deep_merge(base: dict[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        if (
            isinstance(value, Mapping)
            and isinstance(result.get(key), Mapping)
        ):
            result[key] = deep_merge(dict(result[key]), value)
        else:
            result[key] = value
    return result


def _load_section(section_name: str, config_cls: type[Any], values: Any) -> Any:
    if values is None:
        values = {}
    if not isinstance(values, Mapping):
        raise ConfigError(f"{section_name} must be a table")
    allowed_keys = {field.name for field in fields(config_cls)}
    unknown_keys = sorted(set(values) - allowed_keys)
    if unknown_keys:
        keys = ", ".join(unknown_keys)
        raise ConfigError(f"unknown {section_name} option(s): {keys}")
    return config_cls(**values)


def load_config_file(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    with Path(path).expanduser().open("rb") as handle:
        return tomllib.load(handle)


def load_config(path: str | Path | None = None, overrides: Mapping[str, Any] | None = None) -> GatewayConfig:
    defaults = GatewayConfig().to_dict()
    from_file = load_config_file(path)
    merged = deep_merge(defaults, from_file)
    if overrides:
        merged = deep_merge(merged, overrides)
    return GatewayConfig.from_mapping(merged).validate()


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return str(value)


def render_sample_config(config: GatewayConfig | None = None) -> str:
    cfg = config or GatewayConfig(
        network=NetworkConfig(egress_interface="eth0"),
        shadowsocks=ShadowsocksConfig(
            mode="tcp_only",
            no_delay=True,
            keep_alive=15,
        ),
    )
    data = cfg.to_dict()
    lines: list[str] = [
        "# BlazeGate sample configuration",
        "",
    ]
    for section_name in (
        "ap",
        "dhcp",
        "network",
        "dns",
        "shadowsocks",
        "dnstt",
        "paths",
        "runtime",
        "logging",
    ):
        lines.append(f"[{section_name}]")
        section = data[section_name]
        for key, value in section.items():
            if value is None:
                continue
            lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
