# BlazeGate

`blazegate` is a Python CLI for turning a Linux machine into a small Wi-Fi
gateway that clients can join instead of connecting directly to an upstream
network.

At its simplest, BlazeGate is a NAT router and hotspot manager. In its more
interesting mode, it becomes a captive-portal bypass helper: phones, laptops,
or other clients join the BlazeGate hotspot, and BlazeGate forwards their
traffic through a local proxy chain that can terminate in a DNS tunnel carrying
Shadowsocks traffic. That makes it useful when the host machine can reach the
internet only through a restricted environment where DNS is the reliable escape
path.

The project is intentionally an orchestrator, not a replacement for the mature
networking tools underneath. BlazeGate writes the config files, launches the
processes, installs the firewall rules, monitors health, and tears everything
down cleanly.

## Core Concepts

BlazeGate manages one wireless interface as an access point:

- `hostapd` advertises the SSID and handles WPA2 access-point mode
- `dnsmasq` hands out DHCP leases to hotspot clients
- `ip` assigns the hotspot gateway address to the AP interface
- `iptables` installs the forwarding, NAT, and redirect rules

Clients associate to the BlazeGate SSID, receive an address on the private
subnet, and use the BlazeGate host as their first hop.

BlazeGate supports three operating modes:

### 1. NAT Router

This is the plain hotspot mode.

Traffic flow:

`client -> BlazeGate AP -> iptables MASQUERADE -> egress interface -> internet`

In this mode BlazeGate enables IPv4 forwarding and installs a small custom
firewall/NAT policy so the hotspot subnet can exit via
`network.egress_interface`.

### 2. Shadowsocks Gateway

This mode is for transparently proxying hotspot client traffic through a local
Shadowsocks client.

Traffic flow:

`client TCP -> iptables REDIRECT -> redsocks -> sslocal -> Shadowsocks server`

Here BlazeGate does not do ordinary routed forwarding for client TCP sessions.
Instead, it catches client TCP connections in `iptables`, redirects them to
`redsocks`, and `redsocks` forwards them to the local SOCKS endpoint exposed by
`sslocal`.

### 3. Shadowsocks Over DNS Tunnel

This is the mode that makes BlazeGate useful behind hostile or captive upstream
networks.

Traffic flow:

`client TCP -> iptables REDIRECT -> redsocks -> sslocal -> dnstt-client -> DNS tunnel -> remote endpoint`

When `[dnstt]` is enabled, BlazeGate points `sslocal` at the local
`dnstt-client` listener instead of a directly reachable Shadowsocks server.
`dnstt-client` then carries that Shadowsocks connection through DNS queries to
the remote DNSTT server.

This is especially handy when the host machine can still send DNS traffic even
though normal web access is blocked or forced through a captive portal.

**DNS Tunnel Setup**

BlazeGate can launch the local `dnstt-client`, but you still need a remote
DNSTT server and a reachable Shadowsocks server behind it. DNSTT-specific
details come from the upstream project:
https://www.bamsoftware.com/software/dnstt/

At a high level, the setup looks like this:

1. Configure DNS for the tunnel domain.
   Add records like these with your DNS provider or registrar:

   ```text
   A     tns.example.com   -> 203.0.113.2
   AAAA  tns.example.com   -> 2001:db8::2
   NS    t.example.com     -> tns.example.com
   ```

2. Prepare the remote server.
   Generate key pair:
   ```bash
   ./dnstt-server -gen-key -privkey-file server.key -pubkey-file server.pub
   ```

   Open UDP port `5300` and redirect incoming DNS traffic on UDP port `53` to
   the DNSTT listener:

   ```bash
   sudo iptables -I INPUT -p udp --dport 5300 -j ACCEPT
   sudo iptables -t nat -I PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 5300
   sudo ip6tables -I INPUT -p udp --dport 5300 -j ACCEPT
   sudo ip6tables -t nat -I PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 5300
   ```

3. Start `dnstt-server` on the remote host.

   ```bash
   ./dnstt-server -udp :5300 -privkey-file server.key t.example.com 127.0.0.1:1080
   ```

   In this example, `dnstt-server` forwards decrypted traffic to a local
   Shadowsocks server listening on `127.0.0.1:1080`.

4. Start the remote Shadowsocks server.

   ```bash
   cat > shadowsocks-server.json <<'EOF'
   {
     "server": "127.0.0.1",
     "server_port": 1080,
     "password": "some-random-string",
     "method": "chacha20-ietf-poly1305",
     "mode": "tcp_and_udp",
     "timeout": 300
   }
   EOF

   ./ssserver -c shadowsocks-server.json
   ```

5. Run BlazeGate on the hotspot machine.
   With `[shadowsocks]` and `[dnstt]` configured, BlazeGate starts `sslocal`
   and `dnstt-client` locally and sends hotspot client traffic through the DNS
   tunnel to the remote server you prepared above.

## DNS Behavior

BlazeGate can also force hotspot clients' DNS through the proxy path.

When `dns.enforce_redirect = true`, it installs an `iptables` redirect for UDP
port 53 to the `dnstc` helper inside `redsocks`. That causes client resolvers
to retry over TCP, and those TCP DNS sessions are then transparently redirected
through the same `redsocks -> sslocal -> optional dnstt-client` chain as other
proxied TCP traffic.

This gives BlazeGate a practical "route client DNS through the tunnel too"
behavior without asking each client device to use a special DNS setup.

Important limitation: the current implementation transparently proxies client
TCP and can coerce DNS through that TCP path, but it does not transparently
tunnel arbitrary non-DNS UDP traffic.

Because BlazeGate's transparent proxy path is TCP-centric, `shadowsocks.mode =
"tcp_only"` is usually the best low-risk setting. It avoids keeping an unused
UDP relay path alive while preserving TCP proxying and forced-DNS-over-TCP
behavior.

## Why This Exists

A common use case is:

1. A laptop can associate to a restrictive upstream network.
2. That upstream network is blocked by a captive portal or only allows limited
   traffic.
3. A DNS tunnel remains viable.
4. BlazeGate runs on the laptop and exposes its own hotspot.
5. A phone joins the BlazeGate hotspot instead of the captive portal network
   directly.
6. The phone's traffic is proxied through BlazeGate and can escape through the
   DNS tunnel.

In short, clients talk only to BlazeGate; BlazeGate handles the ugly tunneling
details on their behalf.

## External Tools And How BlazeGate Uses Them

BlazeGate depends on external networking programs rather than reimplementing
their jobs in Python.

- `hostapd`: creates and manages the Wi-Fi access point from the `[ap]`
  section. BlazeGate renders a temporary `hostapd.conf` and starts the daemon.
- `dnsmasq`: provides DHCP leases for hotspot clients. BlazeGate renders a
  temporary `dnsmasq.conf`, selects a runtime user/group, and keeps the process
  in the foreground so it can supervise it.
- `iptables`: installs isolated BlazeGate-owned chains for either plain NAT or
  proxy redirection. BlazeGate removes the rules and chains it created during
  orderly shutdown or startup rollback.
- `ip`: configures the hotspot interface address and link state.
- `redsocks`: accepts transparently redirected client TCP sessions and forwards
  them to the local SOCKS server. BlazeGate generates and syntax-checks the
  `redsocks` config before launching it.
- `sslocal`: runs the local Shadowsocks client. BlazeGate generates its JSON
  config from `[shadowsocks]`.
- `dnstt-client`: optional local DNSTT hop. When enabled, BlazeGate launches it
  and points `sslocal` at the local DNSTT listener instead of a normal remote
  Shadowsocks server.
- `nmcli`: optional helper used to tell NetworkManager to stop managing the AP
  interface while BlazeGate owns it.

The orchestration sequence during `start` is:

1. Validate the TOML config and confirm required binaries exist.
2. Prepare the runtime directory and write generated config files.
3. Optionally ask NetworkManager to release the AP interface.
4. Reconfigure the AP interface with the hotspot gateway address.
5. Start `dnsmasq`.
6. Start `hostapd`.
7. If proxy mode is enabled, start `sslocal`, then optional `dnstt-client`,
   then `redsocks`, and finally install proxy redirect rules.
8. Otherwise install ordinary NAT/forwarding rules.
9. Monitor child processes and clean up everything on exit.

The `stop` command verifies the recorded process identity and sends a shutdown
signal using a Linux pidfd. BlazeGate then stops its managed processes, removes
only its own firewall rules and AP address, and restores settings it changed.
If a crash leaves PID or state records behind, startup refuses to overwrite
those records. Verify that the recorded process is no longer running and
inspect any remaining firewall rules, interface settings, and state before
removing stale records and retrying.

## Commands

Main commands:

- `blazegate print-sample-config`
- `blazegate --config /path/to/blazegate.toml check`
- `blazegate --config /path/to/blazegate.toml start`
- `blazegate --config /path/to/blazegate.toml stop`
- `blazegate-console`

Runtime options are read from the TOML config file; the CLI only selects the
config path and command.

Important config sections:

- `[ap]`: hotspot identity and radio settings
- `[network]`: outbound interface used for plain NAT mode
- `[dhcp]`: client lease range
- `[dns]`: hotspot gateway DNS settings and DNS redirect behavior
- `[shadowsocks]`: local `sslocal` client settings
- `[dnstt]`: optional DNS tunnel settings layered under Shadowsocks
- `[paths]`: locations of external helper binaries
- `[runtime]`: state directory, NetworkManager handling, and supervision knobs

Useful proxy tuning fields:

- `shadowsocks.mode = "tcp_only"`: best fit for the current transparent proxy design
- `shadowsocks.no_delay = true`: can reduce latency for small TCP writes
- `shadowsocks.keep_alive = 15`: can help long-lived TCP sessions survive flaky uplinks
- `dnstt.utls = "Chrome_120"`: optional TLS fingerprint when using DoH or DoT

Mode selection is simple:

- if both `shadowsocks.enabled` and `dnstt.enabled` are `false`, BlazeGate runs
  as a plain NAT router
- if `shadowsocks.enabled` is `true` and `dnstt.enabled` is `false`, BlazeGate
  runs as a Shadowsocks-backed transparent proxy gateway
- if both are enabled, BlazeGate runs Shadowsocks over DNSTT

`dnstt.enabled` requires `shadowsocks.enabled`.

When DNSTT is enabled, `shadowsocks.server_host` and
`shadowsocks.server_port` are intentionally omitted because `sslocal` is
pointed at the local DNSTT listener instead.

## Web Console

This repository also includes a separate standalone Flask dashboard that can:

- edit the BlazeGate TOML configuration from the browser
- start and stop BlazeGate using the existing CLI under the hood
- run `blazegate check`
- show live runtime status, recent logs, interface traffic, known leases, and
  connected Wi-Fi stations

Install dependencies and run it with:

```bash
python3 -m pip install -e .
blazegate-console
```

Open `http://127.0.0.1:8080`. The console accepts loopback connections only.
Run it unprivileged for monitoring and settings; start and stop need either
root or an explicitly configured command prefix. A privileged console requires
`BLAZEGATE_DASHBOARD_PASSWORD` and prompts for HTTP Basic login as `admin`.
Keep the console on the local machine and do not expose it through a reverse proxy.

Useful environment variables:

- `BLAZEGATE_CONFIG_PATH=/path/to/blazegate.toml`
- `BLAZEGATE_DASHBOARD_HOST=127.0.0.1`
- `BLAZEGATE_DASHBOARD_PORT=8080`
- `BLAZEGATE_DASHBOARD_PASSWORD`: set a strong password before privileged use
- `BLAZEGATE_COMMAND_PREFIX='sudo -n'`: optional for an unprivileged console
  when a suitable sudo policy is already configured

`./dashboard.sh` uses the project `.venv`, runs the console as root, and defaults
to `http://127.0.0.1:5566`. Export the dashboard password before running it.
Configuration saves validate and replace the TOML atomically. They preserve
supported settings, but not TOML comments or formatting. An unreadable or
unrecognized file is not overwritten.

## Tests

```bash
python -B -m unittest discover -s tests -v
```

The test suite uses mocks for privileged gateway operations. Verify live
firewall, interface, and service behavior on a suitable Linux host before deployment.
