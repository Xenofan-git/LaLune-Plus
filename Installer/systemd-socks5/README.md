# Stable incoming SOCKS5 · LaLune router / Linux systemd

This add-on is for the isolated LaLune router backend, as used on Debian ARM64. It does **not** install a VPN core or implement a second proxy protocol. It publishes the existing TCP CONNECT SOCKS5 service (with optional IPv4 UDP ASSOCIATE) on a predictable port (1085 by default), even when the internal listener changes on reconnect. The backend still controls routes and the VPN. In UDP mode all destination sockets are bound to the existing VPN TUN, not the physical uplink.

## Requirements

- A working Linux systemd installation of `lalune-router.service` with `PrivateNetwork=yes` and a separate network namespace. The backend's Unix control socket must be `/run/lalune-router/panel.sock`, root-owned and not world-accessible. Its `/vpn/status` must return `connected` and `socks5Port` (upstream version 1.1.6 tested).
- `python3`, `curl`, `socat`, `iproute2`. Enable the existing **Share VPN / SOCKS5** setting in the LaLune panel. This is not a clean Linux/OpenWRT installer for the underlying router backend; that must already be installed and configured.
- Private, trusted IPv4 networks only. No password is used, so do not enable a WAN port forward or attach an untrusted guest network. Restrict tailnet ACLs separately; a permitted tailnet subnet is not a substitute for an ACL. TCP is the default. Use the optional UDP mode below for IPv4 UDP ASSOCIATE.

## UDP ASSOCIATE (optional)

On Linux with FD passing, SO_BINDTODEVICE and SO_NETNS_COOKIE support, use:

```sh
sudo python3 Installer/systemd-socks5/install.py --udp
```

Add the same explicit private endpoint arguments for LAN/tailnet access. This is still the existing VPN core and TUN (`lalune0`); the root-only Unix FD broker merely creates an interface-bound receive socket in the host namespace. The per-connection relay in the isolated backend namespace sends UDP through the TUN and resolves domain destinations using the VPN-provided DNS servers. The association ends when TCP closes; sources and ports are pinned, replies must match contacted targets, and fragmented SOCKS5/IPv6/private UDP destinations are refused. No direct fallback is installed. UDP naturally may lose packets; QUIC, large datagrams, reconnect and Wi-Fi client operation have not been independently accepted. Do not expose ephemeral UDP relay ports to the public Internet.

For a previous installation use a reviewed upgrade with backed-up unit files; this installer still refuses to overwrite an existing deployment. In UDP mode removal also requires stopping/disabling the generated broker socket, stopping its per-connection services, and removing its units and `udp_bridge.py`. Do not remove the backend.

## Install

From the root of the fork checkout, install locally (loopback only by default):

```sh
sudo apt-get install -y --no-install-recommends python3 curl socat iproute2
sudo python3 Installer/systemd-socks5/install.py
```

To additionally expose the stable port to explicitly trusted clients, use your **own** interface, current IP address and source CIDR. Example addresses are illustrative:

```sh
sudo python3 Installer/systemd-socks5/install.py \
  --endpoint lo=127.0.0.1,127.0.0.0/8 \
  --endpoint eth0=192.168.50.10,192.168.50.0/24 \
  --endpoint tailscale0=100.80.50.10,100.64.0.0/10
```

The TCP socket has a bounded total of 64 concurrent connections. The private loopback endpoint can use all 64 from 127.0.0.1, since a local gateway such as Mihomo aggregates its clients into that one source IP. LAN and tailnet endpoints keep the 16-per-source limit. This does not change source-network access restrictions or UDP broker behavior.

Reserve the LAN address in DHCP. `--port` selects a different nonprivileged port. The installer refuses a busy port, absent or unisolated backend, untrusted control socket, public/broad source ranges, and existing managed files. It does not modify routes, DNS, firewall, the original backend or unrelated listeners. Socket activation binds each address and interface separately; the relay independently checks the accepted source address. New sessions are closed while the backend reports disconnected, and active relays stop when the reported internal port changes or becomes unavailable (periodic check, not an instantaneous kernel kill switch). Maintain the backend's own network isolation; this add-on does not certify its routing/kill-switch behavior.

`--render /path/to/nonexistent-directory` generates the systemd units and panel snippet without changing the system. The installation stages files exclusively and cleans up its own newly created units/files on a reported installation failure.

### Panel

The installer generates `/etc/lalune-share-socks5/panel.inc`. In an **existing authenticated dedicated LaLune Nginx reverse proxy**, include this snippet inside the existing `/panel` location proxying to the control socket. It inserts the list of configured SOCKS5 addresses beneath the connection controls using the existing panel's classes and no inline scripts/styles. Do not duplicate existing `proxy_set_header Accept-Encoding`/`sub_filter` directives; replace only the old SOCKS5 decoration if there is one. Validate the dedicated Nginx configuration before reload. Do not remove authentication, origin checks, or CSP; no public management port is needed. Open the panel through its existing authenticated access mechanism. This integration is manual until the underlying systemd router install has its own managed panel configuration.

### Test and remove

```sh
curl --proxy socks5h://127.0.0.1:1085 --max-time 15 https://api.ipify.org
systemctl list-units 'lalune-share-socks5-*.socket'
```

Compare the result with your intended VPN egress, not the host IP. Test from another authorized LAN/tailnet client. The service being active is not proof of traffic. To remove an installation, first stop/disable **only** the generated `lalune-share-socks5-N.socket` units, then stop their `lalune-share-socks5-N@*.service` instances. Remove only the generated unit files and `/usr/local/libexec/lalune-share-socks5/relay.py` and `/etc/lalune-share-socks5/panel.inc`; if the include was installed, remove that include first and validate/reload the dedicated proxy. `systemctl daemon-reload` completes removal. Do not remove the backend, its data, or any unrelated service.

## Приёмка

На Debian 13 ARM64 испытана реальная установка дополнения на временный loopback-порт, проверка HTTP через SOCKS5, отказ при повторной установке на занятый порт и удаление тестового дополнения. Рабочий backend и его прежний прокси не перезапускались. Обычная установка на чистое устройство, AMD64, перезагрузка хоста, реальный обрыв туннеля и внешняя проверка отказа неавторизованным клиентам пока не подтверждены. Unit-тесты: `python3 -m unittest discover -s Installer/systemd-socks5/tests -v`.


### UDP acceptance · 2026-12-22

Real Debian ARM64 isolated backend on the existing TUN: IPv4 UDP DNS, domain destination, source-port pinning, association close and TCP CONNECT passed at a temporary loopback entry and subsequently port 1085. One initial production domain query timed out, so the change was automatically rolled back; the unchanged code then passed the full repeat. Actual isolated Mihomo SOCKS5 client with UDP enabled: 5/5 DNS replies; TCP HTTPS verified. Tailnet client: 3/3 replies; LAN client: 2/3 (one timeout). No claim of loss-free UDP. Existing backend and other application processes were not restarted. The optional portable installer has render/unit coverage; a clean-system UDP installation and reboot have not yet been accepted. No full release was created.


### Experimental multiplex relay (clean install / test only)

The optional `--multiplex` flag renders a different socket-activation design:
all explicitly scoped listeners share one long-lived Python process. TCP and UDP
sessions use asynchronous I/O; limited reusable helper threads perform Unix
control queries, UDP descriptor handoff and VPN-only DNS. UDP descriptor brokering
runs in one separate, host-network process, preserving the existing privileged
boundary. The backend control status is fetched once per polling cycle for all
sessions, not via a new curl process per session every two seconds.

The multiplex loopback listener allows 128 simultaneous SOCKS5 control connections.
External listeners retain 64 total and 16 per trusted source. Capacity is enforced in the
relay, independent of the socket unit's IP filters. There is no direct WAN
fallback. TLS/authentication, router profile management, bind addresses and
existing private endpoint restrictions are unchanged.

UDP associations that are idle are automatically closed and release their
capacity slot and sockets. A DNS-only association expires after 15 seconds
without a successfully forwarded datagram, an unused association after 30
seconds, and any association that has carried non-DNS traffic after 180
seconds of inactivity. Valid traffic in either direction refreshes the
deadline; malformed packets and unrelated replies do not. TCP flows and
VPN-loss handling are unchanged. A SOCKS client can establish a fresh
association when it next needs to transmit.

Use the render-only mode to inspect candidate units without touching a live router:

```sh
python3 install.py --udp --multiplex --render /tmp/lalune-multiplex-preview
```

The existing installer intentionally refuses to overwrite installed listeners.
Do not replace an existing installation via this command. A migration and
rollback procedure plus isolated network-namespace UDP and restart tests are
required before production use.

### SOCKS5 on/off in the Linux panel

The independent SOCKS5 switch defaults OFF if no explicit preference exists (including upgrades), and is persisted in the backend app directory. An existing saved ON/OFF preference is preserved. / По умолчанию SOCKS5 выключен, сохранённое состояние сохраняется при обновлении. It does not change profile settings, restart the VPN or affect native TUN egress. Turning it off closes the backend SOCKS listener and its accepted sessions. The stable systemd ingress socket remains bound, but its relay refuses new sessions and terminates existing ones on the next status polling cycle because the backend reports zero active SOCKS port. Turning it back on restores the listener when the active profile has Share VPN enabled, without reconnecting the VPN. A previously disabled Share VPN setting is never silently enabled by upgrading or using this switch. An enabled switch with no active listener is shown as waiting.

The panel switch is a proxy-access gate, not a systemd port-management interface. If the stable port must be physically unbound, separately stop/disable only the installed SOCKS socket units. Do not stop the TUN or backend.
