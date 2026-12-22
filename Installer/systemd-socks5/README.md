# Stable incoming SOCKS5 · LaLune router / Linux systemd

This add-on is for the isolated LaLune router backend, as used on Debian ARM64. It does **not** install a VPN core or implement a second proxy protocol. It publishes the existing TCP CONNECT SOCKS5 service on a predictable port (1085 by default), even when the internal listener changes on reconnect. The backend still controls routes and the VPN. The relay never opens a direct destination connection itself.

## Requirements

- A working Linux systemd installation of `lalune-router.service` with `PrivateNetwork=yes` and a separate network namespace. The backend's Unix control socket must be `/run/lalune-router/panel.sock`, root-owned and not world-accessible. Its `/vpn/status` must return `connected` and `socks5Port` (upstream version 1.1.6 tested).
- `python3`, `curl`, `socat`, `iproute2`. Enable the existing **Share VPN / SOCKS5** setting in the LaLune panel. This is not a clean Linux/OpenWRT installer for the underlying router backend; that must already be installed and configured.
- Private, trusted IPv4 networks only. No password is used, so do not enable a WAN port forward or attach an untrusted guest network. Restrict tailnet ACLs separately; a permitted tailnet subnet is not a substitute for an ACL. This add-on supports TCP CONNECT, not UDP ASSOCIATE.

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
