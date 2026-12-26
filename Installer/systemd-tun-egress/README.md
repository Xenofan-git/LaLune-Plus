# LaLune TUN — дополнительный прямой выход (Linux systemd)

Опциональный модуль для существующей изолированной службы `lalune-router.service`.
Даёт M-UI отдельный IPv4-интерфейс `lalune-tun0` для передачи трафика к активному VPN
через `lalune0` без промежуточного SOCKS5. По умолчанию не включён.
При потере VPN выход блокируется, существующие подключения, конфигурация,
службы и маршруты хоста не изменяются. Перед использованием проверьте
его на реальном VPN.

## Optional direct TUN egress (English)

This extension is independent of the existing SOCKS5 installer and is not
enabled by default. It requires the isolated `lalune-router.service` and a
Linux host with iproute2, nftables, systemd and Python 3.

- The host-side interface `lalune-tun0` is a private veth to LaLune's network
  namespace; the actual VPN tunnel remains `lalune0`. No SOCKS5 connection
  is made by this outbound.
- The isolated transit subnet is 10.254.231.0/30, host mark/table 20551,
  namespace route table 20552, rule priorities 100/101. Reserved object
  conflicts stop setup rather than changing another service.
- The host mark is blocked from any other interface. Inside the namespace,
  only traffic from the private peer may go to the VPN interface; return
  traffic is stateful. The namespace route is opened only if the control
  endpoint confirms the VPN is connected and the TUN address matches.
  Missing tunnel, route, backend or interface means failure, not WAN bypass.
- IPv4 only; veth MTU 1040 accommodates RoVS. The RoVS worker count is not
  modified. Host DNS settings, existing SOCKS5 and other services are untouched.
- Explicit disable leaves the host mark fence in place; the M-UI outbound
  remains fail-closed while its bound interface is absent. No default route,
  host IP forwarding or public listener is changed.

## Install and configure (only after bench tests and on an authorized host)
```sh
sudo ./install.sh --install
./install.sh --status
```
In M-UI select the LaLune-TUN outbound type if supported, otherwise import
`mihomo-outbound.yaml` or create a Direct node with interface `lalune-tun0`,
routing mark 20551 and IPv4. Add it to an existing fallback group with
FOREIGN as a backup and independent HTTPS health checks. Keep management
routes on an independent, previously verified path during testing.

Use IP/DNS rules consistent with your existing VPN policy. Binding an outbound
does not independently change the host-wide DNS resolver: use a DNS policy
that routes DNS via the intended VPN outbound if required. Verify real DNS,
TCP, UDP, failure and recovery before use. This optional mode must not be
used to replace the working SOCKS5 path until validated on the actual VPN.
```sh
sudo ./install.sh --disable
```

## Tests
The native fixture uses actual Mihomo and isolated namespace/veth endpoints
with a simulated VPN and WAN; no external traffic. It tests TCP/UDP, 128
offered requests, fail-closed on VPN or route loss, group failover and
failback, helper stop and reattachment. A real backend and production
installation are separate acceptance gates.
```sh
sudo env TEST_MIHOMO=/path/to/mihomo unshare -n -- python3 tests/native_egress.py
```
