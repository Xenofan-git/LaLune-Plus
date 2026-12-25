#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Install a stable, private SOCKS5 front end for an existing isolated LaLune router backend."""
import argparse
import fcntl
import ipaddress
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile

PREFIX = 'lalune-share-socks5-'
MARKER = '# Managed by LaLune systemd-socks5 extension v1\n'
UNIT_DIR = pathlib.Path('/etc/systemd/system')
LIB = pathlib.Path('/usr/local/libexec/lalune-share-socks5')
SNIPPET = pathlib.Path('/etc/lalune-share-socks5/panel.inc')
CONTROL = pathlib.Path('/run/lalune-router/panel.sock')
BACKEND = 'lalune-router.service'
PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')))


def endpoint(value):
    # Explicit trusted source range, not a wildcard; interface is used with SO_BINDTODEVICE.
    match = re.fullmatch(r'([a-zA-Z0-9][a-zA-Z0-9_.-]{0,14})=([^,]+),([^,]+)', value)
    if not match:
        raise ValueError('expected INTERFACE=IPv4,TRUSTED_CIDR')
    iface, address, network = match.groups()
    address, network = ipaddress.IPv4Address(address), ipaddress.IPv4Network(network)
    if iface == 'lo':
        if address != ipaddress.IPv4Address('127.0.0.1') or network != ipaddress.IPv4Network('127.0.0.0/8'):
            raise ValueError('loopback endpoint must be 127.0.0.1,127.0.0.0/8')
    elif not any(network.subnet_of(private) and address in private for private in PRIVATE):
        raise ValueError('only RFC1918 and tailnet IPv4 endpoints and sources are supported')
    if address.is_unspecified or address.is_multicast or address not in network:
        raise ValueError('endpoint must be included in the trusted source range')
    if iface == 'tailscale0' and not network.subnet_of(ipaddress.IPv4Network('100.64.0.0/10')):
        raise ValueError('tailscale0 requires a tailnet range')
    if iface != 'tailscale0' and address in ipaddress.IPv4Network('100.64.0.0/10'):
        raise ValueError('tailnet range requires tailscale0')
    return iface, str(address), str(network)


def render(endpoints, port, udp=False, multiplex=False):
    if not 1024 <= port <= 65535:
        raise ValueError('port must be 1024–65535')
    if len({it[0] for it in endpoints}) != len(endpoints) or len({it[1] for it in endpoints}) != len(endpoints):
        raise ValueError('duplicate interface or address')
    result = {}
    labels = []
    broker = PREFIX + "udp-broker"
    def binding(iface, address, network):
        return f"{iface},{address},{port},{network}"
    if udp:
        arguments = " ".join(binding(*x) for x in endpoints)
        result[broker + ".socket"] = MARKER + f"""[Unit]
Description=LaLune private UDP FD broker
[Socket]
ListenStream=/run/lalune-socks5-udp-broker.sock
SocketMode=0600
Accept=yes
MaxConnections=64
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
        result[broker + "@.service"] = MARKER + f"""[Service]
Type=exec
ExecStart=/usr/bin/python3 {LIB}/udp_bridge.py broker {arguments}
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictSUIDSGID=yes
"""
    for i, (iface, address, network) in enumerate(endpoints):
        name = f'{PREFIX}{i}'
        # A local gateway aggregates every client at 127.0.0.1. Allow it to
        # use the existing bounded socket capacity; other peers retain 16.
        source_limit = 64 if (iface, address, network) == ('lo', '127.0.0.1', '127.0.0.0/8') else 16
        result[name + '.socket'] = MARKER + f'''[Unit]
Description=LaLune private SOCKS5 ({iface})
[Socket]
ListenStream={address}:{port}
BindToDevice={iface}
FreeBind=yes
Accept=yes
MaxConnections=64
MaxConnectionsPerSource={source_limit}
IPAddressDeny=any
IPAddressAllow={network}
[Install]
WantedBy=sockets.target
'''
        extra = f"Requires={broker}.socket\nAfter={broker}.socket\n" if udp else ""
        command = f"{LIB}/udp_bridge.py relay {binding(iface,address,network)}" if udp else f"{LIB}/relay.py {network}"
        result[name + '@.service'] = MARKER + f'''[Unit]
Description=LaLune namespace SOCKS5 relay
After={BACKEND}
BindsTo={BACKEND}
JoinsNamespaceOf={BACKEND}
{extra}[Service]
Type=exec
PrivateNetwork=yes
ExecStart=/usr/bin/python3 {command}
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictSUIDSGID=yes
'''
        labels.append(f'<li>{iface}: <code>{address}:{port}</code></li>')
    if multiplex:
        if not 1 <= len(endpoints) <= 16:
            raise ValueError("multiplex supports one to sixteen endpoints")
        service=PREFIX+"multiplex.service"
        arguments=" ".join(binding(*x) for x in endpoints)
        socket_names=[f"{PREFIX}{i}.socket" for i in range(len(endpoints))]
        for i,name in enumerate(socket_names):
            content=result[name].replace("Accept=yes\nMaxConnections=64\nMaxConnectionsPerSource="+("64" if endpoints[i][0]=="lo" else "16")+"\n",
                                        f"Accept=no\nService={service}\nBacklog=128\n")
            result[name]=content
            del result[f"{PREFIX}{i}@.service"]
        deps=" ".join(socket_names+([broker+".socket"] if udp else []))
        extra=" --udp" if udp else ""
        result[service]=MARKER+f"""[Unit]
Description=LaLune multiplex SOCKS5 relay
Requires={deps}
After={BACKEND} {deps}
BindsTo={BACKEND}
JoinsNamespaceOf={BACKEND}
[Service]
Type=exec
PrivateNetwork=yes
ExecStart=/usr/bin/python3 {LIB}/multiplex.py{extra} {arguments}
Restart=on-failure
RestartSec=2
LimitNOFILE=8192
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictSUIDSGID=yes
"""
        if udp:
            result[broker+".socket"]=result[broker+".socket"].replace("Accept=yes\nMaxConnections=64\n","Accept=no\nBacklog=64\n")
            del result[broker+"@.service"]
            result[broker+".service"]=MARKER+f"""[Service]
Type=exec
ExecStart=/usr/bin/python3 {LIB}/multiplex.py --broker {arguments}
Restart=on-failure
RestartSec=2
LimitNOFILE=512
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET
RestrictSUIDSGID=yes
"""
    # Only existing stylesheet classes; no inline script/style, no weakening CSP.
    html = ('<section aria-label="Входящий SOCKS5"><div class="section-header">'
            '<h3>Входящий SOCKS5</h3>' + f'<span class="tag">{port}</span></div>'
            '<p class="muted">Только при подключённом VPN и включённом SOCKS5. '
            'Без пароля, исключительно в разрешённых сетях. ' + ('TCP CONNECT, UDP IPv4.</p><ul>' if udp else 'TCP CONNECT.</p><ul>') + ''.join(labels) + '</ul></section>')
    marker = '<p id="vpn-message" class="message" role="status"></p>'
    result['panel.inc'] = (MARKER + 'proxy_set_header Accept-Encoding "";\nsub_filter_once on;\n'
                           f"sub_filter '{marker}' '{marker}{html}';\n")
    return result


def run(*args, capture=False):
    return subprocess.run(args, check=True, text=True, capture_output=capture).stdout if capture else subprocess.run(args, check=True)


def preflight(endpoints, port, udp=False):
    if os.geteuid() != 0:
        raise RuntimeError('run as root')
    for exe in ('/usr/bin/python3', '/usr/bin/socat', '/usr/bin/curl', '/usr/bin/systemctl', '/usr/sbin/ip', '/usr/bin/ss'):
        if not os.path.isfile(exe):
            raise RuntimeError(f'missing dependency: {exe}')
    status = run('systemctl', 'show', BACKEND, '-p', 'PrivateNetwork', '-p', 'MainPID', '--value', capture=True).splitlines()
    if 'yes' not in status:
        raise RuntimeError('isolated lalune-router.service with PrivateNetwork=yes is required')
    pid = next((int(v) for v in status if v.isdigit() and int(v) > 0), 0)
    if not pid or os.readlink(f'/proc/{pid}/ns/net') == os.readlink('/proc/self/ns/net'):
        raise RuntimeError('backend network namespace is not active and separate')
    parent = CONTROL.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise RuntimeError('control socket directory is not trusted')
    st = CONTROL.lstat()
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o007:
        raise RuntimeError('control socket must be root-owned and not world-accessible')
    if udp and (pathlib.Path("/run/lalune-socks5-udp-broker.sock").exists() or pathlib.Path("/run/lalune-socks5-udp-broker.sock").is_symlink()):
        raise RuntimeError("UDP broker path already in use")
    for iface, address, _ in endpoints:
        info = json.loads(run('ip', '-j', '-4', 'addr', 'show', 'dev', iface, capture=True))
        if not any(a.get('local') == address for i in info for a in i.get('addr_info', [])):
            raise RuntimeError(f'{address} is not assigned to {iface}')
    if run('ss', '-H', '-ltn', f'sport = :{port}', capture=True).strip():
        raise RuntimeError('port already in use; no existing listener was modified')


def install(endpoints, port, files, udp=False, multiplex=False):
    if os.geteuid() != 0:
        raise RuntimeError('run as root')
    fd = os.open('/run/lock/lalune-share-socks5.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError('unsafe lock file')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install_locked(endpoints, port, files, udp, multiplex)
    finally:
        os.close(fd)


def install_locked(endpoints, port, files, udp=False, multiplex=False):
    preflight(endpoints, port, udp)
    targets = {UNIT_DIR / k: v for k, v in files.items() if k != 'panel.inc'}
    targets[SNIPPET] = files['panel.inc']
    targets[LIB / 'relay.py'] = pathlib.Path(__file__).with_name('relay.py').read_text()
    if multiplex:
        targets[LIB / 'multiplex.py'] = pathlib.Path(__file__).with_name('multiplex.py').read_text()
    if udp or multiplex:
        targets[LIB / 'udp_bridge.py'] = pathlib.Path(__file__).with_name('udp_bridge.py').read_text()
    # Refuse to overwrite any existing setup, including prior unmanaged T6 units.
    if any(p.exists() or p.is_symlink() for p in targets):
        raise RuntimeError('existing files found; refusing overwrite (remove only the previous extension explicitly)')
    sockets = [p.name for p in targets if p.suffix == '.socket']
    installed = []
    try:
        for path, content in targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            info = path.parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError(f'untrusted installation directory: {path.parent}')
            with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as f:
                tmp = pathlib.Path(f.name)
                f.write(content)
                os.fchmod(f.fileno(), 0o644)
            try:
                os.link(tmp, path)  # exclusive, cannot overwrite
                installed.append(path)
            finally:
                tmp.unlink()
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', '--now', *sockets)
        for unit in sockets:
            run('systemctl', 'is-active', '--quiet', unit)
    except BaseException:
        if installed:
            owned_sockets = [p.name for p in installed if p.suffix == '.socket']
            if owned_sockets:
                subprocess.run(['systemctl', 'disable', '--now', *owned_sockets], check=False)
            for path in installed:
                path.unlink(missing_ok=True)
            subprocess.run(['systemctl', 'daemon-reload'], check=False)
        raise
    print('SOCKS5 listeners installed; verify VPN and real traffic before use.')
    print(f'Panel snippet: {SNIPPET} (include in authenticated LaLune Nginx panel location).')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--endpoint', action='append', default=[], metavar='IFACE=IP,CIDR')
    p.add_argument('--port', type=int, default=1085)
    p.add_argument('--udp', action='store_true', help='enable tunneled IPv4 UDP ASSOCIATE (requires Linux FD transfer and SO_BINDTODEVICE)')
    p.add_argument('--multiplex', action='store_true', help='experimental shared relay process (TCP/UDP), clean installation only')
    p.add_argument('--render', type=pathlib.Path, help='generate files only; no system changes')
    args = p.parse_args()
    try:
        endpoints = [endpoint(v) for v in (args.endpoint or ['lo=127.0.0.1,127.0.0.0/8'])]
        files = render(endpoints, args.port, args.udp, args.multiplex)
        if args.render:
            args.render.mkdir(parents=True, exist_ok=False)
            for name, content in files.items():
                (args.render / name).write_text(content)
            shutil.copyfile(pathlib.Path(__file__).with_name('relay.py'), args.render / 'relay.py')
            if args.multiplex:
                shutil.copyfile(pathlib.Path(__file__).with_name('multiplex.py'), args.render / 'multiplex.py')
            if args.udp or args.multiplex:
                shutil.copyfile(pathlib.Path(__file__).with_name('udp_bridge.py'), args.render / 'udp_bridge.py')
        else:
            install(endpoints, args.port, files, args.udp, args.multiplex)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        p.exit(1, f'ERROR: {e}\n')


if __name__ == '__main__':
    main()
