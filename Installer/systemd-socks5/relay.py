#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Forward one systemd-accepted connection to the active LaLune SOCKS5.
Uses only the backend's local Unix control socket and namespace loopback.
"""
import argparse
import ipaddress
import json
import socket
import subprocess
import sys

CONTROL = '/run/lalune-router/panel.sock'


def active_port(control=CONTROL):
    try:
        data = subprocess.run(['/usr/bin/curl', '--fail', '--silent', '--max-time', '3',
                               '--unix-socket', control, 'http://localhost/vpn/status'],
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=4).stdout
        if len(data) > 65536:
            return None
        state = json.loads(data)
        port = state.get('socks5Port')
        if state.get('connected') is True and type(port) is int and 1 <= port <= 65535:
            return port
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        pass
    return None


def peer_allowed(peer, network):
    try:
        return ipaddress.IPv4Address(peer) in ipaddress.IPv4Network(network)
    except ValueError:
        return False


def serve(network):
    # Independent check, even on hosts where systemd's cgroup IP filter is unavailable.
    with socket.fromfd(0, socket.AF_INET, socket.SOCK_STREAM) as accepted:
        if not peer_allowed(accepted.getpeername()[0], network):
            return 0
    port = active_port()
    if port is None:
        return 0  # no VPN / SOCKS, no fallback
    child = subprocess.Popen(['/usr/bin/socat', 'STDIO',
                              f'TCP4:127.0.0.1:{port},connect-timeout=5'],
                             stderr=subprocess.DEVNULL)
    try:
        while True:
            try:
                child.wait(timeout=2)
                return 0
            except subprocess.TimeoutExpired:
                if active_port() != port:
                    return 0
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('network')
    args = parser.parse_args()
    try:
        sys.exit(serve(args.network))
    except (OSError, ValueError):
        sys.exit('LaLune SOCKS5 relay unavailable')
