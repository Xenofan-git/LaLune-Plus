#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""SOCKS5 UDP over the existing LaLune TUN, with a host UDP FD broker.

The broker never contacts a destination. The relay never opens a UDP
destination socket except one explicitly bound to the existing VPN TUN.
"""
import argparse
import array
import ipaddress
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import time

BROKER = "/run/lalune-socks5-udp-broker.sock"
CONTROL = "/run/lalune-router/panel.sock"
TUN = "lalune0"
NETNS_COOKIE = 71  # Linux SO_NETNS_COOKIE
MAX_PACKET = 65507
MAX_TARGETS = 128

def exact(s, n):
    b = bytearray()
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            raise EOFError
        b.extend(x)
    return bytes(b)

def status_json(path):
    r = subprocess.run(["/usr/bin/curl", "--fail", "--silent", "--max-time", "2",
                        "--unix-socket", CONTROL, "http://localhost" + path],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3)
    if len(r.stdout) > 65536:
        raise ValueError("oversized backend response")
    return json.loads(r.stdout)

def active():
    d = status_json("/vpn/status")
    p = d.get("socks5Port")
    if d.get("connected") is not True or type(p) is not int or not 1 <= p <= 65535:
        raise ValueError("VPN unavailable")
    return p

def tun_state():
    p = active()
    c = status_json("/vpn/tunconf")
    address = str(ipaddress.IPv4Interface(c["ip"]).ip)
    dns = tuple(str(ipaddress.IPv4Address(v.strip())) for v in c["dns"].split(",") if v.strip())
    if not 1 <= len(dns) <= 4: raise ValueError("invalid VPN DNS list")
    idx = socket.if_nametoindex(TUN)
    if not idx:
        raise ValueError("TUN unavailable")
    return p, address, dns, idx

def bound_udp(iface, address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
        s.bind((address, 0))
        return s
    except BaseException:
        s.close()
        raise

def recv_fd(s):
    fds = array.array("i")
    data, anc, flags, _ = s.recvmsg(1, socket.CMSG_SPACE(fds.itemsize * 4),
                                   getattr(socket, "MSG_CMSG_CLOEXEC", 0))
    for level, typ, cmsg in anc:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            fds.frombytes(cmsg[:len(cmsg) - len(cmsg) % fds.itemsize])
    if data != b"F" or len(fds) != 1 or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
        for fd in fds:
            os.close(fd)
        raise ValueError("invalid fd handoff")
    return socket.socket(fileno=fds[0])

def send_fd(s, fd):
    if s.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]) != 1:
        raise OSError("fd handoff failed")

def endpoint(s):
    iface, addr, port, cidr = s.split(",")
    ip = ipaddress.IPv4Address(addr)
    net = ipaddress.IPv4Network(cidr)
    allowed = tuple(map(ipaddress.IPv4Network, ("127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10")))
    if ip not in net or not any(net.subnet_of(x) for x in allowed) or not 1024 <= int(port) <= 65535:
        raise ValueError("invalid private endpoint")
    if (iface == "lo") != ip.is_loopback or (iface == "tailscale0") != (ip in allowed[-1]):
        raise ValueError("interface/address mismatch")
    return iface, str(ip), int(port), net

def broker_request(conn, endpoints):
    # The filesystem socket is root-only; also verify Unix peer identity.
    if struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] != 0:
        raise ValueError("unauthorized broker peer")
    conn.settimeout(4)
    with recv_fd(conn) as control:
        if control.family != socket.AF_INET or control.type != socket.SOCK_STREAM:
            raise ValueError("not a TCP stream")
        local = control.getsockname()
        peer = control.getpeername()
        allowed = [(iface, address) for iface,address,port,network in endpoints
                   if local == (address,port) and ipaddress.IPv4Address(peer[0]) in network]
        if len(allowed) != 1:
            raise ValueError("unauthorized TCP endpoint")
        iface, addr = allowed[0]
        if control.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b"\0").decode() != iface:
            raise ValueError("wrong TCP interface")
        with bound_udp(iface,addr) as udp:
            if control.getsockopt(socket.SOL_SOCKET, NETNS_COOKIE, 8) != udp.getsockopt(socket.SOL_SOCKET, NETNS_COOKIE, 8):
                raise ValueError("TCP socket is not in the host network namespace")
            send_fd(conn, udp.fileno())

def host_udp(control, broker=BROKER):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(broker)
        send_fd(conn, control.fileno())
        return recv_fd(conn)

def address_bytes(s, atyp):
    if atyp == 1: return exact(s, 4)
    if atyp == 3:
        n = exact(s, 1)
        if not n[0]: raise ValueError("empty hostname")
        return n + exact(s, n[0])
    if atyp == 4: return exact(s, 16)
    raise ValueError("invalid address type")

def reply(s, code, name=("0.0.0.0",0)):
    s.sendall(b"\x05" + bytes([code]) + b"\x00\x01" + socket.inet_aton(name[0]) + struct.pack("!H",name[1]))

def read_request(s):
    v,n=exact(s,2)
    if v!=5 or not n: raise ValueError("bad SOCKS header")
    if 0 not in exact(s,n):
        s.sendall(b"\x05\xff")
        raise ValueError("no compatible method")
    s.sendall(b"\x05\x00")
    h=exact(s,4)
    if h[0]!=5 or h[2]!=0: raise ValueError("bad request")
    return h + address_bytes(s,h[3]) + exact(s,2)

def tcp_connect(client, req, port):
    with socket.create_connection(("127.0.0.1",port),timeout=5) as upstream:
        upstream.sendall(b"\x05\x01\x00")
        if exact(upstream,2)!=b"\x05\x00":
            reply(client,1); return
        upstream.sendall(req)
        h=exact(upstream,4)
        client.sendall(h+address_bytes(upstream,h[3])+exact(upstream,2))
        if h[1]!=0: return
        ends={client:upstream,upstream:client}
        check_at=time.monotonic()+2
        while ends:
            if time.monotonic()>=check_at:
                if active()!=port: return
                check_at=time.monotonic()+2
            ready,_,_=select.select(list(ends),[],[],max(0,check_at-time.monotonic()))
            for src in ready:
                data=src.recv(65536)
                dst=ends[src]
                if not data:
                    # Preserve TCP half-close.
                    del ends[src]
                    dst.shutdown(socket.SHUT_WR)
                else:
                    dst.sendall(data)

def parse_udp(data):
    if len(data)<7 or data[:3]!=b"\0\0\0":
        raise ValueError("bad or fragmented UDP packet")
    atyp=data[3]
    if atyp==1:
        if len(data)<10: raise ValueError("short IPv4 UDP request")
        host=socket.inet_ntoa(data[4:8]); off=8; domain=False
    elif atyp==3:
        n=data[4]
        if not n or len(data)<7+n: raise ValueError("short hostname UDP request")
        host=data[5:5+n].decode("ascii"); off=5+n; domain=True
    else:
        raise ValueError("unsupported UDP address type")
    port=struct.unpack("!H",data[off:off+2])[0]
    if not port: raise ValueError("bad destination port")
    return host,port,data[off+2:],domain

def dns_query_one(dns, source, host):
    # Only the VPN-provided resolver, with the same explicit TUN binding.
    ident=secrets.token_bytes(2)
    labels=host.rstrip(".").encode("idna").split(b".")
    if not labels or any(not 1<=len(x)<=63 for x in labels) or sum(map(len,labels))+len(labels)>254:
        raise ValueError("invalid UDP destination hostname")
    query=ident+b"\x01\0\0\x01\0\0\0\0\0\0"+b"".join(bytes([len(x)])+x for x in labels)+b"\0\0\x01\0\x01"
    with bound_udp(TUN,source) as s:
        s.settimeout(2)
        s.connect((dns,53))
        s.send(query)
        data=s.recv(4096)
    if len(data)<12 or data[:2]!=ident or not (data[2]&0x80) or data[3]&0x0f or data[2]&0x02:
        raise ValueError("invalid VPN DNS response")
    def skip_name(pos):
        while pos<len(data):
            n=data[pos];pos+=1
            if n==0:return pos
            if n&0xc0==0xc0:
                if pos>=len(data):break
                return pos+1
            if n>63 or pos+n>len(data):break
            pos+=n
        raise ValueError("invalid DNS name")
    qd,an=struct.unpack("!HH",data[4:8]); pos=12
    if qd!=1 or an>128:raise ValueError("unexpected DNS counts")
    pos=skip_name(pos)+4
    for _ in range(an):
        pos=skip_name(pos)
        if pos+10>len(data):break
        typ,cls,ttl,n=struct.unpack("!HHIH",data[pos:pos+10]);pos+=10
        if pos+n>len(data):break
        if typ==1 and cls==1 and n==4:return socket.inet_ntoa(data[pos:pos+4])
        pos+=n
    raise ValueError("no IPv4 DNS result")

def dns_query(dns, source, host):
    for address in dns:
        try: return dns_query_one(address, source, host)
        except (ValueError, OSError): continue
    raise ValueError("no response from VPN DNS")

def udp_associate(client, req, state, broker=BROKER, resolve=dns_query, sock_factory=bound_udp, current=tun_state):
    if req[3]!=1:
        reply(client,8);return
    peer=client.getpeername()[0]
    requested=socket.inet_ntoa(req[4:8]); requested_port=struct.unpack("!H",req[8:10])[0]
    if requested not in ("0.0.0.0",peer):
        reply(client,2);return
    try:
        incoming=host_udp(client,broker)
        try:
            outgoing=sock_factory(TUN,state[1])
        except BaseException:
            incoming.close();raise
    except (OSError,ValueError,EOFError) as e:
        print("UDP socket setup failed:",type(e).__name__,getattr(e,"errno",None),file=sys.stderr)
        reply(client,1);return
    with incoming,outgoing:
        reply(client,0,incoming.getsockname())
        pinned=None
        targets={}
        resolved={}
        check_at=time.monotonic()+2
        while True:
            if time.monotonic()>=check_at:
                if current()!=state:return
                check_at=time.monotonic()+2
            ready,_,_=select.select([client,incoming,outgoing],[],[],max(0,check_at-time.monotonic()))
            if client in ready:
                # Any data is invalid after UDP ASSOCIATE, and closing TCP ends the association.
                client.recv(1);return
            if incoming in ready:
                data,from_addr=incoming.recvfrom(65535)
                if from_addr[0]!=peer or (requested_port and from_addr[1]!=requested_port) or (pinned and from_addr!=pinned):
                    continue
                try:
                    host,port,payload,domain=parse_udp(data)
                    now=time.monotonic()
                    if domain:
                        value=resolved.get(host)
                        if not value or value[1]<now:
                            if len(resolved)>=MAX_TARGETS:resolved.clear()
                            value=(resolve(state[2],state[1],host),now+30)
                            resolved[host]=value
                        host=value[0]
                    # Never relay to private, host-local, broadcast or multicast destinations.
                    ip=ipaddress.IPv4Address(host)
                    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:continue
                    targets={k:v for k,v in targets.items() if v>now}
                    dest=(host,port)
                    if len(targets)>=MAX_TARGETS and dest not in targets:continue
                    pinned=from_addr
                    targets[dest]=now+60
                    outgoing.sendto(payload,dest)
                except (ValueError,OSError,UnicodeError):
                    continue
            if outgoing in ready:
                data,source=outgoing.recvfrom(65535)
                if pinned and len(data)<=MAX_PACKET-10 and targets.get(source,0)>time.monotonic():
                    incoming.sendto(b"\0\0\0\x01"+socket.inet_aton(source[0])+struct.pack("!H",source[1])+data,pinned)

def relay_request(client, endpoint_value):
    iface,addr,port,network=endpoint(endpoint_value)
    client.settimeout(5)
    if client.getsockname()!=(addr,port) or ipaddress.IPv4Address(client.getpeername()[0]) not in network:return
    req=read_request(client)
    if req[1]==1:
        try:p=active()
        except (ValueError,OSError,subprocess.SubprocessError):reply(client,1);return
        tcp_connect(client,req,p)
    elif req[1]==3:
        try:state=tun_state()
        except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
            print("VPN UDP state unavailable:",type(e).__name__,getattr(e,"errno",None),file=sys.stderr)
            reply(client,1);return
        udp_associate(client,req,state)
    else:reply(client,7)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=("broker","relay"))
    p.add_argument("endpoint",nargs="+")
    a=p.parse_args()
    try:
        with socket.socket(fileno=os.dup(0)) as incoming:
            if a.mode=="broker":broker_request(incoming,[endpoint(x) for x in a.endpoint])
            elif len(a.endpoint)==1:relay_request(incoming,a.endpoint[0])
            else:raise ValueError("one relay endpoint required")
    except (ValueError,EOFError,OSError,KeyError,subprocess.SubprocessError) as e:
        # Only fixed type/errno; no destinations or payloads.
        if a.mode=="broker": print("UDP broker refusal:",type(e).__name__,getattr(e,"errno",None),file=sys.stderr)
        return

if __name__=="__main__":main()
