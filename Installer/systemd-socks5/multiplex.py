#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded, socket-activated SOCKS5 relay; no child process per TCP client."""
import argparse
import asyncio
import collections
import contextlib
import concurrent.futures
import http.client
import ipaddress
import json
import os
import socket
import struct
import time
import udp_bridge as bridge

MAX_PER_ENDPOINT = 64
MAX_LOOPBACK = 128
MAX_LAN_PEER = 16
MAX_READ = 65536
POLL = 1.0
# SOCKS5 UDP associations may be held open by clients after a datagram
# exchange. Release idle associations, not active flows. DNS-only flows
# can expire sooner; once non-DNS traffic is forwarded, use the longer
# timeout for the entire association.
UDP_EMPTY_IDLE = 30.0
UDP_DNS_IDLE = 15.0
UDP_IDLE = 180.0


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def control_json(path, route):
    with contextlib.closing(UnixHTTP(path)) as conn:
        conn.request("GET", route, headers={"Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError("control unavailable")
        data = resp.read(MAX_READ + 1)
        if len(data) > MAX_READ:
            raise ValueError("control response too large")
        return json.loads(data)


def read_state(path, udp):
    d = control_json(path, "/vpn/status")
    p = d.get("socks5Port")
    if d.get("connected") is not True or type(p) is not int or not 1 <= p <= 65535:
        return None, None
    if not udp:
        return p, None
    try:
        d = control_json(path, "/vpn/tunconf")
        address = str(ipaddress.IPv4Interface(d["ip"]).ip)
        dns = tuple(str(ipaddress.IPv4Address(v.strip())) for v in d["dns"].split(",") if v.strip())
        if not 1 <= len(dns) <= 4:
            raise ValueError("invalid DNS count")
        return p, (p, address, dns, socket.if_nametoindex(bridge.TUN))
    except (ValueError, OSError, KeyError, TypeError, http.client.HTTPException):
        return p, None


class State:
    """Single status polling operation for all clients. Generation closes existing flows."""
    def __init__(self, control=bridge.CONTROL, udp=True, reader=read_state):
        self.control, self.udp, self.reader = control, udp, reader
        self.snapshot = (None, None)
        self.changed = asyncio.Event()
        self.fresh_until = 0.0
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1,thread_name_prefix="control")

    def current(self):
        if time.monotonic() >= self.fresh_until:
            return (None, None)
        return self.snapshot

    def update(self, snapshot):
        if snapshot != self.snapshot:
            self.changed.set()
            self.changed = asyncio.Event()
        self.snapshot = snapshot
        self.fresh_until = time.monotonic() + 4

    async def watch(self):
        try:
            while True:
                try:
                    result = await asyncio.get_running_loop().run_in_executor(self.executor,self.reader,self.control,self.udp)
                except (ValueError, OSError, KeyError, TypeError, AttributeError, http.client.HTTPException):
                    result = (None, None)
                self.update(result)
                await asyncio.sleep(POLL)
        finally:
            self.update((None,None))
            self.executor.shutdown(wait=True,cancel_futures=True)

async def exact(sock, n):
    loop = asyncio.get_running_loop()
    data = bytearray()
    while len(data) < n:
        part = await loop.sock_recv(sock, n-len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


async def send(sock, data):
    await asyncio.get_running_loop().sock_sendall(sock, data)


async def addr(sock, atyp):
    if atyp == 1:
        return await exact(sock, 4)
    if atyp == 4:
        return await exact(sock, 16)
    if atyp == 3:
        n = await exact(sock, 1)
        if n[0]:
            return n + await exact(sock, n[0])
    raise ValueError("invalid address")


async def reply(sock, code):
    await send(sock, b"\x05" + bytes([code]) + b"\x00\x01" + bytes(6))


async def read_request(sock):
    v,n = await exact(sock, 2)
    if v != 5 or not n:
        raise ValueError("invalid SOCKS header")
    if 0 not in await exact(sock, n):
        await send(sock, b"\x05\xff")
        raise ValueError("no compatible method")
    await send(sock, b"\x05\x00")
    h = await exact(sock,4)
    if h[0] != 5 or h[2] != 0:
        raise ValueError("invalid request")
    return h + await addr(sock,h[3]) + await exact(sock,2)


async def pump(source, target):
    loop = asyncio.get_running_loop()
    while data := await loop.sock_recv(source, MAX_READ):
        await loop.sock_sendall(target,data)
    target.shutdown(socket.SHUT_WR)


async def duplex(a,b):
    workers = [asyncio.create_task(pump(a,b)), asyncio.create_task(pump(b,a))]
    try:
        await asyncio.gather(*workers)
    finally:
        for worker in workers:
            worker.cancel()
        await asyncio.gather(*workers,return_exceptions=True)


async def while_active(work, snapshot, state):
    """Cancel live traffic on loss or change of the VPN; never fall back to host WAN."""
    task = asyncio.create_task(work)
    try:
        while not task.done():
            if state.current() != snapshot:
                return
            try:
                await asyncio.wait_for(asyncio.shield(task),timeout=.5)
            except asyncio.TimeoutError:
                continue
        await task
    finally:
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)


async def tcp(client,req,p):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as upstream:
        upstream.setblocking(False)
        try:
            async def connect():
                await asyncio.get_running_loop().sock_connect(upstream,("127.0.0.1",p))
                await send(upstream,b"\x05\x01\x00")
                if await exact(upstream,2) != b"\x05\x00":
                    raise ValueError("backend refused authentication")
                await send(upstream,req)
                h = await exact(upstream,4)
                if h[0] != 5 or h[2] != 0:
                    raise ValueError("bad backend response")
                return h + await addr(upstream,h[3]) + await exact(upstream,2)
            result = await asyncio.wait_for(connect(),5)
        except (OSError,ValueError,EOFError,asyncio.TimeoutError):
            await reply(client,1)
            return
        await send(client,result)
        if result[1] == 0:
            await duplex(client,upstream)


async def udp(client,req,tun,helpers,broker=bridge.BROKER,resolve=bridge.dns_query,sock_factory=bridge.bound_udp):
    if req[3]!=1:
        await reply(client,8)
        return
    peer=client.getpeername()[0]
    requested=socket.inet_ntoa(req[4:8])
    requested_port=struct.unpack("!H",req[8:10])[0]
    if requested not in ("0.0.0.0",peer):
        await reply(client,2)
        return
    loop=asyncio.get_running_loop()
    duplicate=client.dup()
    def get_host_socket():
        with duplicate:
            return bridge.host_udp(duplicate,broker)
    future=loop.run_in_executor(helpers,get_host_socket)
    try:
        incoming=await asyncio.shield(future)
    except asyncio.CancelledError:
        def close_fd(f):
            try:f.result().close()
            except (OSError,ValueError,EOFError,asyncio.CancelledError):pass
        future.add_done_callback(close_fd)
        raise
    except (OSError,ValueError,EOFError):
        await reply(client,1)
        return
    with incoming:
        try:
            outgoing=sock_factory(bridge.TUN,tun[1])
        except (OSError,ValueError):
            await reply(client,1)
            return
        with outgoing:
            incoming.setblocking(False)
            outgoing.setblocking(False)
            ip,port=incoming.getsockname()
            await send(client,b"\x05\x00\x00\x01"+socket.inet_aton(ip)+struct.pack("!H",port))
            pinned=None
            targets={}
            resolved={}
            control=asyncio.create_task(loop.sock_recv(client,1))
            ingress=asyncio.create_task(loop.sock_recvfrom(incoming,65535))
            egress=asyncio.create_task(loop.sock_recvfrom(outgoing,65535))
            idle_deadline=time.monotonic()+UDP_EMPTY_IDLE
            dns_only=True
            try:
                while True:
                    remaining=idle_deadline-time.monotonic()
                    if remaining<=0:
                        return
                    done,_=await asyncio.wait((control,ingress,egress),timeout=remaining,return_when=asyncio.FIRST_COMPLETED)
                    if not done or control in done:
                        return
                    if ingress in done:
                        data,source=ingress.result()
                        ingress=asyncio.create_task(loop.sock_recvfrom(incoming,65535))
                        if source[0]==peer and (not requested_port or source[1]==requested_port) and (not pinned or source==pinned):
                            try:
                                host,port,payload,domain=bridge.parse_udp(data)
                                now=time.monotonic()
                                if domain:
                                    value=resolved.get(host)
                                    if not value or value[1]<now:
                                        if len(resolved)>=bridge.MAX_TARGETS:resolved.clear()
                                        value=(await loop.run_in_executor(helpers,resolve,tun[2],tun[1],host),time.monotonic()+30)
                                        resolved[host]=value
                                    host=value[0]
                                ip=ipaddress.IPv4Address(host)
                                if ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified):
                                    now=time.monotonic()
                                    targets={k:v for k,v in targets.items() if v>now}
                                    dest=(host,port)
                                    if len(targets)<bridge.MAX_TARGETS or dest in targets:
                                        pinned=source
                                        targets[dest]=now+60
                                        await loop.sock_sendto(outgoing,payload,dest)
                                        dns_only=dns_only and port==53
                                        idle_deadline=time.monotonic()+(UDP_DNS_IDLE if dns_only else UDP_IDLE)
                            except (ValueError,OSError,UnicodeError):pass
                    if egress in done:
                        data,source=egress.result()
                        egress=asyncio.create_task(loop.sock_recvfrom(outgoing,65535))
                        if pinned and len(data)<=bridge.MAX_PACKET-10 and targets.get(source,0)>time.monotonic():
                            await loop.sock_sendto(incoming,b"\0\0\0\x01"+socket.inet_aton(source[0])+struct.pack("!H",source[1])+data,pinned)
                            idle_deadline=time.monotonic()+(UDP_DNS_IDLE if dns_only else UDP_IDLE)
            finally:
                for task in (control,ingress,egress):task.cancel()
                await asyncio.gather(control,ingress,egress,return_exceptions=True)


class Capacity:
    def __init__(self):
        self.total = collections.Counter()
        self.peers = collections.Counter()

    def acquire(self,endpoint,peer):
        total_limit = MAX_LOOPBACK if endpoint[0]=="lo" else MAX_PER_ENDPOINT
        limit = total_limit if endpoint[0]=="lo" else MAX_LAN_PEER
        key = (endpoint,peer)
        if self.total[endpoint] >= total_limit or self.peers[key] >= limit:
            return False
        self.total[endpoint]+=1
        self.peers[key]+=1
        return True

    def release(self,endpoint,peer):
        key = (endpoint,peer)
        self.total[endpoint]-=1
        self.peers[key]-=1
        if self.peers[key]==0:
            del self.peers[key]


def check_listener(sock,ep):
    iface,address,port,_ = ep
    return (sock.family == socket.AF_INET and sock.type == socket.SOCK_STREAM
            and sock.getsockname() == (address,port)
            and sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN) == 1
            and sock.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,16).rstrip(b"\0").decode() == iface)


class Relay:
    def __init__(self,state,udp=False,broker=bridge.BROKER):
        self.state,self.udp,self.broker=state,udp,broker
        self.capacity=Capacity()
        self.tasks=set()
        self.accepted=0
        self.refused=0
        # Only bounded descriptor and DNS helper work uses reusable threads.
        self.helpers=concurrent.futures.ThreadPoolExecutor(max_workers=8,thread_name_prefix="udp-helper")

    async def handle(self,client,ep,peer):
        try:
            req=await asyncio.wait_for(read_request(client),5)
            snap=self.state.current()
            if not snap[0]:
                await reply(client,1)
            elif req[1]==1:
                await while_active(tcp(client,req,snap[0]),snap,self.state)
            elif req[1]==3 and self.udp and snap[1]:
                await while_active(udp(client,req,snap[1],self.helpers,broker=self.broker),snap,self.state)
            else:
                await reply(client,7 if req[1]!=3 or not self.udp else 1)
        except (EOFError,ValueError,OSError,asyncio.TimeoutError,KeyError):
            pass
        finally:
            client.close()
            self.capacity.release(ep,peer)

    async def accept(self,listener,ep):
        if not check_listener(listener,ep):
            raise ValueError("unexpected listener")
        listener.setblocking(False)
        loop=asyncio.get_running_loop()
        while True:
            client,remote=await loop.sock_accept(listener)
            peer=remote[0]
            if (client.getsockname()!=ep[1:3] or ipaddress.IPv4Address(peer) not in ep[3]
                or not self.capacity.acquire(ep,peer)):
                self.refused+=1
                client.close()
                continue
            self.accepted+=1
            client.setblocking(False)
            task=asyncio.create_task(self.handle(client,ep,peer))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def report(self):
        while True:
            print("multiplex connections active=%d accepted=%d refused=%d" %
                  (sum(self.capacity.total.values()),self.accepted,self.refused),flush=True)
            await asyncio.sleep(30)

    async def serve(self,listeners,endpoints):
        if len(listeners)!=len(endpoints):
            raise ValueError("unexpected number of inherited sockets")
        pairs=[]
        for listener in listeners:
            matches=[ep for ep in endpoints if check_listener(listener,ep)]
            if len(matches)!=1 or matches[0] in [e for _,e in pairs]:
                raise ValueError("unexpected inherited socket")
            pairs.append((listener,matches[0]))
        workers=[asyncio.create_task(self.state.watch()),asyncio.create_task(self.report())]+[asyncio.create_task(self.accept(s,e)) for s,e in pairs]
        try:
            await asyncio.gather(*workers)
        finally:
            for t in workers:t.cancel()
            await asyncio.gather(*workers,return_exceptions=True)
            for t in list(self.tasks):t.cancel()
            await asyncio.gather(*self.tasks,return_exceptions=True)
            self.helpers.shutdown(wait=True,cancel_futures=True)
            for s in listeners:s.close()


def inherited():
    if int(os.environ.get("LISTEN_PID","0"))!=os.getpid():
        raise ValueError("missing socket activation")
    n=int(os.environ.get("LISTEN_FDS","0"))
    if not 1<=n<=16:
        raise ValueError("invalid inherited fd count")
    return [socket.socket(fileno=3+i) for i in range(n)]


async def serve_broker(listener,endpoints,path=bridge.BROKER):
    if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
            or listener.getsockname()!=path
            or listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1):
        raise ValueError("unexpected broker listener")
    listener.setblocking(False)
    loop=asyncio.get_running_loop()
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=8,thread_name_prefix="fd")
    pending=set()
    def serve_one(conn):
        with conn:
            try:bridge.broker_request(conn,endpoints)
            except (ValueError,EOFError,OSError):pass
    try:
        while True:
            conn,_=await loop.sock_accept(listener)
            if len(pending)>=64:
                conn.close()
                continue
            conn.setblocking(True)
            future=loop.run_in_executor(pool,serve_one,conn)
            pending.add(future)
            future.add_done_callback(pending.discard)
    finally:
        listener.close()
        # All broker requests are bounded by the existing four-second timeout.
        await asyncio.gather(*pending,return_exceptions=True)
        pool.shutdown(wait=True,cancel_futures=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--udp",action="store_true")
    parser.add_argument("--broker",action="store_true")
    parser.add_argument("endpoint",nargs="+")
    args=parser.parse_args()
    endpoints=[bridge.endpoint(x) for x in args.endpoint]
    listeners=inherited()
    if args.broker:
        if len(listeners)!=1:
            raise ValueError("one broker socket required")
        asyncio.run(serve_broker(listeners[0],endpoints))
    else:
        asyncio.run(Relay(State(udp=args.udp),args.udp).serve(listeners,endpoints))


if __name__=="__main__":
    main()

