#!/usr/bin/env python3
"""Native namespace UDP test. Run only inside a fresh unshare -n namespace."""
import asyncio
import contextlib
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import multiplex as m
import udp_bridge as bridge

def ip(*args):
    subprocess.run(["ip",*args],check=True)

def readexact(sock,n):
    return bridge.exact(sock,n)

async def relay_child(fd,path,statefile):
    # Parent moves a veth into this namespace before we prepare the isolated relay.
    print("READY",flush=True)
    assert sys.stdin.readline().strip()=="GO"
    ip("link","set","lo","up")
    ip("addr","add","8.8.8.9/30","dev","lalune0")
    ip("link","set","lalune0","up")
    # No default route or link to a real network.
    assert not subprocess.check_output(["ip","route","show","default"]).strip()
    listener=socket.socket(fileno=fd)
    port=listener.getsockname()[1]
    ep=bridge.endpoint(f"lo,127.0.0.1,{port},127.0.0.0/8")
    def reader(*_):
        if pathlib.Path(statefile).read_text()=="off":
            return None,None
        p=12345
        return p,(p,"8.8.8.9",("8.8.8.8",),socket.if_nametoindex("lalune0"))
    # Synthetic local SOCKS backend, no real destination network.
    async def backend(r,w):
        try:
            assert await r.readexactly(3)==b"\5\1\0"
            w.write(b"\5\0")
            await w.drain()
            assert await r.readexactly(10)==b"\5\1\0\1"+bytes([8,8,8,8,0,80])
            w.write(b"\5\0\0\1"+bytes(6))
            await w.drain()
            while data:=await r.read(65536):
                w.write(data)
                await w.drain()
            w.write(b"END")
            await w.drain()
        except (ConnectionError,asyncio.IncompleteReadError):
            pass
        finally:
            w.close()
            with contextlib.suppress(ConnectionError):
                await w.wait_closed()
    if "TEST_LOOPBACK_CAP" in os.environ:
        m.MAX_LOOPBACK=int(os.environ["TEST_LOOPBACK_CAP"])
    # Only the isolated fixture shortens production idle durations.
    if m.MAX_LOOPBACK==128:
        m.UDP_EMPTY_IDLE=6.0
        m.UDP_DNS_IDLE=2.0
        m.UDP_IDLE=8.0
    server=await asyncio.start_server(backend,"127.0.0.1",12345,backlog=256)
    relay=m.Relay(m.State(udp=True,reader=reader),udp=True,broker=path)
    async with server:
        await relay.serve([listener],[ep])

async def fixture():
    assert not subprocess.check_output(["ip","route","show","default"]).strip()
    ip("link","set","lo","up")
    with tempfile.TemporaryDirectory() as root:
        path=str(pathlib.Path(root)/"broker.sock")
        statefile=str(pathlib.Path(root)/"state")
        pathlib.Path(statefile).write_text("on")
        with socket.socket() as listener,socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as bs:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"lo\0")
            listener.bind(("127.0.0.1",0))
            listener.listen(128)
            port=listener.getsockname()[1]
            ep=bridge.endpoint(f"lo,127.0.0.1,{port},127.0.0.0/8")
            bs.bind(path)
            bs.listen(64)
            os.chmod(path,0o600)
            broker=asyncio.create_task(m.serve_broker(bs,[ep],path=path))
            proc=subprocess.Popen(["unshare","-n","--",sys.executable,__file__,"child",str(listener.fileno()),path,statefile],pass_fds=(listener.fileno(),),stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
            try:
                assert await asyncio.wait_for(asyncio.to_thread(proc.stdout.readline),5)=="READY\n"
                ip("link","add","echo0","type","veth","peer","name","lalune0")
                ip("link","set","lalune0","netns",str(proc.pid))
                ip("addr","add","8.8.8.8/30","dev","echo0")
                ip("link","set","echo0","up")
                proc.stdin.write("GO\n");proc.stdin.flush()
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as echo:
                    echo.bind(("8.8.8.8",0));echo.setblocking(False)
                    target_port=echo.getsockname()[1]
                    loop=asyncio.get_running_loop()
                    async def reflect(sock=echo):
                        while True:
                            data,peer=await loop.sock_recvfrom(sock,65535)
                            assert peer[0]=="8.8.8.9",peer
                            await loop.sock_sendto(sock,data,peer)
                    echo_task=asyncio.create_task(reflect())
                    try:
                        async def request(cmd,connect_port=port):
                            r,w=await asyncio.open_connection("127.0.0.1",connect_port)
                            try:
                                w.write(b"\5\1\0")
                                await w.drain()
                                assert await asyncio.wait_for(r.readexactly(2),5)==b"\5\0"
                                dest=bytes([8,8,8,8,0,80]) if cmd==1 else bytes(6)
                                w.write(bytes([5,cmd,0,1])+dest)
                                await w.drain()
                                response=await asyncio.wait_for(r.readexactly(10),5)
                                assert response[:4]==b"\5\0\0\1",response
                                return r,w,response
                            except BaseException:
                                w.close()
                                with contextlib.suppress(ConnectionError):
                                    await w.wait_closed()
                                raise
                        async def tcp_roundtrip(c):
                            r,w,_=c
                            body=b"x"*4096
                            w.write(body)
                            await w.drain()
                            assert await asyncio.wait_for(r.readexactly(len(body)),5)==body
                        async def finish(c):
                            r,w,_=c
                            w.write_eof()
                            assert await asyncio.wait_for(r.read(),5)==b"END"
                            w.close()
                            await w.wait_closed()
                        def usage():
                            status=dict(l.split(":",1) for l in pathlib.Path(f"/proc/{proc.pid}/status").read_text().splitlines() if ":" in l)
                            stat=pathlib.Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")",1)[1].split()
                            return {"rss_kib":int(status["VmRSS"].split()[0]),"fds":len(list(pathlib.Path(f"/proc/{proc.pid}/fd").iterdir())), "cpu_ticks":int(stat[11])+int(stat[12])}
                        async def refused():
                            r,w=await asyncio.open_connection("127.0.0.1",port)
                            assert await asyncio.wait_for(r.read(),3)==b""
                            w.close()
                            await w.wait_closed()
                        async def udp_roundtrip(index,c,client,dest_port=target_port):
                            _,_,response=c
                            proxy=(socket.inet_ntoa(response[4:8]),struct.unpack("!H",response[8:10])[0])
                            body=("payload-"+str(index)).encode()
                            payload=b"\0\0\0\1"+socket.inet_aton("8.8.8.8")+struct.pack("!H",dest_port)+body
                            await loop.sock_sendto(client,payload,proxy)
                            data,source=await asyncio.wait_for(loop.sock_recvfrom(client,65535),5)
                            assert source==proxy and data==payload
                        await asyncio.sleep(1.2)
                        base=usage()
                        cap=int(os.environ.get("TEST_LOOPBACK_CAP","128"))
                        udp_controls=await asyncio.gather(*(request(3) for _ in range(16)))
                        udp_clients=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(16)]
                        for client in udp_clients:
                            client.bind(("127.0.0.1",0));client.setblocking(False)
                        held=await asyncio.gather(*(request(1) for _ in range(48)))
                        started=time.monotonic()
                        # Identical offered demand: 16 UDP + 112 TCP.
                        if cap==64:
                            await asyncio.gather(*(refused() for _ in range(64)))
                            extra=[]
                        else:
                            extra=await asyncio.gather(*(request(1) for _ in range(64)))
                        await refused()
                        print("FULL",cap,usage(),flush=True)
                        for _ in range(5):
                            await asyncio.gather(*(tcp_roundtrip(c) for c in held+extra),
                                *(udp_roundtrip(i,c,client) for i,(c,client) in enumerate(zip(udp_controls,udp_clients))))
                        print("PASS offered=128 cap=%d accepted=%d refused=%d TCP/UDP roundtrips elapsed=%.3fs" %
                              (cap,16+len(held)+len(extra),128-cap,time.monotonic()-started),flush=True)
                        await asyncio.gather(*(finish(c) for c in held+extra))
                        for (_,w,_),client in zip(udp_controls,udp_clients):
                            w.close();await w.wait_closed();client.close()
                        await asyncio.sleep(.8)
                        after=usage()
                        assert after["fds"]<=base["fds"]+2,(base,after)
                        print("PASS half-close/UDP close released descriptors",base,after,flush=True)
                        # Capacity is available again, including after handshake timeout.
                        idle_r,idle_w=await asyncio.open_connection("127.0.0.1",port)
                        assert await asyncio.wait_for(idle_r.read(),7)==b""
                        idle_w.close();await idle_w.wait_closed()
                        one=await request(1);await tcp_roundtrip(one);await finish(one)
                        print("PASS handshake timeout releases slot and subsequent TCP works",flush=True)
                        if cap==128:
                            def make_udp_client():
                                client=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
                                client.bind(("127.0.0.1",0))
                                client.setblocking(False)
                                return client
                            async def closed(c,seconds):
                                r,w,_=c
                                assert await asyncio.wait_for(r.read(),seconds)==b""
                                w.close();await w.wait_closed()
                            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
                                dns.bind(("8.8.8.8",53));dns.setblocking(False)
                                dns_task=asyncio.create_task(reflect(dns))
                                try:
                                    # 128 DNS exchanges occupy all slots, then idle expiry frees them.
                                    baseline=usage()
                                    controls=await asyncio.gather(*(request(3) for _ in range(128)))
                                    clients=[make_udp_client() for _ in controls]
                                    try:
                                        await refused()
                                        await asyncio.gather(*(udp_roundtrip(i,c,u,53) for i,(c,u) in enumerate(zip(controls,clients))))
                                        await asyncio.gather(*(closed(c,5) for c in controls))
                                    finally:
                                        for c,u in zip(controls,clients):
                                            c[1].close();await c[1].wait_closed();u.close()
                                    await asyncio.sleep(.3)
                                    after=usage()
                                    assert after["fds"]<=baseline["fds"]+2,(baseline,after)
                                    one=await request(1);await tcp_roundtrip(one);await finish(one)
                                    print("PASS all 128 idle DNS associations expire and release slots/fds",baseline,after,flush=True)
                                    # Active DNS traffic refreshes the short timeout.
                                    c=await request(3)
                                    with make_udp_client() as u:
                                        for i in range(5):
                                            await udp_roundtrip(i,c,u,53)
                                            await asyncio.sleep(.65)
                                        await closed(c,5)
                                    print("PASS active DNS preserved beyond idle deadline",flush=True)
                                    # A mixed association stays on the longer timeout, even after
                                    # a subsequent DNS packet. Activity refreshes that timeout.
                                    c=await request(3)
                                    with make_udp_client() as u:
                                        await udp_roundtrip(1,c,u,53)
                                        await udp_roundtrip(2,c,u)
                                        await udp_roundtrip(3,c,u,53)
                                        await asyncio.sleep(3)
                                        await udp_roundtrip(4,c,u)
                                        await asyncio.sleep(3)
                                        await udp_roundtrip(5,c,u)
                                        await closed(c,11)
                                    print("PASS mixed/active UDP uses long timeout then expires",flush=True)
                                    # Empty associations are also bounded; malformed packets
                                    # cannot extend the DNS deadline.
                                    c=await request(3)
                                    await closed(c,9)
                                    c=await request(3)
                                    with make_udp_client() as u:
                                        await udp_roundtrip(1,c,u,53)
                                        proxy=(socket.inet_ntoa(c[2][4:8]),struct.unpack("!H",c[2][8:10])[0])
                                        for _ in range(4):
                                            await asyncio.sleep(.7)
                                            await loop.sock_sendto(u,b"invalid",proxy)
                                        await closed(c,3)
                                    print("PASS empty associations and malformed UDP cannot hold slots indefinitely",flush=True)
                                    if os.environ.get("TEST_MIHOMO"):
                                        # Exercise the same SOCKS5 outbound engine used by M-UI
                                        # with the same client UDP socket after relay expiry.
                                        with socket.socket() as probe:
                                            probe.bind(("127.0.0.1",0))
                                            mhport=probe.getsockname()[1]
                                        cfg=pathlib.Path(root)/"mihomo-config.yaml"
                                        cfg.write_text(f"""mixed-port: {mhport}
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
proxies:
  - name: relay
    type: socks5
    server: 127.0.0.1
    port: {port}
    udp: true
rules:
  - MATCH,relay
""")
                                        mh_dir=pathlib.Path(root)/"mihomo"
                                        mh_dir.mkdir()
                                        with open(pathlib.Path(root)/"mihomo.log","w+") as mhlog:
                                            mh=subprocess.Popen([os.environ["TEST_MIHOMO"],"-d",str(mh_dir),"-f",str(cfg)],stdout=mhlog,stderr=subprocess.STDOUT)
                                            try:
                                                for _ in range(50):
                                                    if mh.poll() is not None:
                                                        mhlog.seek(0)
                                                        raise RuntimeError(mhlog.read())
                                                    try:
                                                        rr,ww=await asyncio.open_connection("127.0.0.1",mhport)
                                                        ww.close();await ww.wait_closed()
                                                        break
                                                    except OSError:
                                                        await asyncio.sleep(.1)
                                                else:
                                                    raise RuntimeError("mihomo never started")
                                                c=await request(3,mhport)
                                                try:
                                                    with make_udp_client() as u:
                                                        await udp_roundtrip(1,c,u,53)
                                                        await asyncio.sleep(3)
                                                        await udp_roundtrip(2,c,u,53)
                                                        await asyncio.sleep(3)
                                                        await udp_roundtrip(3,c,u,53)
                                                    print("PASS Mihomo reopens expired DNS association using same client UDP socket",flush=True)
                                                finally:
                                                    c[1].close();await c[1].wait_closed()
                                            finally:
                                                mh.terminate()
                                                try:mh.wait(timeout=5)
                                                except subprocess.TimeoutExpired:mh.kill();mh.wait()
                                finally:
                                    dns_task.cancel()
                                    await asyncio.gather(dns_task,return_exceptions=True)
                        # New associations fail closed after VPN off.
                        pathlib.Path(statefile).write_text("off")
                        await asyncio.sleep(1.5)
                        def unavailable():
                            with socket.create_connection(("127.0.0.1",port),timeout=3) as control:
                                control.sendall(b"\5\1\0")
                                assert readexact(control,2)==b"\5\0"
                                control.sendall(b"\5\3\0\1"+bytes(6))
                                assert readexact(control,10)[1]==1
                        await asyncio.to_thread(unavailable)
                        print("PASS new UDP association rejected while VPN off",flush=True)
                    finally:
                        echo_task.cancel()
                        await asyncio.gather(echo_task,return_exceptions=True)
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                broker.cancel()
                await asyncio.gather(broker,return_exceptions=True)

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="child":
        asyncio.run(relay_child(int(sys.argv[2]),sys.argv[3],sys.argv[4]))
    else:
        asyncio.run(fixture())

