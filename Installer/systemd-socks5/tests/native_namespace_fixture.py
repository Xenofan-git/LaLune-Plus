#!/usr/bin/env python3
"""Native namespace UDP test. Run only inside a fresh unshare -n namespace."""
import asyncio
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
    relay=m.Relay(m.State(udp=True,reader=reader),udp=True,broker=path)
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
                    async def reflect():
                        while True:
                            data,peer=await loop.sock_recvfrom(echo,65535)
                            assert peer[0]=="8.8.8.9",peer
                            await loop.sock_sendto(echo,data,peer)
                    echo_task=asyncio.create_task(reflect())
                    try:
                        def request(index):
                            with socket.create_connection(("127.0.0.1",port),timeout=5) as control,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                                client.settimeout(4)
                                client.bind(("127.0.0.1",0))
                                control.sendall(b"\5\1\0")
                                assert readexact(control,2)==b"\5\0"
                                control.sendall(b"\5\3\0\1"+bytes(6))
                                response=readexact(control,10)
                                assert response[:4]==b"\5\0\0\1",response
                                proxy=(socket.inet_ntoa(response[4:8]),struct.unpack("!H",response[8:10])[0])
                                body=("payload-"+str(index)).encode()
                                payload=b"\0\0\0\1"+socket.inet_aton("8.8.8.8")+struct.pack("!H",target_port)+body
                                client.sendto(payload,proxy)
                                data,source=client.recvfrom(65535)
                                assert source==proxy
                                assert data==payload,(data,payload)
                                return proxy
                        await asyncio.sleep(1.2)
                        result=await asyncio.wait_for(asyncio.gather(*(asyncio.to_thread(request,i) for i in range(16))),12)
                        assert len(result)==16
                        print("PASS 16 simultaneous SOCKS5 UDP roundtrips across real namespaces, FD broker and source binding",flush=True)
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

