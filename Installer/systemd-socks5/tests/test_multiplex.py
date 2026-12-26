# SPDX-License-Identifier: Apache-2.0
import asyncio
import pathlib
import socket
import sys
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import multiplex as m
import udp_bridge as bridge
import install

class Capacity(unittest.TestCase):
    def test_per_endpoint_and_peer(self):
        lo=bridge.endpoint("lo,127.0.0.1,1085,127.0.0.0/8")
        lan=bridge.endpoint("eth0,192.168.1.2,1085,192.168.1.0/24")
        c=m.Capacity()
        self.assertTrue(all(c.acquire(lo,"127.0.0.1") for _ in range(128)))
        self.assertFalse(c.acquire(lo,"127.0.0.1"))
        self.assertTrue(all(c.acquire(lan,"192.168.1.3") for _ in range(16)))
        self.assertFalse(c.acquire(lan,"192.168.1.3"))
        self.assertTrue(c.acquire(lan,"192.168.1.4"))
        for peer, count in (("192.168.1.4",15),("192.168.1.5",16),("192.168.1.6",16)):
            self.assertTrue(all(c.acquire(lan,peer) for _ in range(count)))
        self.assertFalse(c.acquire(lan,"192.168.1.7"))
        c.release(lo,"127.0.0.1")
        self.assertTrue(c.acquire(lo,"127.0.0.1"))

class Render(unittest.TestCase):
    def test_single_relay_and_broker(self):
        endpoints=[install.endpoint("lo=127.0.0.1,127.0.0.0/8"),install.endpoint("eth0=192.168.1.2,192.168.1.0/24")]
        files=install.render(endpoints,1085,udp=True,multiplex=True)
        self.assertEqual(len([x for x in files if x.endswith(".service")]),2)
        self.assertFalse(any("@.service" in x for x in files))
        for i,ep in enumerate(endpoints):
            unit=files[f"lalune-share-socks5-{i}.socket"]
            self.assertIn("Accept=no",unit)
            self.assertIn("Service=lalune-share-socks5-multiplex.service",unit)
            self.assertIn("IPAddressAllow="+ep[2],unit)
            self.assertIn("BindToDevice="+ep[0],unit)
            self.assertNotIn("MaxConnectionsPerSource",unit)
        self.assertIn("JoinsNamespaceOf=lalune-router.service",files["lalune-share-socks5-multiplex.service"])
        self.assertIn("CapabilityBoundingSet=\n",files["lalune-share-socks5-multiplex.service"])
        self.assertIn("SocketMode=0600",files["lalune-share-socks5-udp-broker.socket"])
        self.assertIn("Accept=no",files["lalune-share-socks5-udp-broker.socket"])
        self.assertNotIn("PrivateNetwork=yes",files["lalune-share-socks5-udp-broker.service"])

class State(unittest.IsolatedAsyncioTestCase):
    async def test_single_status_reader(self):
        n=0
        def reader(path,udp):
            nonlocal n
            n+=1
            return (10444,None)
        state=m.State(udp=False,reader=reader)
        task=asyncio.create_task(state.watch())
        try:
            await asyncio.sleep(.1)
            self.assertEqual([state.current() for _ in range(64)],[(10444,None)]*64)
            self.assertEqual(n,1)
            await asyncio.sleep(1.1)
            self.assertEqual(n,2)
        finally:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
        self.assertEqual(state.current(),(None,None))

class TCP(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.upstream=await asyncio.start_server(self.backend,"127.0.0.1",0)
        port=self.upstream.sockets[0].getsockname()[1]
        self.state=m.State(udp=False)
        self.state.update((port,None))
        self.relay=m.Relay(self.state)

    async def asyncTearDown(self):
        self.upstream.close()
        await self.upstream.wait_closed()
        self.state.update((None,None))
        self.relay.helpers.shutdown(wait=True,cancel_futures=True)

    async def backend(self,r,w):
        try:
            self.assertEqual(await r.readexactly(3),b"\x05\x01\x00")
            w.write(b"\x05\x00")
            await w.drain()
            self.assertEqual(await r.readexactly(10),b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
            w.write(b"\x05\x00\x00\x01"+bytes(6))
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
            await w.wait_closed()

    async def start_actual(self):
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"lo\0")
        self.listener.bind(("127.0.0.1",0))
        self.listener.listen(128)
        self.port=self.listener.getsockname()[1]
        assert self.port>=1024
        self.ep=bridge.endpoint(f"lo,127.0.0.1,{self.port},127.0.0.0/8")
        self.accept_task=asyncio.create_task(self.relay.accept(self.listener,self.ep))
        self.addAsyncCleanup(self.stop_accept)

    async def stop_accept(self):
        self.accept_task.cancel()
        await asyncio.gather(self.accept_task,return_exceptions=True)
        self.listener.close()
        self.state.update((None,None))
        if self.relay.tasks:
            await asyncio.gather(*list(self.relay.tasks),return_exceptions=True)

    async def connect(self):
        r,w=await asyncio.open_connection("127.0.0.1",self.port)
        w.write(b"\x05\x01\x00")
        await w.drain()
        self.assertEqual(await r.readexactly(2),b"\x05\x00")
        w.write(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
        await w.drain()
        self.assertEqual(await r.readexactly(10),b"\x05\x00\x00\x01"+bytes(6))
        return r,w

    async def test_parallel_128_and_halfclose(self):
        await self.start_actual()
        clients=await asyncio.gather(*(self.connect() for _ in range(128)))
        self.assertEqual(self.relay.capacity.total[self.ep],128)
        async def roundtrip(n,client):
            r,w=client
            data=(str(n)*100).encode()
            w.write(data)
            await w.drain()
            self.assertEqual(await r.readexactly(len(data)),data)
            w.write_eof()
            self.assertEqual(await r.read(),b"END")
            w.close()
            await w.wait_closed()
        await asyncio.wait_for(asyncio.gather(*(roundtrip(i,c) for i,c in enumerate(clients))),10)

    async def test_129th_connection_refused_then_recovers(self):
        await self.start_actual()
        clients=await asyncio.gather(*(self.connect() for _ in range(128)))
        r,w=await asyncio.open_connection("127.0.0.1",self.port)
        self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
        w.close()
        await w.wait_closed()
        async def finish(client):
            r,w=client
            w.write_eof()
            self.assertEqual(await r.read(),b"END")
            w.close()
            await w.wait_closed()
        await asyncio.gather(*(finish(c) for c in clients))
        await asyncio.sleep(.3)
        r,w=await self.connect()
        w.close()
        await w.wait_closed()

    async def test_existing_flow_closes_after_vpn_loss(self):
        await self.start_actual()
        r,w=await self.connect()
        self.state.update((None,None))
        self.assertEqual(await asyncio.wait_for(r.read(),2),b"")
        w.close()
        await w.wait_closed()

if __name__=="__main__":
    unittest.main()

