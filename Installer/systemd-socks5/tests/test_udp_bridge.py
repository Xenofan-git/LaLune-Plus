import os
import pathlib
import socket
import struct
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import udp_bridge as b
import install

class UDP(unittest.TestCase):
    def test_parser_ipv4(self):
        self.assertEqual(b.parse_udp(b'\0\0\0\x01\x01\x01\x01\x01\0\x35abc'),('1.1.1.1',53,b'abc',False))
    def test_parser_domain(self):
        self.assertEqual(b.parse_udp(b'\0\0\0\x03\x0bexample.com\0\x35test'),('example.com',53,b'test',True))
    def test_reject_invalid(self):
        for p in (b'',b'\0\0\1\x01\x01\x01\x01\x01\0\x35', b'\0\0\0\x04'+b'a'*18,
                  b'\0\0\0\x01\x01\x01\x01\x01\0\0',b'\0\0\0\x03\x0babc'):
            with self.assertRaises((ValueError,UnicodeError)): b.parse_udp(p)
    def test_fd_handoff(self):
        a,c=socket.socketpair()
        with a,c,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as fd:
            fd.bind(('127.0.0.1',0))
            b.send_fd(a,fd.fileno())
            with b.recv_fd(c) as received:self.assertEqual(received.getsockname(),fd.getsockname())
    def test_noauth_reject(self):
        a,c=socket.socketpair()
        with a,c:
            a.sendall(b'\5\1\2')
            with self.assertRaises(ValueError):b.read_request(c)
            self.assertEqual(b.exact(a,2),b'\5\xff')
    def test_no_public_endpoint(self):
        for ep in ('lo,1.1.1.1,1085,0.0.0.0/0','eth0,127.0.0.1,1085,127.0.0.0/8',
                   'eth0,100.64.1.2,1085,100.64.0.0/10'):
            with self.assertRaises(ValueError):b.endpoint(ep)
    def test_tunnel_status(self):
        for d in ({'connected':False,'socks5Port':1},{'connected':True,'socks5Port':0},{'connected':True,'socks5Port':True}):
            with patch.object(b,'status_json',return_value=d),self.assertRaises(ValueError):b.active()
    def test_fd_malformed(self):
        a,c=socket.socketpair()
        with a,c:
            a.sendall(b'X')
            with self.assertRaises(ValueError):b.recv_fd(c)

    def test_multiple_dns_servers_from_tunconf(self):
        with patch.object(b,"status_json",side_effect=[{"connected":True,"socks5Port":10000},{"ip":"10.1.0.2","dns":"1.1.1.1,8.8.8.8"}]),patch.object(b.socket,"if_nametoindex",return_value=9):
            self.assertEqual(b.tun_state(),(10000,"10.1.0.2",("1.1.1.1","8.8.8.8"),9))
    def test_udp_render(self):
        endpoints=[install.endpoint("lo=127.0.0.1,127.0.0.0/8")]
        files=install.render(endpoints,1085,udp=True)
        self.assertIn("SocketMode=0600",files["lalune-share-socks5-udp-broker.socket"])
        self.assertIn("JoinsNamespaceOf=lalune-router.service",files["lalune-share-socks5-0@.service"])
        self.assertIn("udp_bridge.py relay lo,127.0.0.1,1085,127.0.0.0/8",files["lalune-share-socks5-0@.service"])
        self.assertIn("UDP IPv4",files["panel.inc"])
    def test_dns_failover(self):
        with patch.object(b,"dns_query_one",side_effect=[TimeoutError(),"1.1.1.1"]) as fixture:
            self.assertEqual(b.dns_query(("1.1.1.1","8.8.8.8"),"10.0.0.1","example.com"),"1.1.1.1")
            self.assertEqual(fixture.call_count,2)
