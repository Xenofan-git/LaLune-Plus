# SPDX-License-Identifier: Apache-2.0
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

installer, relay = load('install'), load('relay')

class Endpoints(unittest.TestCase):
    def test_scoped_networks(self):
        endpoints = [installer.endpoint(value) for value in (
            'lo=127.0.0.1,127.0.0.0/8', 'eth0=192.168.10.2,192.168.10.0/24',
            'wlan0=10.10.0.1,10.10.0.0/24', 'tailscale0=100.80.1.1,100.64.0.0/10')]
        files = installer.render(endpoints, 1085)
        self.assertEqual(len(files), 9)
        for name, result in files.items():
            if name.endswith('.socket'):
                self.assertIn('IPAddressDeny=any', result)
                self.assertIn('BindToDevice=', result)
                self.assertNotIn('ListenStream=0.0.0.0', result)
            elif name.endswith('.service'):
                self.assertIn('JoinsNamespaceOf=lalune-router.service', result)
                self.assertIn('CapabilityBoundingSet=\n', result)
                self.assertIn('PrivateNetwork=yes', result)
        self.assertIn('192.168.10.2:1085', files['panel.inc'])
        self.assertNotIn('style=', files['panel.inc'])
        self.assertNotIn('script', files['panel.inc'])

    def test_invalid_networks(self):
        for value in ('eth0=8.8.8.8,8.0.0.0/8', 'eth0=192.168.1.2,0.0.0.0/0',
                      'eth0=0.0.0.0,0.0.0.0/0', 'eth0=192.168.1.2,192.168.2.0/24',
                      'eth0=100.64.0.1,100.64.0.0/10', 'lo=127.0.0.2,127.0.0.0/8',
                      'eth0\nExecStart=192.168.1.2,192.168.1.0/24',
                      'tailscale0=192.168.1.2,192.168.1.0/24'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                installer.endpoint(value)

    def test_duplicate_and_port(self):
        e = installer.endpoint('lo=127.0.0.1,127.0.0.0/8')
        for endpoints, port in (([e, e], 1085), ([e], 80), ([e], 65536)):
            with self.assertRaises(ValueError):
                installer.render(endpoints, port)

    def test_render_cli(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / 'new'
            args = ['python3', str(ROOT/'install.py'), '--render', str(target)]
            subprocess.run(args, check=True)
            self.assertEqual(len(list(target.iterdir())), 4)
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode, 0)

class Relay(unittest.TestCase):
    def test_status(self):
        for data, result in ((b'{"connected":true,"socks5Port":34829}',34829),
                            (b'{"connected":false,"socks5Port":34829}',None),
                            (b'{"connected":true,"socks5Port":0}',None),
                            (b'{"connected":"true","socks5Port":123}',None),
                            (b'{"connected":true,"socks5Port":"123"}',None),
                            (b'{"connected":true,"socks5Port":true}',None),
                            (b'garbage',None), (b'[]',None)):
            with patch.object(relay.subprocess,'run',return_value=subprocess.CompletedProcess([],0,data)):
                self.assertEqual(relay.active_port(),result)
        with patch.object(relay.subprocess, 'run', side_effect=subprocess.TimeoutExpired([], 4)):
            self.assertIsNone(relay.active_port())

    def test_peer(self):
        self.assertTrue(relay.peer_allowed('192.168.1.20','192.168.1.0/24'))
        self.assertFalse(relay.peer_allowed('1.2.3.4','192.168.1.0/24'))
        self.assertFalse(relay.peer_allowed('::1','192.168.1.0/24'))

if __name__ == '__main__':
    unittest.main()


class ConnectionLimitTests(unittest.TestCase):
    def test_only_loopback_can_use_total_capacity(self):
        endpoints = [installer.endpoint("lo=127.0.0.1,127.0.0.0/8"), installer.endpoint("eth0=192.168.50.10,192.168.50.0/24"), installer.endpoint("tailscale0=100.80.50.10,100.64.0.0/10")]
        for udp in (False, True):
            files = installer.render(endpoints, 1085, udp=udp)
            for n, limit in enumerate((64, 16, 16)):
                unit = files[f"lalune-share-socks5-{n}.socket"]
                self.assertIn("MaxConnections=64\n", unit)
                self.assertIn(f"MaxConnectionsPerSource={limit}\n", unit)
                self.assertIn("IPAddressDeny=any\n", unit)
                self.assertIn("IPAddressAllow="+endpoints[n][2]+"\n", unit)
