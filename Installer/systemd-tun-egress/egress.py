#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Optional IPv4 egress from a host proxy to a separate LaLune namespace."""
import argparse
import contextlib
import fcntl
import stat
import http.client
import ipaddress
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import time

HOST_IF = "lalune-tun0"
PEER_IF = "lalune-peer0"
TUN = "lalune0"
HOST_IP = "10.254.231.1"
PEER_IP = "10.254.231.2"
LINK = ipaddress.ip_network("10.254.231.0/30")
MARK = 20551
MARK_MASK = 0xffff
HOST_TABLE = 20551
VPN_TABLE = 20552
PREF = 100
FENCE_PREF = 101
ALIAS = "lalune-tun-egress-v1"
BACKEND = "lalune-router.service"
CONTROL = "/run/lalune-router/panel.sock"
MTU = 1040
HOST_NFT = "lalune_tun_host"
PEER_NFT = "lalune_tun_peer"
NAT_NFT = "lalune_tun_snat"

def exe(name):
    for p in (shutil.which(name), "/usr/sbin/"+name, "/usr/bin/"+name, "/sbin/"+name):
        if p and os.path.isfile(p):
            return p
    raise RuntimeError("missing " + name)

def nsid(pid=None):
    return os.readlink("/proc/%s/ns/net" % (pid or "self"))

def call(*args, pid=None, check=True, data=None):
    cmd=[exe(args[0]),*map(str,args[1:])]
    if pid is not None:
        cmd=[exe("nsenter"),"-t",str(pid),"-n","--",*cmd]
    r=subprocess.run(cmd,input=data,text=True,capture_output=True,timeout=8)
    if check and r.returncode:
        raise RuntimeError(f"{args[0]} failed: {r.stderr.strip()}")
    return r

def ip(*args, pid=None, check=True):
    return call("ip",*args,pid=pid,check=check)

def links(name,pid=None):
    r=ip("-j","link","show","dev",name,pid=pid,check=False)
    return json.loads(r.stdout)[0] if r.returncode==0 else None

def routes(table,pid=None):
    r=ip("-j","-4","route","show","table",str(table),pid=pid,check=False)
    if r.returncode:
        if "FIB table does not exist" in r.stderr:
            return []
        raise RuntimeError("cannot inspect route table: "+r.stderr.strip())
    return json.loads(r.stdout or "[]")

def assert_no_address_conflict(pid=None):
    for a in routes("main",pid):
        dst=a.get("dst","default")
        if dst=="default":
            continue
        if ipaddress.ip_network(dst,strict=False).overlaps(LINK):
            if a.get("dev") not in (HOST_IF,PEER_IF) or (links(a["dev"],pid) or {}).get("ifalias")!=ALIAS:
                raise RuntimeError("reserved LaLune egress subnet overlaps existing route")

def rules(pid=None):
    return ip("-4","rule","show",pid=pid).stdout.splitlines()

def add_rule(pref,selector,action,pid=None):
    expected=" ".join(["from all",*selector,*action])
    existing=[x.split(":",1)[1].replace(" [detached]","").strip() for x in rules(pid) if x.split(":",1)[0].strip()==str(pref)]
    if existing:
        if existing!=[expected]:
            raise RuntimeError("routing rule priority already in use: "+str(pref))
        return
    ip("-4","rule","add","pref",str(pref),*selector,*action,pid=pid)

def ensure_table_empty(table,expected_dev,pid=None):
    for r in routes(table,pid):
        if r.get("dst","default")!="default" or r.get("dev")!=expected_dev:
            raise RuntimeError("reserved routing table is already in use")

def nft_exists(family,table,pid=None):
    r=call("nft","list","table",family,table,pid=pid,check=False)
    if r.returncode:
        if "No such file or directory" in r.stderr:
            return False
        raise RuntimeError("cannot inspect nftables: "+r.stderr.strip())
    if 'comment "'+ALIAS+'"' not in r.stdout:
        raise RuntimeError("unmanaged nftables table: "+table)
    return True

def ensure_nft(family,table,body,pid=None):
    exists=nft_exists(family,table,pid)
    # One atomic transaction, never flush unrelated rules or chains.
    data=(f"delete table {family} {table}\n" if exists else "")
    data+=f'table {family} {table} {{\n comment "{ALIAS}"\n{body}\n}}\n'
    call("nft","-f","-",data=data,pid=pid)

def remove_nft(family,table,pid=None):
    if nft_exists(family,table,pid):
        call("nft","delete","table",family,table,pid=pid)

def remove_owned_link():
    v=links(HOST_IF)
    if v is not None:
        if v.get("ifalias")!=ALIAS:
            raise RuntimeError("unmanaged interface: "+HOST_IF)
        ip("link","del","dev",HOST_IF)

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(CONTROL)

def local_json(path):
    with contextlib.closing(UnixHTTP("localhost",timeout=2)) as c:
        c.request("GET",path,headers={"Connection":"close"})
        r=c.getresponse()
        if r.status!=200:
            raise ValueError("control not ready")
        body=r.read(65537)
        if len(body)>65536:
            raise ValueError("control response too large")
        return json.loads(body)

def backend_pid():
    r=call("systemctl","show",BACKEND,"-p","PrivateNetwork","-p","MainPID").stdout
    d=dict(l.split("=",1) for l in r.splitlines() if "=" in l)
    if d.get("PrivateNetwork")!="yes":
        return None
    p=int(d.get("MainPID","0"))
    if p<=1 or nsid(p)==nsid():
        return None
    return p

def vpn_ready(pid):
    try:
        if local_json("/vpn/status").get("connected") is not True:
            return False
        wanted=str(ipaddress.IPv4Interface(local_json("/vpn/tunconf")["ip"]).ip)
        info=links(TUN,pid)
        if not info or "UP" not in info.get("flags",[]):
            return False
        r=ip("-j","-4","addr","show","dev",TUN,pid=pid)
        return any(a.get("local")==wanted for v in json.loads(r.stdout) for a in v.get("addr_info",[]))
    except (OSError,ValueError,RuntimeError,KeyError,http.client.HTTPException):
        return False

class Egress:
    def __init__(self):
        self.pid=None
        self.namespace=None
        self.ready=False
    def setup_host(self):
        # The permanent per-mark fence precedes all setup. If service stops
        # or never starts, Mihomo's interface binding plus this fence fail closed.
        assert_no_address_conflict()
        ensure_table_empty(HOST_TABLE,HOST_IF)
        add_rule(FENCE_PREF,["fwmark",hex(MARK)+"/"+hex(MARK_MASK)],["prohibit"])
        add_rule(PREF,["fwmark",hex(MARK)+"/"+hex(MARK_MASK)],["lookup",str(HOST_TABLE)])
        ensure_nft("inet",HOST_NFT,f'''
 chain output_gate {{
 type filter hook output priority filter; policy accept;
 meta mark & {MARK_MASK} == {MARK} meta nfproto ipv6 drop
 meta mark & {MARK_MASK} == {MARK} oifname != "{HOST_IF}" drop
 }}''')
        remove_owned_link()
    def attach(self,pid):
        if nsid(pid)==nsid():
            raise RuntimeError("LaLune namespace not isolated")
        self.detach()
        self.pid,self.namespace=pid,nsid(pid)
        assert_no_address_conflict(pid)
        ensure_table_empty(VPN_TABLE,TUN,pid)
        if links(HOST_IF) is not None or links(PEER_IF,pid) is not None:
            raise RuntimeError("egress interface already exists")
        # Install the peer-side fence before creating the interface.
        add_rule(FENCE_PREF,["iif",PEER_IF],["prohibit"],pid)
        add_rule(PREF,["iif",PEER_IF],["lookup",str(VPN_TABLE)],pid)
        ensure_nft("inet",PEER_NFT,f'''
 chain forward_gate {{
 type filter hook forward priority filter; policy accept;
 iifname "{PEER_IF}" meta nfproto ipv6 drop
 iifname "{PEER_IF}" ip saddr != {HOST_IP} drop
 iifname "{PEER_IF}" oifname != "{TUN}" drop
 oifname "{PEER_IF}" iifname != "{TUN}" drop
 oifname "{PEER_IF}" ct state != {{ established, related }} drop
 }}''',pid)
        ensure_nft("ip",NAT_NFT,f'''
 chain post {{
 type nat hook postrouting priority srcnat - 1; policy accept;
 iifname "{PEER_IF}" oifname "{TUN}" ip saddr {HOST_IP} masquerade
 }}''',pid)
        call("sysctl","-w","net.ipv4.ip_forward=1",pid=pid)
        ip("link","add",HOST_IF,"type","veth","peer","name",PEER_IF)
        ip("link","set","dev",HOST_IF,"alias",ALIAS)
        ip("link","set","dev",PEER_IF,"alias",ALIAS)
        ip("link","set","dev",PEER_IF,"netns",str(pid))
        if nsid(pid)!=self.namespace:
            raise RuntimeError("backend namespace changed")
        for n,p,address in ((HOST_IF,None,HOST_IP),(PEER_IF,pid,PEER_IP)):
            ip("link","set","dev",n,"mtu",str(MTU),pid=p)
            ip("addr","add",address+"/30","dev",n,pid=p)
            ip("link","set","dev",n,"up",pid=p)
        ip("-4","route","replace","default","via",PEER_IP,"dev",HOST_IF,"table",str(HOST_TABLE))
    def set_ready(self,ready):
        if self.pid is None:
            return
        if nsid(self.pid)!=self.namespace:
            raise RuntimeError("backend namespace changed")
        r=routes(VPN_TABLE,self.pid)
        if any(x.get("dst","default")!="default" or x.get("dev")!=TUN for x in r):
            raise RuntimeError("reserved VPN route table modified")
        if ready:
            if not r:
                ip("-4","route","add","default","dev",TUN,"table",str(VPN_TABLE),pid=self.pid)
        elif r:
            ip("-4","route","del","default","dev",TUN,"table",str(VPN_TABLE),pid=self.pid)
        if self.ready!=ready:
            print("LaLune TUN egress "+("ready" if ready else "blocked"),flush=True)
        self.ready=ready
    def detach(self):
        # Never remove host-side fence. Deleting our host veth automatically
        # removes peer and host route. Stale namespace-only guards are harmless.
        remove_owned_link()
        if self.pid is not None:
            try:
                if nsid(self.pid)==self.namespace:
                    self.set_ready(False)
            except (OSError,RuntimeError):
                pass
        self.pid=None
        self.namespace=None
        self.ready=False
    def serve(self):
        self.setup_host()
        try:
            while True:
                try:
                    p=backend_pid()
                    if p is None:
                        self.detach()
                    else:
                        if p!=self.pid or nsid(p)!=self.namespace or links(HOST_IF) is None:
                            self.attach(p)
                        self.set_ready(vpn_ready(p))
                except (OSError,RuntimeError,ValueError) as e:
                    print("LaLune TUN egress blocked:",str(e),flush=True)
                    self.detach()
                time.sleep(1)
        finally:
            self.detach()

def main():
    if os.geteuid()!=0:
        raise SystemExit("root required")
    def stop(*_):raise KeyboardInterrupt
    fd=os.open("/run/lock/lalune-tun-egress.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise RuntimeError("unsafe egress lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
        try:Egress().serve()
        except KeyboardInterrupt:pass
    finally:
        os.close(fd)

if __name__=="__main__":
    main()
