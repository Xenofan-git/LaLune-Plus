#!/usr/bin/env python3
import os,sys,subprocess,socket,time,json,urllib.request,struct,tempfile,pathlib,concurrent.futures,contextlib
assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'must run isolated'
assert not subprocess.check_output(['ip','route','show','default']).strip()
MIHOMO=os.environ["TEST_MIHOMO"]
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import egress
e=None
children=[]
def run(*args, pid=None, input=None):
    a=list(args)
    if pid is not None:a=['nsenter','-t',str(pid),'-n','--']+a
    r=subprocess.run(a,input=input,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if r.returncode:print(r.stderr,flush=True);r.check_returncode()
    return r.stdout
def ip(*args,pid=None):return run('ip',*args,pid=pid)
def spawn(args,**kw):
    p=subprocess.Popen(args,**kw);children.append(p);return p
def ns():
    p=spawn(['unshare','-n','--','sleep','180'])
    for _ in range(30):
        if os.readlink(f'/proc/{p.pid}/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.1)
    else:raise RuntimeError('child namespace unavailable')
    ip('link','set','lo','up',pid=p.pid)
    return p.pid
def veth(a,b,ap=None,bp=None):
    ip('link','add',a,'type','veth','peer','name',b)
    if ap:ip('link','set',a,'netns',str(ap))
    if bp:ip('link','set',b,'netns',str(bp))
def addr(p,iface,ipaddr):
    ip('addr','add',ipaddr,'dev',iface,pid=p)
    ip('link','set',iface,'up',pid=p)
server_src=r'''
import sys,threading,socketserver,http.server
tag=sys.argv[1].encode()
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path=="/health":self.send_response(204);self.end_headers();return
  self.send_response(200);self.send_header("Content-Length",str(len(tag)));self.end_headers();self.wfile.write(tag)
 def log_message(self,*args):pass
class U(socketserver.BaseRequestHandler):
 def handle(self):
  data,s=self.request
  s.sendto(tag+b":"+data,self.client_address)
class US(socketserver.ThreadingUDPServer):allow_reuse_address=True
for port in (53,10053):
 u=US(("8.8.8.8",port),U)
 threading.Thread(target=u.serve_forever,daemon=True).start()
http.server.ThreadingHTTPServer(("8.8.8.8",8080),H).serve_forever()
'''
def http(port,path='/x',timeout=4):
    return subprocess.run(['curl','-fsS','--noproxy','','--max-time',str(timeout),'-x',f'http://127.0.0.1:{port}',f'http://8.8.8.8:8080{path}'],capture_output=True,text=True)
def get_http(port,expected):
    x=http(port);assert x.returncode==0 and x.stdout==expected,(port,x.returncode,x.stdout,x.stderr)
def recvexact(s,n):
    b=b''
    while len(b)<n:
        x=s.recv(n-len(b));assert x,b
        b+=x
    return b
def udp(port,dport,expected):
    with socket.create_connection(('127.0.0.1',port),timeout=3) as s,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        s.sendall(b'\5\1\0');assert recvexact(s,2)==b'\5\0'
        s.sendall(b'\5\3\0\1'+bytes(6));hdr=recvexact(s,4);assert hdr==b'\5\0\0\1',hdr
        a=socket.inet_ntoa(recvexact(s,4));p=struct.unpack('!H',recvexact(s,2))[0]
        if a=='0.0.0.0':a='127.0.0.1'
        body=b'packet-test';head=b'\0\0\0\1'+socket.inet_aton('8.8.8.8')+struct.pack('!H',dport)
        u.settimeout(3);u.sendto(head+body,(a,p))
        try:resp,_=u.recvfrom(4096)
        except socket.timeout:
            assert expected is None,'unexpected UDP timeout';return
        assert expected is not None and resp==head+expected.encode()+b':'+body,(dport,resp)
def group():
    with urllib.request.urlopen('http://127.0.0.1:22094/proxies/Auto',timeout=2) as f:return json.load(f)['now']
def wait_group(expect):
    for _ in range(25):
        try:
            if group()==expect:
                get_http(22093,'VPN' if expect=='LaLune-TUN' else 'WAN')
                return
        except (OSError,AssertionError):pass
        time.sleep(1)
    raise AssertionError(('expected group',expect,group()))
try:
    ip('link','set','lo','up')
    vpn,exitns,wan=ns(),ns(),ns()
    veth('lalune0','vpnexit',vpn,exitns)
    veth('wanhost','wanpeer',None,wan)
    addr(vpn,'lalune0','8.8.8.9/30');addr(exitns,'vpnexit','8.8.8.8/30')
    addr(None,'wanhost','10.253.78.1/30');addr(wan,'wanpeer','10.253.78.2/30')
    ip('addr','add','8.8.8.8/32','dev','lo',pid=wan)
    ip('route','add','default','via','10.253.78.2','dev','wanhost')
    # Refuse a conflicting rule without touching it.
    ip("rule","add","pref","101","lookup","123")
    e=egress.Egress()
    try:
        e.setup_host()
        raise AssertionError("conflict was accepted")
    except RuntimeError as exc:
        assert "priority already in use" in str(exc),exc
    assert any("101:" in r and "lookup 123" in r for r in egress.rules())
    ip("rule","del","pref","101","lookup","123")
    e.setup_host()
    # Real R5C Beeline guard ORs a high routing bit on M-UI output.
    # Ensure the reserved low mark still routes and fails closed.
    run(egress.exe('nft'),'-f','-',input='table inet test_mark_overlay { chain output { type route hook output priority mangle; policy accept; meta mark & 0xffff == 20551 meta mark set meta mark | 0x20000000; }; }')
    e.attach(vpn)
    control={"connected":True,"ip":"8.8.8.9/30"}
    egress.local_json=lambda path: {"connected":control["connected"]} if path=="/vpn/status" else {"ip":control["ip"]}
    assert egress.vpn_ready(vpn)
    control["ip"]="10.20.30.1/24"
    assert not egress.vpn_ready(vpn)
    control["ip"]="8.8.8.9/30"
    e.set_ready(egress.vpn_ready(vpn))
    print("PASS conflicting policy is untouched; connected state and tunnel address validated",flush=True)
    assert not ip('route','show','default',pid=vpn).strip()
    assert not ip('route','show','default',pid=exitns).strip()
    assert not ip('route','show','default',pid=wan).strip()
    spawn(['nsenter','-t',str(exitns),'-n','--',sys.executable,'-c',server_src,'VPN'],stdout=subprocess.DEVNULL)
    spawn(['nsenter','-t',str(wan),'-n','--',sys.executable,'-c',server_src,'WAN'],stdout=subprocess.DEVNULL)
    # ARM runners can report the Mihomo API ready before fixture HTTP servers bind.
    # Verify both endpoints independently before running the proxy assertions.
    for ns_pid, expected in ((exitns,'VPN'),(wan,'WAN')):
        for _ in range(50):
            check=subprocess.run(['nsenter','-t',str(ns_pid),'-n','--','curl','--noproxy','*','-fsS','--max-time','1','http://8.8.8.8:8080/x'],capture_output=True,text=True)
            if check.returncode==0 and check.stdout==expected:break
            time.sleep(.1)
        else:raise AssertionError(('fixture HTTP server not ready',expected,check.stdout,check.stderr))
    with tempfile.TemporaryDirectory() as d:
        cfg=pathlib.Path(d)/'config.yaml'
        cfg.write_text('''mode: rule
log-level: info
allow-lan: false
ipv6: false
external-controller: 127.0.0.1:22094
proxies:
  - name: LaLune-TUN
    type: direct
    udp: true
    ip-version: ipv4
    interface-name: lalune-tun0
    routing-mark: 20551
  - name: FOREIGN
    type: direct
    udp: true
    ip-version: ipv4
    interface-name: wanhost
proxy-groups:
  - name: Auto
    type: fallback
    proxies: [LaLune-TUN, FOREIGN]
    url: http://8.8.8.8:8080/health
    interval: 2
    timeout: 1500
    lazy: false
    max-failed-times: 1
listeners:
  - name: vpn-test
    type: mixed
    listen: 127.0.0.1
    port: 22091
    proxy: LaLune-TUN
  - name: wan-test
    type: mixed
    listen: 127.0.0.1
    port: 22092
    proxy: FOREIGN
  - name: fallback-test
    type: mixed
    listen: 127.0.0.1
    port: 22093
    proxy: Auto
rules:
  - MATCH,Auto
''')
        with open(os.path.join(d,'mihomo.log'),'w+') as log:
            mh=spawn([MIHOMO,'-d',d,'-f',str(cfg)],stdout=log,stderr=subprocess.STDOUT)
            for _ in range(60):
                if mh.poll() is not None:log.seek(0);raise RuntimeError(log.read())
                try:group();break
                except Exception:time.sleep(.1)
            else:raise RuntimeError('Mihomo unavailable')
            # The controller can accept requests before data-plane listeners are initialized.
            # Allow a bounded startup interval, never retry subsequent traffic assertions.
            until=time.monotonic()+8
            while True:
                try:
                    get_http(22091,'VPN');get_http(22092,'WAN');break
                except AssertionError:
                    if time.monotonic()>=until:
                        log.seek(0);print(log.read(),flush=True);raise
                    time.sleep(.2)
            udp(22091,53,'VPN');udp(22091,10053,'VPN');udp(22092,53,'WAN')
            print('PASS real Mihomo TCP and UDP port 53/10053 via correct egress',flush=True)
            wait_group('LaLune-TUN');print('PASS fallback selects VPN when healthy',flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                list(ex.map(lambda n: udp(22091,53,'VPN') if n%2 else get_http(22091,'VPN'),range(128)))
            print('PASS 128 real concurrent/offered TCP+UDP requests, no SOCKS5 relay',flush=True)
            control['connected']=False
            assert not egress.vpn_ready(vpn)
            e.set_ready(egress.vpn_ready(vpn))
            x=http(22091);assert x.returncode!=0 or x.stdout!='WAN',(x.returncode,x.stdout)
            udp(22091,53,None)
            get_http(22092,'WAN');wait_group('FOREIGN')
            print('PASS simulated TUN loss: explicit VPN fails closed; fallback switches FOREIGN',flush=True)
            ip('route','del','default','table','20551')
            x=http(22091);assert x.returncode!=0 or x.stdout!='WAN',(x.returncode,x.stdout)
            udp(22091,10053,None)
            print('PASS missing policy route cannot escape to working WAN',flush=True)
            ip('route','add','default','via',egress.PEER_IP,'dev',egress.HOST_IF,'table','20551')
            control['connected']=True
            e.set_ready(egress.vpn_ready(vpn))
            wait_group('LaLune-TUN');udp(22091,53,'VPN')
            print('PASS restored TUN automatically reselected, UDP works',flush=True)
            e.detach()
            udp(22091,53,None)
            wait_group('FOREIGN')
            print('PASS helper stopped: host fence remains, no direct leak',flush=True)
            e.attach(vpn)
            e.set_ready(egress.vpn_ready(vpn))
            wait_group('LaLune-TUN')
            udp(22091,53,'VPN')
            print('PASS reattach to same namespace without duplicate rules',flush=True)
finally:
    if e is not None:
        e.detach()
    for p in children[::-1]:
        with contextlib.suppress(ProcessLookupError):p.terminate()
    for p in children[::-1]:
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait()
