import json,base64,subprocess,os,sys,time,socket,tempfile
from concurrent.futures import ThreadPoolExecutor

batch=os.environ.get("BATCH","default")
jf=os.environ.get("JOBS_FILE","jobs_%s.json"%batch)
if not os.path.exists(jf): jf="jobs.json"
raw=json.load(open(jf))
jobs=raw.get("jobs",raw) if isinstance(raw,dict) else raw

def do_portscan(j):
    host=j["host"]; ports=j.get("ports") or list(range(int(j.get("start",1)),int(j.get("end",1))+1))
    to=float(j.get("timeout",1.2)); n=int(j.get("threads",200))
    def one(p):
        try:
            s=socket.create_connection((host,int(p)),timeout=to); s.settimeout(max(0.4,to))
            data=b''
            try: data=s.recv(160)
            except Exception: pass
            if not data and j.get("http_probe",True):
                try:
                    s.sendall(b'GET / HTTP/1.0\r\nHost: %s\r\n\r\n'%host.encode()); s.settimeout(1.0); data=s.recv(200)
                except Exception: pass
            try: s.close()
            except Exception: pass
            return {"port":int(p),"banner_hex":data[:160].hex(),"banner":data[:120].decode('utf-8','replace')}
        except Exception:
            return None
    out=[]
    with ThreadPoolExecutor(max_workers=n) as ex:
        for r in ex.map(one, ports):
            if r: out.append(r)
    return json.dumps({"host":host,"scanned":len(ports),"open":sorted(out,key=lambda x:x["port"])},ensure_ascii=False).encode()

def do_http(j):
    url=j["url"]; method=j.get("method","GET").upper(); hdrs=j.get("headers") or {}
    timeout=int(j.get("timeout",20))
    base=tempfile.mktemp(prefix="h_",dir="/tmp"); hpath,bpath=base+".hdr",base+".body"
    cmd=["curl","-sS","-k","-m",str(timeout),"-X",method,"-D",hpath,"-o",bpath,"-w","%{http_code}|%{remote_ip}|%{time_total}"]
    if j.get("http11"): cmd.insert(1,"--http1.1")
    if j.get("follow",True): cmd.append("-L")
    if j.get("compressed",True): cmd.append("--compressed")
    for k,v in hdrs.items(): cmd+=["-H",f"{k}: {v}"]
    cmd.append(url)
    try: p=subprocess.run(cmd,capture_output=True,timeout=timeout+15); out=p.stdout.decode('utf-8','replace').strip()
    except Exception as e: out='000|||'+repr(e)[:100]
    hdr=open(hpath,'rb').read(16000).decode('utf-8','replace') if os.path.exists(hpath) else ''
    body=open(bpath,'rb').read() if os.path.exists(bpath) else b''
    for f in (hpath,bpath):
        try: os.remove(f)
        except Exception: pass
    return json.dumps({"http_code":out,"hdr":hdr,"body_b64":base64.b64encode(body[:200000]).decode()},ensure_ascii=False).encode()


def do_tcp(j):
    host=j["host"]; port=int(j["port"]); to=float(j.get("timeout",8))
    out={}
    slp=int(j.get("sleep_ms",0))
    if slp: time.sleep(slp/1000.0)
    try:
        s=socket.create_connection((host,port),timeout=to); s.settimeout(float(j.get("read_timeout",3)))
        pay=bytes.fromhex(j.get("payload_hex","")) if j.get("payload_hex") else b""
        if pay: s.sendall(pay)
        t0=time.time(); d=b""; state="timeout"
        try:
            d=s.recv(int(j.get("max_read",4096)))
            state="eof" if d==b"" else "data"
        except Exception as e: state="timeout"
        out={"connected":True,"state":state,"elapsed":round(time.time()-t0,2),"resp_hex":d.hex(),"resp":d[:500].decode('utf-8','replace')}
        s.close()
    except Exception as e:
        out={"error":repr(e)[:200]}
    return json.dumps(out,ensure_ascii=False).encode()

def do_tls(j):
    import ssl
    host=j["host"]; port=int(j["port"]); to=float(j.get("timeout",8))
    out={}
    try:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s=socket.create_connection((host,port),timeout=to); s.settimeout(to)
        t=ctx.wrap_socket(s,server_hostname=j.get("sni") or None)
        der=t.getpeercert(binary_form=True)
        import hashlib
        out={"tls":t.version(),"cipher":t.cipher()[0],"cert_sha256":hashlib.sha256(der).hexdigest(),"cert_len":len(der)}
        t.close()
    except Exception as e:
        out={"error":repr(e)[:200]}
    return json.dumps(out,ensure_ascii=False).encode()

ip,_=(subprocess.run(["curl","-sS","-m","10","https://api.ipify.org"],capture_output=True).stdout.decode(),'')
res={"batch":batch,"runner_ip":ip.strip(),"ts":int(time.time()),"count":len(jobs),"results":[]}
for j in jobs:
    typ=j.get("type","http"); max_body=int(j.get("max_body",400000))
    try:
        if typ=="portscan": body=do_portscan(j)
        elif typ=="tcp": body=do_tcp(j)
        elif typ=="tls": body=do_tls(j)
        else: body=do_http(j)
    except Exception as e:
        body=json.dumps({"error":repr(e)[:200]}).encode()
    if len(body)>max_body: body=body[:max_body]
    res["results"].append({"seq":j.get("seq"),"type":typ,"body_len":len(body),"body_b64":base64.b64encode(body).decode()})
open("results/"+batch+".json","w").write(json.dumps(res,ensure_ascii=False))
print("DONE",batch,len(jobs))
