import json,base64,subprocess,os,sys,time,socket,ssl,tempfile,re

batch=os.environ.get("BATCH","default")
jf=os.environ.get("JOBS_FILE","jobs_%s.json"%batch)
if not os.path.exists(jf): jf="jobs.json"
raw=json.load(open(jf))
jobs=raw.get("jobs",raw) if isinstance(raw,dict) else raw

def conn(host,port,to,tls=False,sni=None):
    s=socket.create_connection((host,int(port)),timeout=to)
    if tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        s=ctx.wrap_socket(s,server_hostname=sni or host)
    return s

def rd_resp(s,to,maxb=65536):
    """Read a SMTP/IMAP-ish response. For SMTP: returns after a line 'Nxx ' (multi-line 'Nxx-' continued)."""
    buf=b""; t0=time.time(); s.settimeout(max(0.3,to))
    while time.time()-t0<to and len(buf)<maxb:
        try: c=s.recv(8192)
        except Exception: break
        if not c: break
        buf+=c
        lines=buf.split(b"\n")
        if len(lines)>=2:
            # check if last complete line is final (not '-')
            last=lines[-2].rstrip(b"\r")
            if re.match(rb'^\d{3} ', last): break
    return buf

def do_smtp_rcpt(j):
    host=j["host"]; port=int(j.get("port",25)); to=float(j.get("timeout",8))
    out={"host":host,"port":port,"steps":[],"rcpt":[]}
    try:
        s=conn(host,port,to); s.settimeout(to)
        g=rd_resp(s,to); out["greet"]=g[:300].decode("utf-8","replace").strip()
        helo=j.get("helo","mx.czech.farm")
        s.sendall(("EHLO "+helo+"\r\n").encode()); e=rd_resp(s,to)
        out["ehlo"]=e[:1200].decode("utf-8","replace")
        mf=j.get("mail_from","noreply@m.blob.team")
        s.sendall(("MAIL FROM:<"+mf+">\r\n").encode()); m=rd_resp(s,to)
        out["mail_from"]=m[:200].decode("utf-8","replace").strip()
        for r in j.get("rcpts",[]):
            s.sendall(("RCPT TO:<"+r+">\r\n").encode()); rr=rd_resp(s,to)
            t=rr[:300].decode("utf-8","replace").strip().replace("\r\n"," | ")
            out["rcpt"].append({"to":r,"resp":t})
            time.sleep(float(j.get("gap",0.05)))
        try:
            s.sendall(b"QUIT\r\n"); rd_resp(s,2)
        except Exception: pass
        s.close()
    except Exception as e:
        out["error"]=repr(e)[:200]
    return json.dumps(out,ensure_ascii=False).encode()

def do_imap(j):
    host=j["host"]; port=int(j.get("port",993)); to=float(j.get("timeout",10))
    out={"host":host,"port":port,"steps":[]}
    try:
        s=conn(host,port,to,tls=j.get("tls",True),sni=j.get("sni") or "imap.blob.team"); s.settimeout(to)
        def rresp(w):
            buf=b""; s.settimeout(w); t0=time.time()
            while time.time()-t0<w:
                try: c=s.recv(8192)
                except Exception: break
                if not c: break
                buf+=c
                if re.search(rb'\r?\n(OK|NO|BAD|BYE)\b', buf, re.I): break
            return buf
        g=rresp(5); out["greet"]=g[:300].decode("utf-8","replace")
        if j.get("user"):
            q=lambda v:'"'+v.replace('\\','\\\\').replace('"','\\"')+'"'
            s.sendall(("a1 LOGIN %s %s\r\n"%(q(j["user"]),q(j["password"]))).encode())
            r=rresp(to); out["login"]=r[:400].decode("utf-8","replace")
            out["ok"]=bool(re.search(rb'\r?\n?a1 OK', r, re.I))
            if out["ok"]:
                n=2
                for cmd in j.get("cmds",[]):
                    tag="a%d"%n; n+=1
                    s.sendall((tag+" "+cmd+"\r\n").encode()); rr=rresp(float(j.get("cmd_timeout",15)))
                    out["steps"].append({"tag":tag,"cmd":cmd[:200],"n":len(rr),"resp":rr[:6000].decode("utf-8","replace")})
        try:
            s.sendall(b"zz LOGOUT\r\n"); s.close()
        except Exception: pass
    except Exception as e:
        out["error"]=repr(e)[:200]
    return json.dumps(out,ensure_ascii=False).encode()

def do_stages(j):
    host=j["host"]; port=int(j["port"]); to=float(j.get("timeout",8))
    out={"host":host,"port":port,"stages":[]}
    try:
        s=conn(host,port,to,tls=j.get("tls",False),sni=j.get("sni")); s.settimeout(float(j.get("read_timeout",3)))
        for st in j.get("stages",[]):
            send=bytes.fromhex(st["hex"]) if st.get("hex") else (st.get("data","") or "").encode()
            if send: s.sendall(send)
            w=float(st.get("wait",1.0))
            buf=b""
            if w>0:
                s.settimeout(w); t0=time.time()
                while time.time()-t0<w and len(buf)<int(j.get("max_read",16384)):
                    try: c=s.recv(8192)
                    except Exception: break
                    if not c: break
                    buf+=c
            out["stages"].append({"sent":len(send),"n":len(buf),"resp":buf[:4000].decode("utf-8","replace")})
        try: s.close()
        except Exception: pass
    except Exception as e:
        out["error"]=repr(e)[:200]
    return json.dumps(out,ensure_ascii=False).encode()

def do_http(j):
    url=j["url"]; method=j.get("method","GET").upper(); hdrs=j.get("headers") or {}
    timeout=int(j.get("timeout",20))
    base=tempfile.mktemp(prefix="h_",dir="/tmp"); hpath,bpath=base+".hdr",base+".body"
    cmd=["curl","-sS","-k","-m",str(timeout),"-X",method,"-D",hpath,"-o",bpath,"-w","%{http_code}|%{remote_ip}|%{time_total}"]
    if j.get("resolve"): cmd+=["--resolve",f"{j['resolve_host']}:{j.get('resolve_port',443)}:{j['resolve']}"]
    if j.get("http11"): cmd.insert(1,"--http1.1")
    if j.get("path_as_is"): cmd.insert(1,"--path-as-is")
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

ip=''
try: ip=subprocess.run(["curl","-sS","-m","10","https://api.ipify.org"],capture_output=True).stdout.decode().strip()
except Exception: pass
res={"batch":batch,"runner_ip":ip,"ts":int(time.time()),"count":len(jobs),"results":[]}
for j in jobs:
    typ=j.get("type","http"); max_body=int(j.get("max_body",400000))
    try:
        if typ=="smtp_rcpt": body=do_smtp_rcpt(j)
        elif typ=="imap": body=do_imap(j)
        elif typ=="stages": body=do_stages(j)
        else: body=do_http(j)
    except Exception as e:
        body=json.dumps({"error":repr(e)[:200]}).encode()
    if len(body)>max_body: body=body[:max_body]
    res["results"].append({"seq":j.get("seq"),"type":typ,"body_len":len(body),"body_b64":base64.b64encode(body).decode()})
open("results/"+batch+".json","w").write(json.dumps(res,ensure_ascii=False))
print("DONE",batch,len(jobs))
