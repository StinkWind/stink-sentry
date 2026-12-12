"""Alert-only detection helpers. No individual IP queries; no file uploads."""
import ipaddress
import re
import json
import time
import urllib.request
import os
import subprocess
import tempfile
from pathlib import Path

HOME=Path.home()
STATE=Path(os.environ.get("XDG_STATE_HOME", HOME/".local/state"))/"stink-sentry"
MAX_AGE=93600

def read(name,default):
    try: return json.loads((STATE/name).read_text())
    except (OSError,ValueError): return default

def write(name,data):
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix="."+name+".",dir=STATE)
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(data,f,ensure_ascii=True,separators=(",",":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,STATE/name)
        dfd=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def parse_feed(raw,version):
    rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
    nets=[]
    for row in rows:
        if "cidr" in row:
            n=ipaddress.ip_network(row["cidr"],strict=True)
            if n.version!=version: raise ValueError("wrong address family")
            nets.append(str(n))
    meta=rows[-1]
    stamp=float(meta["timestamp"])
    if not nets or not 0<=time.time()-stamp<=MAX_AGE: raise ValueError("empty or stale feed")
    return nets,meta

def update():
    data=read("drop.json",{})
    failures=[]
    for v in (4,6):
        try:
            url=f"https://www.spamhaus.org/drop/drop_v{v}.json"
            with urllib.request.urlopen(url,timeout=15) as r:
                if not r.url.startswith("https://www.spamhaus.org/"): raise ValueError("unexpected redirect")
                raw=r.read(2_000_001)
            if len(raw)>2_000_000: raise ValueError("oversized feed")
            nets,meta=parse_feed(raw.decode(),v)
            data[str(v)]={"nets":nets,"metadata":meta}
        except (OSError,ValueError,KeyError,IndexError) as e:
            failures.append(f"IPv{v}: {type(e).__name__}")
    write("drop.json",data)
    write("feed-health.json",{"epoch":time.time(),"failures":failures})
    print("DROP:",sum(len(x["nets"]) for x in data.values()),"cached ranges;",", ".join(failures) or "both feeds current")
    if failures: raise SystemExit(1)

class Drop:
    def __init__(self,source=None):
        self.source=source if source is not None else STATE/"drop.json"
        self.mtime=None
        self.feeds={}
    def check(self,peers):
        try: m=self.source.stat().st_mtime_ns
        except OSError: m=None
        if m!=self.mtime:
            self.mtime=m; self.feeds={}
            try: cached=json.loads(self.source.read_text())
            except (OSError,ValueError): cached={}
            for v,x in cached.items():
                try:
                    self.feeds[int(v)]=(float(x["metadata"]["timestamp"]),[ipaddress.ip_network(n) for n in x["nets"]])
                except (ValueError,KeyError,TypeError): pass
        active={v:nets for v,(stamp,nets) in self.feeds.items() if 0<=time.time()-stamp<=MAX_AGE}
        status=" / ".join(f"v{v}: {len(active[v])}" if v in active else f"v{v}: stale/missing" for v in (4,6))
        hits=[]
        for peer in peers:
            try:
                addr=peer.rsplit(" ",1)[-1].rsplit(":",1)[0].strip("[]").split("%",1)[0]
                ip=ipaddress.ip_address(addr)
                if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped: ip=ip.ipv4_mapped
                if ip.is_global and any(ip in n for n in active.get(ip.version,[])): hits.append(peer)
            except ValueError: pass
        return status,hits

def audit(cursor):
    args=["journalctl","-q","--no-pager","-o","json","_TRANSPORT=audit"]
    args+=["--after-cursor",cursor,"-n","+200"] if cursor else ["-n","0","--show-cursor"]
    # A fresh collector starts at the tail; don't replay historic events.
    if not cursor: args=["journalctl","-q","--no-pager","-o","json","_TRANSPORT=audit","-n","1"]
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=5)
        if p.returncode: return cursor,[],"unavailable"
        hits=[]
        original=cursor
        count=0
        for line in p.stdout.splitlines():
            if not line.startswith("{"): continue
            d=json.loads(line)
            count+=1
            previous=cursor
            cursor=d.get("__CURSOR",cursor)
            if previous is None: continue
            kind=d.get("_AUDIT_TYPE_NAME","")
            res=str(d.get("AUDIT_FIELD_RES","")).lower()
            key=str(d.get("AUDIT_FIELD_KEY","")).strip('"')
            if not key:
                match=re.search(r'\bkey="?((?:sentry_)[a-z_]+)"?(?=\s|$)',str(d.get("MESSAGE","")))
                key=match.group(1) if match else ""
            if kind in ("AVC","USER_AVC") or (kind in ("USER_AUTH","USER_LOGIN","USER_ACCT") and res in ("failed","failure","no")) or key.startswith("sentry_"):
                # Do not copy raw audit payloads, command lines, or credentials.
                hits.append(f"{kind} {key} {d.get('AUDIT_FIELD_COMM','')}"[:180].strip())
        return cursor,hits,("backlog / draining" if count>=200 else "journal readable") if cursor else "no visible entries"
    except (OSError,ValueError,subprocess.TimeoutExpired): return locals().get("original",cursor),[],"unavailable"

def scan_result(p):
    hits=[]; limits=[]; errors=[]
    for line in p.stdout.splitlines():
        if line.endswith(" FOUND"):
            signature = line[:-6].rpartition(": ")[2]
            if signature.startswith(("Heuristics.Limits.", "Heuristics.Encrypted.")):
                limits.append(line[:500])
            else: hits.append(line[:500])
        elif line.endswith(" ERROR"): errors.append(line[:500])
    counts={}
    for line in p.stdout.splitlines():
        m=re.match(r"^(Scanned files|Infected files|Total errors):\s*(\d+)",line)
        if m: counts[m[1]]=int(m[2])
    if p.stderr.strip(): errors.append("Scanner emitted diagnostics; inspect service journal.")
    if counts.get("Total errors",0): errors.append("Scanner reported file errors.")
    if not counts.get("Scanned files"): errors.append("No files confirmed scanned.")
    if p.returncode not in (0,1): errors.append("Scanner exit failure.")
    reported=counts.get("Infected files",0)
    unresolved=(p.returncode==1 and not hits and not limits) or reported>len(hits)+len(limits)
    if unresolved:
        errors.append("Unresolved detection: scanner exit/summary disagrees with parsed results.")
        hits.append("Unresolved scanner detection; review scanner output and repeat scan.")
    if p.returncode==0 and (hits or limits):
        errors.append("Scanner exit status disagrees with detection output.")
    return {"state":"unresolved detection / review" if unresolved else "signature match" if hits else "partial / errors" if errors or limits else "no signatures matched",
            "hits":hits[:500],"limits":limits[:500],"errors":errors[:100],
            "hit_count":len(hits),"limit_count":len(limits),"error_count":len(errors),
            "unresolved":bool(unresolved),"scanned":counts.get("Scanned files",0)}

def scan():
    roots=[p for p in (HOME/"Downloads",HOME/".local/bin") if p.is_dir() and not p.is_symlink()]
    previous=read("scan.json",{})
    start=time.time()
    write("scan.json",{**previous,"started":start,"state":"scanning"})
    if not roots:
        write("scan.json",{**previous,"attempt":start,"state":"no scan roots"})
        raise SystemExit(1)
    args=["clamscan","--recursive","--infected","--follow-dir-symlinks=0","--follow-file-symlinks=0",
          "--max-filesize=100M","--max-scansize=200M","--max-scantime=20000","--alert-exceeds-max=yes",
          "--alert-encrypted=yes","--fail-if-cvd-older-than=2",*map(str,roots)]
    try:
        p=subprocess.run(args,capture_output=True,text=True,errors="replace",timeout=300,env={**os.environ,"LC_ALL":"C"})
        result=scan_result(p)
        if p.returncode not in (0,1) or result["errors"] or result["limits"]:
            result["hits"]=list(dict.fromkeys(previous.get("hits",[])+result["hits"]))[:500]
            result["hit_count"]=max(len(result["hits"]),result["hit_count"],previous.get("hit_count",0))
            if result["hits"] and not result.get("unresolved"): result["state"]="signature match / review"
        complete = p.returncode in (0, 1) and not result["errors"] and not result["limits"]
        result.update(epoch=time.time(),started=start,roots=[str(x) for x in roots],last_complete=time.time() if complete else previous.get("last_complete",0))
        write("scan.json",result)
        print(result["state"],"matches",result["hit_count"],"limits",result["limit_count"],"errors",result["error_count"],"scanned",result["scanned"])
        if p.returncode not in (0,1): raise SystemExit(1)
    except (OSError,subprocess.TimeoutExpired):
        write("scan.json",{**previous,"attempt":time.time(),"state":"scan failed / timed out"})
        raise SystemExit(1)

def transmission_ready(now=None):
    now=time.time() if now is None else now
    state=read("transmission.json",{})
    try:
        return 0<=now-state.get("pulse",0)<=35 and state.get("delivery")!="display unconfirmed"
    except (AttributeError,TypeError):
        return False

def heartbeat():
    snapshot=read("snapshot.json",{})
    now=time.time()
    last=snapshot.get("status",{}).get("epoch",0)
    old=read("heartbeat.json",{})
    checks=(
        ("notified",not 0<=now-last<=45,"WATCHDOG SIGNAL LOST","Collector heartbeat is missing or stale."),
        ("transport_notified",snapshot.get("transmission_enabled",False) and not transmission_ready(now),
         "ALERT TRANSPORT OFFLINE","Independent alert worker is missing or stale. Open SENTRY for review.")
    )
    changed=False
    for key,degraded,title,message in checks:
        if degraded and not old.get(key):
            try:
                p=subprocess.run(["notify-send","-u","critical","-a","STINK.SENTRY",title,message],timeout=5)
                old[key]=p.returncode==0
            except (OSError,subprocess.SubprocessError):
                old[key]=False
            changed=True
        elif not degraded and old.get(key):
            old[key]=False
            changed=True
    if changed:
        old["epoch"]=now
        write("heartbeat.json",old)

if __name__=="__main__":
    import sys
    if sys.argv[1]=="update": update()
    elif sys.argv[1]=="scan": scan()
    elif sys.argv[1]=="heartbeat": heartbeat()
