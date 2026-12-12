"""Narrow outbound enforcement. Fetch runs unprivileged; apply/check run separately."""
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT=Path("/var/lib/stink-sentry-defense")
CACHE=Path("/var/cache/stink-sentry-feed")
TABLE="stink_sentry"
MANUAL="stink_sentry_manual"
MAX_AGE=93600
NFT="/usr/bin/nft"

def read(path,default):
    try: return json.loads(path.read_text())
    except (OSError,ValueError): return default

def write(path,data):
    fd,tmp=tempfile.mkstemp(prefix=".sentry-",dir=path.parent)
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(data,f,separators=(",",":"))
            f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o644)
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def safe_network(value,version):
    if "%" in str(value): raise ValueError("scoped address")
    n=ipaddress.ip_network(value,strict=True)
    if (n.version!=version or n.prefixlen<(8 if version==4 else 16) or not n.is_global
        or not n.network_address.is_global or not n.broadcast_address.is_global or n.is_multicast
        or n.is_reserved or n.is_link_local):
        raise ValueError("unsafe range")
    return n

def parse(raw,version,now):
    rows=[json.loads(x) for x in raw.splitlines() if x.strip()]
    if not rows or any(not isinstance(x,dict) for x in rows): raise ValueError("invalid feed record")
    meta=rows[-1]
    if meta.get("type")!="metadata" or meta.get("records")!=len(rows)-1:
        raise ValueError("record count mismatch")
    stamp=float(meta["timestamp"])
    if not math.isfinite(stamp) or not 0<=now-stamp<MAX_AGE: raise ValueError("feed stale")
    if not 1<=len(rows)-1<=15000: raise ValueError("feed size")
    nets=list(ipaddress.collapse_addresses(safe_network(row["cidr"],version) for row in rows[:-1]))
    for n in nets: safe_network(str(n),version)
    return {"nets":[str(n) for n in nets],"metadata":meta}

def nft(args,source=None):
    return subprocess.run([NFT,*args],input=source,text=True,capture_output=True,timeout=15,check=True).stdout

def expected(data,now):
    out={}
    for v in (4,6):
        d=data.get(str(v),{})
        stamp=float(d.get("metadata",{}).get("timestamp",0))
        ttl=int(MAX_AGE-(now-stamp))
        if d and 0<ttl<=MAX_AGE:
            nets=[safe_network(x,v) for x in d["nets"]]
            if not 1<=len(nets)<=15000: raise ValueError("cache size")
            out[str(v)]=(nets,ttl)
    return out

def rule_script(data,now,replace=True):
    chunks=[f"destroy table inet {TABLE}",f"add table inet {TABLE}"] if replace else []
    counts={}
    active=expected(data,now)
    for v,kind in ((4,"ipv4_addr"),(6,"ipv6_addr")):
        name=f"drop{v}"
        chunks.append(f"add set inet {TABLE} {name} {{ type {kind}; flags interval,timeout; }}" if replace else f"flush set inet {TABLE} {name}")
        if str(v) not in active: continue
        nets,ttl=active[str(v)]
        counts[str(v)]=len(nets)
        for offset in range(0,len(nets),400):
            elems=", ".join(f"{n} timeout {ttl}s" for n in nets[offset:offset+400])
            chunks.append(f"add element inet {TABLE} {name} {{ {elems} }}")
    if replace:
        chunks += [f"add chain inet {TABLE} output {{ type filter hook output priority -5; policy accept; }}",
                   f'add rule inet {TABLE} output oifname "lo" return',
                   f"add rule inet {TABLE} output ct state established,related return",
                   f"add rule inet {TABLE} output fib daddr type local return",
                   f'add rule inet {TABLE} output ip daddr @drop4 counter reject comment "sentry-drop4"',
                   f'add rule inet {TABLE} output ip6 daddr @drop6 counter reject comment "sentry-drop6"']
    return "\n".join(chunks)+"\n",counts

def match(left,right,op="=="):
    return {"match":{"op":op,"left":left,"right":right}}

def verify(raw,data,now):
    entries=raw["nftables"]
    tables=[x["table"] for x in entries if "table" in x]
    chains=[x["chain"] for x in entries if "chain" in x]
    sets=[x["set"] for x in entries if "set" in x]
    rules=[x["rule"] for x in entries if "rule" in x]
    if any(set(x)-{"metainfo","table","chain","set","rule"} for x in entries):
        raise ValueError("unexpected table objects")
    if len(tables)!=1 or tables[0].get("family")!="inet" or tables[0].get("name")!=TABLE or tables[0].get("flags"):
        raise ValueError("table identity")
    if len(chains)!=1 or any(chains[0].get(k)!=v for k,v in {"family":"inet","table":TABLE,"name":"output","type":"filter","hook":"output","prio":-5,"policy":"accept"}.items()):
        raise ValueError("chain structure")
    if len(sets)!=2 or len(rules)!=5: raise ValueError("unexpected set/rule count")
    active=expected(data,now)
    families={}
    for v,kind in ((4,"ipv4_addr"),(6,"ipv6_addr")):
        name=f"drop{v}"
        selected=[x for x in sets if x.get("name")==name]
        if len(selected)!=1: raise ValueError("missing set")
        item=selected[0]
        if item.get("type")!=kind or item.get("family")!="inet" or item.get("table")!=TABLE or set(item.get("flags",[]))!={"interval","timeout"}:
            raise ValueError("set structure")
        nets,ttl=active.get(str(v),([],0))
        want={str(n) for n in nets}
        got=set()
        for row in item.get("elem",[]):
            e=row["elem"]; value=e["val"]
            if isinstance(value,dict):
                prefix=value["prefix"]; value=f"{prefix['addr']}/{prefix['len']}"
            n=str(safe_network(value,v))
            expiry=e.get("expires")
            if not isinstance(expiry,(int,float)) or expiry<=0 or expiry>ttl+15 or (ttl>30 and expiry<ttl-15):
                raise ValueError("set expiry mismatch")
            got.add(n)
        if got!=want or len(item.get("elem",[]))!=len(got): raise ValueError("set membership mismatch")
        stamp=data.get(str(v),{}).get("metadata",{}).get("timestamp",0)
        families[str(v)]={"ranges":len(got),"expires":stamp+MAX_AGE if stamp else 0,"active":bool(got)}
    base=[
      [match({"meta":{"key":"oifname"}},"lo"),{"return":None}],
      [match({"ct":{"key":"state"}},["established","related"],"in"),{"return":None}],
      [match({"fib":{"result":"type","flags":["daddr"]}},"local"),{"return":None}]]
    for i,r in enumerate(rules):
        if any(r.get(k)!=v for k,v in {"family":"inet","table":TABLE,"chain":"output"}.items()):
            raise ValueError("rule identity")
        if i<3 and (r.get("expr")!=base[i] or r.get("comment")): raise ValueError("exception rule mismatch")
    counters={}
    for i,v,proto,icmp in ((3,4,"ip","icmp"),(4,6,"ip6","icmpv6")):
        r=rules[i]; expr=r["expr"]
        if (r.get("comment")!=f"sentry-drop{v}" or len(expr)!=3
            or expr[0]!=match({"payload":{"protocol":proto,"field":"daddr"}},f"@drop{v}")
            or set(expr[1])!={"counter"} or expr[2]!={"reject":{"type":icmp,"expr":"port-unreachable"}}):
            raise ValueError("reject rule mismatch")
        count=expr[1]["counter"]["packets"]
        if type(count) is not int or count<0: raise ValueError("counter invalid")
        counters[str(v)]=count
    return families,counters

def live(data):
    return verify(json.loads(nft(["-j","list","table","inet",TABLE])),data,time.time())

WITNESS = Path("/var/cache/stink-sentry-witness")

def fetch(directory=CACHE):
    # This command is run under a dedicated dynamic UID with no capabilities.
    errors=[]; raw_feeds={}
    for v in (4,6):
        try:
            # A stale CDN response can survive ordinary cache revalidation.
            url=f"https://www.spamhaus.org/drop/drop_v{v}.json?sentry_refresh={time.time_ns()}"
            request=urllib.request.Request(url,headers={"Cache-Control":"no-cache","Pragma":"no-cache"})
            with urllib.request.urlopen(request,timeout=20) as r:
                if not r.url.startswith("https://www.spamhaus.org/"): raise ValueError("redirect")
                raw=r.read(2_000_001)
            if len(raw)>2_000_000: raise ValueError("feed too large")
            text=raw.decode(); parse(text,v,time.time())
            raw_feeds[str(v)]=text
        except (OSError,ValueError,KeyError,IndexError,TypeError) as e:
            errors.append(f"IPv{v}: {type(e).__name__}: {str(e)[:100]}")
    write(directory/"candidate.json",{"epoch":time.time(),"raw":raw_feeds,"errors":errors})
    print("Downloaded families",list(raw_feeds),"warnings",errors)

def candidates(directory=CACHE):
    # The lower-privilege downloader cannot supply nft commands. Read bounded regular data only.
    fd=os.open(directory/"candidate.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>4_500_000: raise ValueError("invalid candidate file")
        raw=f.read(4_500_001)
    if len(raw)>4_500_000: raise ValueError("candidate too large")
    d=json.loads(raw)
    if not isinstance(d,dict) or not isinstance(d.get("raw"),dict) or not isinstance(d.get("errors"),list): raise ValueError("invalid candidate structure")
    if not 0<=time.time()-float(d["epoch"])<600: raise ValueError("candidate not recent")
    return d

def load_ledger():
    try:
        ledger = json.loads((ROOT/"ledger.json").read_text())
        if not (isinstance(ledger, dict)
                and all(type(ledger.get(k)) is int and ledger[k] >= 0 for k in ("total", "evicted"))
                and isinstance(ledger.get("last"), dict)
                and all(type(n) is int and n >= 0 for n in ledger["last"].values())
                and isinstance(ledger.get("events"), list)
                and type(ledger.get("counter_gap")) is bool):
            raise ValueError("invalid ledger structure")
        return ledger
    except FileNotFoundError:
        return {"total":0,"last":{},"events":[],"counter_gap":False,"evicted":0}
    except (OSError, ValueError, RecursionError) as error:
        print("Counter ledger unavailable; preserving file:", type(error).__name__, file=sys.stderr)
        return None

def checkpoint(counters=None,notice=None,gap=False):
    ledger=load_ledger()
    if ledger is None:
        return {"total":None,"counter_gap":True}
    old=ledger.get("last",{})
    delta=0
    if counters is not None:
        for v,n in counters.items():
            previous=old.get(v,0)
            if n<previous: gap=True
            delta+=n-previous if n>=previous else n
        ledger["last"]=counters
        ledger["total"]+=delta
    if gap: ledger["counter_gap"]=True
    if delta or notice or gap:
        item={"epoch":time.time(),"rejected":delta,"notice":notice or ("counter discontinuity" if gap else "packets rejected")}
        events=ledger["events"]+[item]
        ledger["evicted"]+=max(0,len(events)-2000)
        ledger["events"]=events[-2000:]
        write(ROOT/"ledger.json",ledger)
        print("SENTRY security event:",json.dumps(item))
    elif not (ROOT/"ledger.json").exists(): write(ROOT/"ledger.json",ledger)
    return ledger

def apply(data,previous,recovery=False):
    try:
        _,counts=live(previous)
        checkpoint(counts)
        replace=False
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        replace=True
        # Missing/altered tables may have unobserved counter increments.
        checkpoint(notice="enforcement rebuild",gap=True)
    script,counts=rule_script(data,time.time(),replace=replace)
    if not counts and replace: raise ValueError("no fresh rules for recovery")
    nft(["-c","-f","-"],script)
    nft(["-f","-"],script)
    if replace:
        ledger=load_ledger()
        if ledger is not None:
            ledger["last"]={"4":0,"6":0}
            write(ROOT/"ledger.json",ledger)
    write(ROOT/"drop.json",data)
    checkpoint(notice="controlled recovery" if recovery else "feed refresh applied")
    return counts

def update():
    previous=read(ROOT/"drop.json",{})
    data=dict(previous); errors=[]
    try:
        candidate=candidates()
        witness=candidates(WITNESS)
        errors=[str(x)[:180] for x in candidate.get("errors",[])[:10]]
        for v in (4,6):
            raw=candidate.get("raw",{}).get(str(v))
            if raw is None:
                errors.append(f"IPv{v}: candidate missing")
                continue
            try:
                if not isinstance(raw,str) or len(raw)>2_000_000: raise ValueError("invalid raw feed")
                candidate_item=parse(raw,v,time.time())
                item=parse(witness["raw"][str(v)],v,time.time())
                if candidate_item["nets"] != item["nets"]:
                    raise ValueError("independent HTTPS membership differs")
                # Use only witness metadata for expiry and rollback checks.
                if item["metadata"]["timestamp"]<previous.get(str(v),{}).get("metadata",{}).get("timestamp",0):
                    raise ValueError("older feed")
                data[str(v)]=item
            except (ValueError,KeyError,IndexError,TypeError) as e: errors.append(f"IPv{v}: {e}")
    except (OSError,ValueError,KeyError,TypeError) as e: errors.append(f"fetch candidate: {type(e).__name__}")
    if not expected(data,time.time()):
        write(ROOT/"update.json",{"epoch":time.time(),"errors":errors,"counts":{}})
        raise ValueError("no fresh feeds")
    counts=apply(data,previous)
    write(ROOT/"update.json",{"epoch":time.time(),"errors":errors,"counts":counts})
    print("Applied",counts,"feed warnings:",errors)

def inspect(recover=False):
    now=time.time(); data=read(ROOT/"drop.json",{}); update_state=read(ROOT/"update.json",{})
    try:
        try: families,counters=live(data)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            if not recover or not expected(data,time.time()): raise
            print("Enforcement mismatch; attempting scoped recovery:",type(e).__name__,str(e)[:100])
            apply(data,data,recovery=True)
            families,counters=live(data)
        ledger=checkpoint(counters)
        active=sum(x["active"] for x in families.values())
        result={"epoch":now,"state":"active" if active==2 else "partial" if active==1 else "unavailable",
                "families":families,"rejected":ledger["total"],"counter_scope":"lifetime","counter_gap":ledger["counter_gap"],"update":update_state}
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        ledger=checkpoint(notice="verification failed: "+type(e).__name__) if read(ROOT/"health.json",{}).get("state")!="unavailable" else (load_ledger() or {"total":None,"counter_gap":True})
        result={"epoch":now,"state":"unavailable","error":type(e).__name__,"rejected":ledger.get("total",0),"counter_scope":"lifetime","counter_gap":ledger.get("counter_gap",False),"update":update_state}
    try:
        manual_raw=json.loads(nft(["-j","list","table","inet",MANUAL]))
        result["manual_holds"]=sum(len(x["set"].get("elem",[])) for x in manual_raw.get("nftables",[]) if "set" in x)
    except subprocess.CalledProcessError: result["manual_holds"]=0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError): result["manual_holds"]=None
    write(ROOT/"health.json",result)
    print("Defense",result["state"],"rejected:",result.get("rejected","unknown"))
    return result
def manual(action,address):
    ip=ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or getattr(ip,"ipv4_mapped",None) or getattr(ip,"scope_id",None):
        raise ValueError("Only individual public unicast addresses are supported")
    name=f"hold{ip.version}"
    if action=="block":
        try: nft(["list","table","inet",MANUAL])
        except subprocess.CalledProcessError:
            script=f"""add table inet {MANUAL}
add set inet {MANUAL} hold4 {{ type ipv4_addr; flags timeout; }}
add set inet {MANUAL} hold6 {{ type ipv6_addr; flags timeout; }}
add chain inet {MANUAL} output {{ type filter hook output priority -6; policy accept; }}
add rule inet {MANUAL} output oifname "lo" return
add rule inet {MANUAL} output ct state established,related return
add rule inet {MANUAL} output fib daddr type local return
add rule inet {MANUAL} output ip daddr @hold4 counter reject
add rule inet {MANUAL} output ip6 daddr @hold6 counter reject
"""
            nft(["-c","-f","-"],script)
            nft(["-f","-"],script)
        nft(["-f","-"],f"add element inet {MANUAL} {name} {{ {ip} timeout 15m }}\n")
        print(f"Temporary outbound hold: {ip}; expires in 15 minutes; established connections preserved.")
    elif action=="unblock":
        nft(["-f","-"],f"delete element inet {MANUAL} {name} {{ {ip} }}\n")
        print(f"Temporary hold removed: {ip}")
    else: raise ValueError("invalid action")


def main():
    action=sys.argv[1] if len(sys.argv)>1 else ""
    if action in ("fetch", "witness"):
        fetch(WITNESS if action=="witness" else CACHE); return
    with (ROOT/"operation.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if action=="update":
            try: update()
            finally: inspect()
        elif action=="inspect": inspect()
        elif action=="check": inspect(recover=True)
        elif len(sys.argv)==3 and action in ("block","unblock"):
            manual(action,sys.argv[2]); checkpoint(notice="manual "+action+" "+str(ipaddress.ip_address(sys.argv[2]))); inspect()
        else: raise SystemExit("Usage: defense.py fetch|update|inspect|check|block IP|unblock IP")

if __name__=="__main__": main()
