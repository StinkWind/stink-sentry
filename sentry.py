#!/usr/bin/env python3
"""STINK.SENTRY: local alert-only observation; no packet or credential capture."""
import argparse
import curses
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from datetime import datetime
import detection
import alerts
import fcntl

HOME = Path.home()
STATE = Path(os.environ.get("XDG_STATE_HOME", HOME / ".local/state")) / "stink-sentry"
PERIOD = 10
VERSION = "3.2.0-rc2"
RELEASE_DATE = "2026-12-13"
# Side-profile ASCII adaptation of the user-provided atonalosprey reference.
SKULL = ['            ,c7:"\'', '         d@@oo:.', '       d@@@@@@oo:..', '      d@@@@@@@oo;::', '    ,@@@@@@@@@oo::.', "    d@@@@@@@@@oo::'", '  \'\'"4@@@@@@@@oo::', ' d"   \'Y@@@@ooo";:', ',\'     8@7"@o:\'\':', '@c.   .d\'.  \'"4,\'', '\'@@@@7"\'       |2', " '4@7  (  .   ||J2", "  >@< /'(,@.   4/", "  d@@'..cd7,bc=7'|2", '  @@7/d@47)@@@b', ' \'7(\'bd"\' \'']
SKULL_COMPACT = ['          ,c7:"', '       d@@oo:.', '     d@@@@@@oo::', '    d@@@@@@@@oo::', '  \'\'"4@@@@@@oo::', ' d"  \'Y@@@@oo";:', ',\'    8@7"@o:\'', "@c.  .d'  '4,'", '\'@@@7"       |2', " '4@7 ( .   |J2", "  >@< /'(,@. 4/", "  d@@'cd7,bc=7", '  @@7/d@47)@@b']

BOOT_SKULL = ['           __', '       .gS$$$Sk.', '     ,d$$$$$$$$$k.', '   ,?^?$7°` `?$$$$$L.', '  ,?  $SL._ ,d$iI$$$$L', ' j$Su%$$$$$$$?:iI$$$$b', ':?°?^4$$$$"°?$$L:iI$$$I:', ":'    '/`?$'.  `?Li$$$I:", " `.      '       ?kiSSI?", '          _', '   :.     $k  _ `?Si7', "  .,_ ,_   i$S%7..:i?'", "  ?%uS%uo.d$$?' .?°`", '  S$$$$$$$$$$i', ' .?$$$?']

def run(*args):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=3)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None

def load(name, default):
    try:
        return json.loads((STATE / name).read_text())
    except (OSError, ValueError):
        return default

def save(name,data):
    detection.write(name,data)

REFERENCE = Path("/usr/local/share/stink-sentry/reference.json")
POLICY = Path("/run/stink-sentry-audit/health.json")
DEFENCE_ROOT = Path("/var/lib/stink-sentry-defense")
INCIDENT_LIMIT = 5000

def external_json(path):
    try: return json.loads(path.read_text())
    except (OSError,ValueError): return {}

def retain(incidents,fresh,evicted):
    combined=incidents+[e for e in fresh if e[1] in ("WARN","CRIT")]
    return combined[-INCIDENT_LIMIT:],evicted+max(0,len(combined)-INCIDENT_LIMIT)

def audit_health():
    data=external_json(POLICY)
    if not 0<=time.time()-data.get("epoch",0)<=180: return "unverified / stale"
    return data.get("state","unverified")

_wallet_cache = None

def file_key(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

def fingerprint(p, content=False):
    global _wallet_cache
    try:
        s = p.lstat()
        out = [s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns]
        if stat.S_ISLNK(s.st_mode):
            out.append(os.readlink(p))
        elif content and stat.S_ISREG(s.st_mode) and s.st_size <= 256*1024*1024:
            key = file_key(s)
            if _wallet_cache and _wallet_cache[0] == key and time.monotonic()-_wallet_cache[1] < 300:
                return out + [_wallet_cache[2]]
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                if file_key(os.fstat(fd)) != key:
                    return out
                digest = hashlib.file_digest(f, "sha256").hexdigest()
                if file_key(os.fstat(fd)) == key == file_key(p.lstat()):
                    _wallet_cache = key, time.monotonic(), digest
                    out.append(digest)
        return out
    except OSError:
        return None

def wallet_status(current, reference):
    if current is None and reference is None:
        return "not configured"
    if not current or len(current)!=6 or not stat.S_ISREG(current[0]):
        return "unavailable"
    if not reference or len(reference)!=6 or not stat.S_ISREG(reference[0]):
        return "no reference digest"
    return "ok" if current[5]==reference[5] else "digest changed / review"

def files():
    fixed = [HOME/".local/bin/hodl", HOME/".bashrc", HOME/".profile", HOME/".zshrc",
             Path("/etc/passwd"), Path("/etc/sudoers"), Path("/etc/ssh/sshd_config")]
    result = {str(p): fingerprint(p, p == HOME/".local/bin/hodl") for p in fixed}
    for root in [HOME/".config/autostart", HOME/".config/systemd/user",
                 HOME/".local/share/applications", Path("/etc/systemd/system"), Path("/etc/cron.d")]:
        try:
            for p in sorted(root.iterdir())[:500]:
                result[str(p)] = fingerprint(p)
                if p.is_dir() and not p.is_symlink() and p.name.endswith((".d",".wants",".requires")):
                    for child in sorted(p.iterdir())[:100]:
                        result[str(child)] = fingerprint(child)
        except OSError:
            pass
    return result

def parse_sockets(output):
    listen, connected = set(), set()
    for line in output.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        proto, state, _, _, local, peer = parts[:6]
        owner = ",".join(sorted(set(re.findall(r'\("([^"\n]{1,80})"', parts[6] if len(parts)>6 else "")))) or "unknown"
        if state == "LISTEN" or (proto == "udp" and state == "UNCONN"):
            listen.add(f"{proto} {local} {owner}")
        elif state == "ESTAB":
            if not peer.startswith(("127.", "[::1]:", "::1:")):
                connected.add(f"{owner} {peer}")
    return sorted(listen), sorted(connected)

def listener_level(listener):
    try:
        _, local, _ = listener.split(None, 2)
        addr = local.rsplit(":", 1)[0].strip("[]").split("%",1)[0]
        if ipaddress.ip_address(addr).is_loopback:
            return "INFO"
    except ValueError:
        pass
    return "WARN"

def listener_events(current, previous, incidents, now):
    added = sorted(set(current)-set(previous))
    if not added:
        return []
    recent = set()
    for stamp, level, kind, msg in reversed(incidents):
        if kind != "LISTENERS" or level != "WARN":
            continue
        try:
            if 0 <= now-datetime.fromisoformat(stamp).timestamp() < 3600:
                recent.add(msg)
        except ValueError:
            continue
    return [event("INFO", "LISTENER REPEAT", v) if v in recent
            else event(listener_level(v), "LISTENERS", v) for v in added]

def processes():
    out = set()
    for p in Path("/proc").iterdir():
        if p.name.isdecimal():
            try:
                exe = os.readlink(p/"exe")
                if exe.startswith(("/tmp/","/var/tmp/","/dev/shm/","/memfd:")) or exe.endswith(" (deleted)"):
                    out.add(exe[:180])
            except OSError:
                pass
    return sorted(out)

def health():
    return {"SELinux": (run("getenforce") or "unknown").strip(),
            **{name: "active" if run("systemctl","is-active",unit) == "active\n" else "inactive / unknown"
               for name, unit in [("Firewall","firewalld"),("Audit daemon","auditd")]}}

def changed(a,b):
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))

def event(level, kind, msg):
    return [datetime.now().astimezone().isoformat(timespec="seconds"), level, kind, msg[:300]]

def collect(once):
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (STATE/"collector.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        collect_locked(once)

def collect_locked(once):
    snapshot=load("snapshot.json",{})
    old=snapshot.get("baseline",load("baseline.json",{}))
    events=snapshot.get("events",load("events.json",[]))
    incidents=snapshot.get("incidents",[e for e in events if e[1]=="WARN"])
    evicted=snapshot.get("evicted",0)
    pending=snapshot.get("pending",0)
    urgent=snapshot.get("pending_critical",False)
    last_notice=0
    history=snapshot.get("status",{}).get("history",[])
    drop=detection.Drop(DEFENCE_ROOT/"drop.json")
    while True:
        start=time.monotonic()
        current_files,current_proc,status=files(),processes(),health()
        raw=run("ss","-H","-tunap")
        net=parse_sockets(raw) if raw is not None else None
        reputation,matches=drop.check(net[1] if net is not None else [])
        if net is None: reputation+=" / sockets unavailable"
        cursor,audit_hits,audit_status=detection.audit(old.get("audit_cursor"))
        policy=audit_health()
        defence=external_json(DEFENCE_ROOT/"health.json")
        if not 0<=time.time()-defence.get("epoch",0)<=150:
            defence={"state":"unverified / stale"}
        else:
            families=defence.get("families",{})
            active=sum(bool(x.get("active") and time.time()<x.get("expires",0)) for x in families.values())
            if defence.get("state") in ("active","partial"):
                defence["state"]="active" if active==2 else "partial" if active==1 else "unavailable"
        scan=detection.read("scan.json",{})
        scan_epoch=scan.get("epoch",0)
        ref=external_json(REFERENCE)
        deviations=changed(ref.get("files",{}),current_files) if ref.get("files") else []
        wallet_path=str(HOME/".local/bin/hodl")
        sensors={"Network":"ok" if net is not None else "unavailable",
                 "Audit journal":audit_status,"Audit rules":policy,
                 "DROP":reputation,
                 "Defence":defence["state"],
                 "ClamAV":scan.get("state","not scanned"),
                 "Reference":"present" if ref.get("files") else "missing",
                 "Wallet hash":wallet_status(current_files.get(wallet_path),(ref.get("files") or {}).get(wallet_path))}
        if sensors["ClamAV"]=="scanning" and not 0<=time.time()-scan.get("started",0)<=330:
            sensors["ClamAV"]="scan interrupted / stale"
        if not 0<=time.time()-scan_epoch<=93600 and sensors["ClamAV"]!="scanning": sensors["ClamAV"]+=" / stale"
        fresh=[event("CRIT","DROP MATCH",v) for v in sorted(set(matches)-set(old.get("drop_matches",[])))]
        fresh += [event("WARN","AUDIT",v) for v in audit_hits]
        blocked=defence.get("rejected")
        generation="lifetime" if defence.get("counter_scope")=="lifetime" else defence.get("update",{}).get("epoch")
        if isinstance(blocked,int):
            prev=old.get("blocked",0) if generation==old.get("defence_generation") or generation=="lifetime" else 0
            if blocked>prev:
                fresh.append(event("WARN","BLOCKED",f"{blocked-prev} outbound packets rejected by DROP rules"))
        if scan_epoch and scan_epoch!=old.get("scan_epoch"):
            fresh += [event("CRIT","SCAN REVIEW" if v.startswith("Unresolved scanner detection;") else "MALWARE",v) for v in scan.get("hits",[])]
            fresh += [event("WARN","SCAN LIMIT",v) for v in scan.get("limits",[])]
            fresh += [event("WARN","SCAN ERROR",v) for v in scan.get("errors",[])]
            omitted=sum(max(0,scan.get(k,0)-len(scan.get(v,[]))) for k,v in (("hit_count","hits"),("limit_count","limits"),("error_count","errors")))
            if omitted: fresh.append(event("WARN","SCAN LIMIT",f"{omitted} scan details omitted; see counts"))
        for k,v in sensors.items():
            if k=="Defence" and v!="active":
                msg=f"Defence: {v}"
                recent=any(e[2]=="SENSOR" and e[3]==msg and e[0]>=datetime.fromtimestamp(time.time()-3600).astimezone().isoformat(timespec="seconds") for e in incidents)
                if old.get("sensors",{}).get(k)!=v or not recent:
                    fresh.append(event("CRIT","SENSOR",msg))
                continue
            if old.get("sensors",{}).get(k)!=v:
                good=v in ("ok","present","journal readable","verified","active","no signatures matched","not configured") or (k=="DROP" and "stale" not in v and "unavailable" not in v)
                if v!="scanning": fresh.append(event("INFO" if good else "WARN","SENSOR",f"{k}: {v}"))
        if old:
            fresh += [event("WARN","INTEGRITY",f"Changed: {p}") for p in changed(old.get("files",{}),current_files)]
            if net is not None:
                previous=old.get("listeners")
                if previous is not None:
                    fresh += listener_events(net[0],previous,incidents,time.time())
                previous=old.get("connections")
                if previous is not None:
                    fresh += [event("INFO","CONNECTIONS",v) for v in sorted(set(net[1])-set(previous))]
            fresh += [event("WARN","PROCESS",v) for v in sorted(set(current_proc)-set(old.get("processes",[])))]
            fresh += [event("WARN","HEALTH",f"{k}: {v}") for k,v in status.items() if old.get("health",{}).get(k)!=v]
        else:
            fresh.append(event("INFO","SYSTEM","Initial observation; not a clean-system attestation."))
            fresh += [event("WARN","PROCESS",v) for v in current_proc]
        old={"files":current_files,"processes":current_proc,"health":status,
             "listeners":net[0] if net is not None else old.get("listeners"),
             "connections":net[1] if net is not None else old.get("connections"),
             "audit_cursor":cursor,"drop_matches":matches if net is not None else old.get("drop_matches",[]),
             "scan_epoch":scan_epoch,"sensors":sensors,
             "blocked":blocked if isinstance(blocked,int) else old.get("blocked",0),
             "defence_generation":generation if generation is not None else old.get("defence_generation")}
        history=(history+[len(fresh)])[-60:]
        events=(events+fresh)[-350:]
        incidents,evicted=retain(incidents,fresh,evicted)
        count=sum(e[1] in ("WARN","CRIT") and e[2]!="LISTENERS" for e in fresh)
        pending+=count
        live={"epoch":time.time(),"health":status,"files":len(current_files),
              "processes":current_proc,"listeners":net[0] if net is not None else None,
              "connections":net[1] if net is not None else None,"reputation":reputation,
              "drop_matches":matches,"audit":audit_status,"scan":scan,"history":history,
              "sensors":sensors,"deviations":deviations,"evicted":evicted,"defence":defence,
              "reference_epoch":ref.get("epoch",0),"feed_health":external_json(DEFENCE_ROOT/"update.json"),"feed_stamps":{str(v):stamp for v,(stamp,nets) in drop.feeds.items()}}
        critical=any(e[1]=="CRIT" for e in fresh)
        urgent=urgent or critical
        live["listener_repeats"]=snapshot.get("status",{}).get("listener_repeats",0)+sum(e[2]=="LISTENER REPEAT" for e in fresh)
        transmissions=alerts.counters(snapshot.get("transmissions",{}),fresh)
        transmission_enabled=os.environ.get("SENTRY_TRANSMISSIONS")=="1"
        if transmission_enabled and detection.transmission_ready():
            if snapshot.get("pending_critical"):
                transmissions["BACKLOG"]+=1
            pending,urgent=0,False
        snapshot={"transmission_enabled":transmission_enabled,"transmissions":transmissions,"pending_critical":urgent,"baseline":old,"events":events,"incidents":incidents,"evicted":evicted,"pending":pending,"status":live}
        save("snapshot.json",snapshot)
        if pending and not once and (critical or time.monotonic()-last_notice>=60):
            notice=run("notify-send","-u","critical" if urgent else "normal","-a","STINK.SENTRY",
                       "Security observations",f"{pending} new warnings or detections. Open SENTRY to inspect.")
            last_notice=time.monotonic()
            if notice is not None:
                urgent=snapshot["pending_critical"]=False
                pending=0
                snapshot["pending"]=0
                save("snapshot.json",snapshot)
        if once:
            return
        time.sleep(max(.2,PERIOD-(time.monotonic()-start)))

def degraded_sensor(name, value):
    if name == "Defence":
        return value != "active"
    if name == "DROP":
        return "stale" in value or "unavailable" in value
    return value not in ("ok", "present", "journal readable", "verified", "no signatures matched", "scanning", "not configured")

def screen(win, no_intro=False):
    try: curses.curs_set(0)
    except curses.error: pass
    win.timeout(1000)
    curses.start_color()
    curses.use_default_colors()
    for i,c in enumerate((curses.COLOR_GREEN,curses.COLOR_YELLOW,curses.COLOR_RED,curses.COLOR_CYAN),1):
        curses.init_pair(i,c,-1)
    # Use the nearest xterm colors to the STINK.MONITOR btop palette.
    if curses.COLORS >= 256:
        curses.init_pair(1,154,-1)
        curses.init_pair(3,167,-1)
        curses.init_pair(4,65,-1)
        curses.init_pair(5,65,-1)
    else:
        curses.init_pair(5,curses.COLOR_GREEN,-1)
    green,amber,red,cyan = [curses.color_pair(i) for i in range(1,5)]
    outline=curses.color_pair(5)
    def put(y,x,s,a=0):
        h,w=win.getmaxyx()
        if 0<=y<h-1 and 0<=x<w-1:
            try: win.addnstr(y,x,"".join(c if c.isprintable() else "?" for c in str(s)),w-x-1,a)
            except curses.error: pass
    if not no_intro:
        win.timeout(68)
        host = re.sub(r"[^a-zA-Z0-9.-]", "?", os.uname().nodename).upper()
        steps = [
            "01 / PHOSPHOR IGNITION",
            "02 / LOCAL SENSOR BUS",
            f"03 / HOST IDENT: {host}",
            "04 / SECURITY TELEMETRY",
            "05 / SENTRY INTERFACE READY",
        ]
        for frame in range(54):
            win.erase()
            h,w=win.getmaxyx()
            art = BOOT_SKULL if w >= 36 else SKULL_COMPACT
            if h < 26:
                art = art[:max(0,h-11)]
            width=max(map(len,art),default=0)
            panel=max(width,32)
            x=max(1,(w-panel)//2)
            skull_x=x+(panel-width)//2
            y=max(1,(h-len(art)-11)//2)
            total=sum(len(line) for line in art)
            typed=min(total,frame*total//36)
            # Sparse, staggered phosphor raster, leaving the skull silhouette dark.
            if h >= 24 and w >= 55:
                for gy in range(1,h-2,2):
                    for gx in range(2+(gy%4),w-2,4):
                        if gy < y-1 or gy > y+len(art)+9 or gx < x-4 or gx > x+panel+4:
                            put(gy,gx,".",green|curses.A_DIM)
            put(y,x,"// SENTRY : OPTICAL ACQUISITION",amber if frame<12 else green)
            remaining=typed
            for i,line in enumerate(art):
                if remaining <= 0: break
                visible=line[:remaining]
                put(y+2+i,skull_x,visible,amber if frame<12 else green|curses.A_BOLD)
                if remaining < len(line):
                    put(y+2+i,skull_x+len(visible),"█",green|curses.A_BOLD)
                    break
                remaining-=len(line)
            base=y+len(art)+3
            put(base,x,"S T I N K . S E N T R Y",green|curses.A_BOLD)
            put(base+1,x,f"v{VERSION}  /  RELEASE {RELEASE_DATE}",green)
            put(base+2,x,steps[min(4,frame//10)],green)
            cells=min(30,max(1,w-x-2))
            filled=frame*cells//53
            put(base+4,x,"░"*cells,outline|curses.A_DIM)
            put(base+4,x,"█"*filled,green|curses.A_BOLD)
            if filled<cells:
                put(base+4,x+filled,"▓",green|curses.A_BOLD)
            put(base+5,x,f"ACQUIRE {frame*100//53:03d}%  /  PRESS ANY KEY TO SKIP",curses.A_DIM)
            win.refresh()
            if win.getch()!=-1: break
        win.timeout(1000)
    tab=0; offset=0
    tabs=["EVENTS","INCIDENTS","NETWORK","PROCESSES","DETECT"]
    while True:
        win.erase()
        h,w=win.getmaxyx()
        snapshot=load("snapshot.json",{})
        s=snapshot.get("status",{})
        ev=snapshot.get("events",[])
        stale=time.time()-s.get("epoch",0)>30
        put(0,2,"STINK.SENTRY  //  HOST SECURITY OPERATIONS",green|curses.A_BOLD)
        sensors=s.get("sensors",{})
        degraded=any(degraded_sensor(k,v) for k,v in sensors.items())
        degraded=degraded or any(v not in ("Enforcing","active") for v in s.get("health",{}).values())
        critical=bool(s.get("drop_matches") or s.get("scan",{}).get("hits"))
        headline="SIGNAL LOST" if stale else "DETECTIONS / REVIEW REQUIRED" if critical else "DEFENCE / DEGRADED COVERAGE" if degraded else "REFERENCE CHANGES / REVIEW" if s.get("deviations") else "DEFENCE ACTIVE / LOCAL DATA"
        put(1,2,headline,red if stale or critical else amber if degraded or s.get("deviations") else green)
        def panel(y,x,hh,ww,label):
            if hh<3 or ww<6: return
            border=outline
            put(y,x,"╭"+"─"*(ww-2)+"╮",border)
            for i in range(1,hh-1):
                put(y+i,x,"│",border); put(y+i,x+ww-1,"│",border)
            put(y+hh-1,x,"╰"+"─"*(ww-2)+"╯",border)
            put(y,x+2," "+label+" ",green|curses.A_BOLD)
        scan=s.get("scan",{})
        scan_status=scan.get("state","not scanned")
        if scan.get("epoch") and time.time()-scan["epoch"]>93600:
            scan_status+=" / stale"
        if h>=24 and w>=76:
            left=24
            ph=15 if h>=29 else 10
            panel(3,1,ph,left," SENTRY ")
            if ph>=15:
                for i,line in enumerate(SKULL_COMPACT):
                    put(4+i,3,line[:left-4],green|curses.A_BOLD)
            else:
                for i,line in enumerate([" .-@@-. ","d@@@@@o:","@'  '@o:","@p_.d@L'"," '7@@?'"]):
                    put(4+i,5,line,green|curses.A_BOLD)
            x=left+2; right=w-x-2
            a_width=right//2 if right>=68 else right
            panel(3,x,7,a_width," SYSTEM ")
            for i,(k,v) in enumerate(s.get("health",{}).items()):
                put(4+i,x+2,f"{k}: {v}"[:a_width-4],green if v in ("active","Enforcing") else amber)
            put(7,x+2,("Audit: "+s.get("audit","pending"))[:a_width-4],green if s.get("audit")=="journal readable" else amber)
            put(8,x+2,f"Tracked paths: {s.get('files',0)}")
            if right>=68:
                xx=x+a_width
                panel(3,xx,7,right-a_width," DETECTION ")
                put(4,xx+2,("DROP "+s.get("reputation","pending"))[:right-a_width-4],amber if "stale" in s.get("reputation","") else green)
                put(5,xx+2,f"Matches: {len(s.get('drop_matches',[]))}")
                put(6,xx+2,("ClamAV: "+scan_status)[:right-a_width-4],amber if scan_status!="no signatures matched" else green)
                put(7,xx+2,f"Malware hits: {len(scan.get('hits',[]))}")
            if ph>=15:
                panel(10,x,8,right," NETWORK / ACTIVITY ")
                put(11,x+2,f"Listeners {len(s.get('listeners') or [])}  Peers {len(s.get('connections') or [])}")
                put(12,x+2,("Defence: "+s.get("defence",{}).get("state","pending")+" | rejected "+str(s.get("defence",{}).get("rejected","?")))[:right-4],green if s.get("defence",{}).get("state")=="active" else amber)
                history=s.get("history",[])
                if history:
                    scale=max(1,max(history))
                    bars="·▁▂▃▄▅▆▇█"
                    put(13,x+2,"".join(bars[0 if v==0 else max(1,min(8,int(8*v/scale)))] for v in history[-max(1,right-4):]),green)
                    put(14,x+2,f"Events / 10s | peak {scale} | 0 = dot",curses.A_DIM)
                if right<68:
                    put(15,x+2,("DROP "+s.get("reputation","pending"))[:right-4],amber)
                    put(16,x+2,("ClamAV: "+scan_status)[:right-4],amber)
            if ph==10 and right<68:
                panel(10,x,3,right," DETECT ")
                put(11,x+2,("Defence: "+s.get("defence",{}).get("state","pending")+" | Scan: "+scan_status)[:right-4],amber)
            top=3+ph
        else:
            put(3,2," | ".join(f"{k}: {v}" for k,v in s.get("health",{}).items()),green)
            put(4,2,"Defence "+s.get("defence",{}).get("state","pending")+" | ClamAV "+scan_status,amber)
            top=6
        panel(top,1,max(3,h-top-2),w-2," LIVE OBSERVATIONS ")
        top+=1
        put(top,3,"  ".join(f"[{i+1}] {v}" if i!=tab else f"<{i+1}:{v}>" for i,v in enumerate(tabs)),cyan|curses.A_BOLD)
        if tab in (0,1):
            lines=[(f"{t} {level:4} {kind:11} {msg}",red if level=="CRIT" else amber if level=="WARN" else green) for t,level,kind,msg in reversed(ev if tab==0 else snapshot.get("incidents",[]))]
            if tab==1: lines.insert(0,(f"Retained {len(snapshot.get('incidents',[]))} | aged out {s.get('evicted',0)} | listener repeats {s.get('listener_repeats',0)}",amber))
        elif tab==2:
            lines=[("Socket sampling unavailable",red)] if s.get("connections") is None else [("LISTEN  "+v,amber) for v in (s.get("listeners") or [])]+[("PEER    "+v,green) for v in (s.get("connections") or [])]
        elif tab==3:
            lines=[(v,amber) for v in s.get("processes",[])]
        else:
            lines=[(f"{k}: {v}",green if v in ("ok","present","journal readable","verified","active","no signatures matched","not configured") else amber) for k,v in sensors.items()]
            transport=load("transmission.json",{})
            online=0<=time.time()-transport.get("pulse",0)<=35
            lines.insert(0,("Transmission worker: "+("online" if online else "unverified / stale"), green if online else red))
            if transport.get("last_audio_failure"):
                lines.insert(1,("Last audio failure: "+str(transport["last_audio_failure"]),amber))
            lines += [(f"Last scan result: {datetime.fromtimestamp(scan['epoch']).isoformat(timespec='minutes') if scan.get('epoch') else 'never'}",green),
                      (f"Scanned {scan.get('scanned','?')} | limits {scan.get('limit_count','?')} | errors {scan.get('error_count','?')}",amber),
                      (f"Reference deviations: {len(s.get('deviations',[]))}",amber)]
            if s.get("defence",{}).get("counter_gap"): lines.append(("Firewall counter continuity incomplete",amber))
            if scan.get("last_complete"): lines.append(("Last completed scan: "+datetime.fromtimestamp(scan["last_complete"]).isoformat(timespec="minutes"),green))
            for v,stamp in s.get("feed_stamps",{}).items(): lines.append((f"IPv{v} feed dated: "+datetime.fromtimestamp(stamp).isoformat(timespec="minutes"),amber if time.time()-stamp>93600 else green))
            if s.get("feed_health",{}).get("epoch"): lines.append(("Feed attempt: "+datetime.fromtimestamp(s["feed_health"]["epoch"]).isoformat(timespec="minutes"),green))
            defence=s.get("defence",{})
            lines += [(f"Outbound rejected (persisted total): {defence.get('rejected','?')}",amber),
                      (f"Temporary manual IP holds: {defence.get('manual_holds','?')}",amber)]
            for v,family in defence.get("families",{}).items():
                lines.append((f"IPv{v} enforcement: {family.get('ranges',0)} ranges / {'active' if family.get('active') and time.time()<family.get('expires',0) else 'inactive'}",green if family.get("active") and time.time()<family.get("expires",0) else amber))
            lines += [("FEED "+v,amber) for v in s.get("feed_health",{}).get("errors",[])]
            lines += [("REFERENCE "+v,amber) for v in s.get("deviations",[])]
            lines += [("SCAN LIMIT "+v,amber) for v in scan.get("limits",[])]
            lines += [("SCAN ERROR "+v,amber) for v in scan.get("errors",[])]
            lines += [("DROP MATCH "+v,red) for v in s.get("drop_matches",[])]
            lines += [("MALWARE "+v,red) for v in scan.get("hits",[])]
        if not lines: lines=[("No observations in this view.",curses.A_DIM)]
        offset=min(offset,max(0,len(lines)-1))
        for i,(line,col) in enumerate(lines[offset:offset+max(0,h-top-5)]): put(top+2+i,3,line[:max(0,w-6)],col)
        put(h-2,2,"1-5: VIEW   UP/DOWN: SCROLL   T: TEST "+alerts.LEVELS[tab].upper()+"   Q: CLOSE",curses.A_DIM)
        win.refresh()
        k=win.getch()
        if k in (ord("q"),ord("Q"),27): return
        if k in (ord("t"),ord("T")):
            save("transmission-test.json",{"level":alerts.LEVELS[tab],"at":time.time()})
        if ord("1")<=k<=ord("5"): tab=k-ord("1"); offset=0
        elif k==curses.KEY_DOWN: offset+=1
        elif k==curses.KEY_UP: offset=max(0,offset-1)

def selftest():
    assert changed({"a":1},{"a":2,"b":1})==["a","b"]
    a,b=parse_sockets('tcp LISTEN 0 128 127.0.0.1:80 0.0.0.0:* users:(("demo",pid=1,fd=3))\ntcp ESTAB 0 0 10.0.0.1:12 8.8.8.8:443 users:(("demo",pid=1,fd=4))')
    assert a==["tcp 127.0.0.1:80 demo"] and b==["demo 8.8.8.8:443"]
    print("Self-tests passed.")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["watch","once","ui","test","reference"],default="ui",nargs="?")
    parser.add_argument("--no-intro",action="store_true")
    parser.add_argument("--version",action="version",version=f"STINK.SENTRY {VERSION} ({RELEASE_DATE})")
    args=parser.parse_args()
    if args.mode=="test": selftest()
    elif args.mode=="reference": print(json.dumps({"epoch":time.time(),"files":files()}))
    elif args.mode in ("watch","once"): collect(args.mode=="once")
    else: curses.wrapper(screen,args.no_intro)
