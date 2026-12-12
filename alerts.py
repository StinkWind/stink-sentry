"""Independent snapshot observer. Only fixed labels and bounded numbers reach QML."""
import json, os, select, subprocess, sys, time
from pathlib import Path
import detection

ROOT=Path(__file__).resolve().parent
LEVELS=('notice','recovery','warning','critical','lost')
REMIND={'critical':1800,'lost':300}
EVENTS={'BACKLOG':('critical','PENDING SECURITY REVIEW'),
        'DEFENCE GAP':('critical','DEFENCE INTERRUPTION RECORDED'),
        'MALWARE':('critical','MALWARE DETECTION'),
        'SCAN REVIEW':('critical','SCANNER REVIEW REQUIRED'),
        'DROP MATCH':('critical','REPUTATION MATCH'),
        'AUDIT':('warning','SECURITY AUDIT EVENT'),
        'SCAN ERROR':('warning','MALWARE SCAN ERROR'),
        'SCAN LIMIT':('notice','MALWARE SCAN COVERAGE LIMITED'),
        'PROCESS':('warning','UNUSUAL EXECUTABLE'),
        'INTEGRITY':('warning','MONITORED FILE CHANGED'),
        'BLOCKED':('notice','OUTBOUND TRAFFIC REJECTED')}
CHECKS={'Defence':('active','NETWORK DEFENCE DEGRADED'),
        'Network':('ok','SOCKET SENSOR UNAVAILABLE'),
        'Audit journal':('journal readable','AUDIT JOURNAL UNAVAILABLE'),
        'Reference':('present','INTEGRITY REFERENCE MISSING'),
        'Audit rules':('verified','AUDIT POLICY UNVERIFIED'),
        'Wallet hash':('ok','WALLET INTEGRITY REVIEW'),
        'Firewall':('active','FIREWALL UNAVAILABLE'),
        'Audit daemon':('active','AUDIT DAEMON UNAVAILABLE'),
        'SELinux':('Enforcing','SELINUX STATUS DEGRADED')}

def counters(old, fresh):
    result={k:old.get(k,0) for k in EVENTS}
    for _,level,kind,msg in fresh:
        if level=='CRIT' and kind=='SENSOR' and msg.startswith('Defence:'):
            result['DEFENCE GAP']+=1
        if kind in result:
            result[kind]+=1
    return result

def queue(s,key,level,title,now,count=1,active=False):
    q=s.setdefault('queue',{})
    old=q.get(key,{})
    if old and not old['ack'] and old['title']==title:
        old['count']+=count
        old['active']=active
        return
    s['serial']=s.get('serial',0)+1
    q[key]=dict(id=s['serial'],level=level,title=title,count=old.get('count',0)+count,
                active=active,ack=False,due=now,shown=False)

def condition(s,key,bad,title,now,level):
    flags=s.setdefault('flags',{})
    if bad==flags.get(key,False):
        return
    flags[key]=bad
    if bad:
        queue(s,key,level,title,now,active=True)
    else:
        item=s['queue'].get(key)
        if item:
            item['active']=False
            if item['ack'] or level not in REMIND:
                del s['queue'][key]
        queue(s,'ok:'+key,'recovery',key.upper()+' RESTORED',now)
    if bad:
        s['queue'].pop('ok:'+key,None)

def observe(s,x,now):
    live=x.get('status',{})
    stale=not 0<=now-live.get('epoch',0)<=45
    condition(s,'Collector',stale,'WATCHDOG SIGNAL LOST',now,'lost')
    if stale:
        return
    health={**live.get('health',{}),**live.get('sensors',{})}
    for k,(good,title) in CHECKS.items():
        value=health.get(k)
        bad=value!=good and not (k=='Wallet hash' and value=='not configured')
        condition(s,k,bad,title,now,'warning' if k in ('Network','Wallet hash') else 'critical')
    condition(s,'Scanner telemetry','ClamAV' not in health,'SCANNER TELEMETRY MISSING',now,'warning')
    totals=x.get('transmissions',{})
    for k,(level,title) in EVENTS.items():
        n=totals.get(k,0)-s.setdefault('seen',{}).get(k,0)
        if k=='DEFENCE GAP' and (health.get('Defence')!='active' or 'Defence' in s.get('queue',{})):
            continue
        if n>0:
            queue(s,k,level,title,now,n,k in ('DROP MATCH','MALWARE','SCAN REVIEW'))
    s['seen']=totals.copy()
    for k in ('DROP MATCH','SCAN REVIEW','MALWARE'):
        item=s.get('queue',{}).get(k)
        if not item: continue
        cleared=(health.get('Network')=='ok' and not live.get('drop_matches')
                 and health.get('Defence')=='active') if k=='DROP MATCH' else (
                 health.get('ClamAV')=='no signatures matched' and not live.get('scan',{}).get('unresolved'))
        if cleared and item['active']:
            item['active']=False
            if item['ack']: del s['queue'][k]
            queue(s,'ok:'+k,'recovery',k+' CLEARED',now)

def choose(s,now):
    ready=[v for v in s.get('queue',{}).values() if v['due']<=now]
    return max(ready,key=lambda i:(LEVELS.index(i['level']),-i['id']),default=None)

def action(s,ident,what,now):
    for k,i in list(s.get('queue',{}).items()):
        if i['id']!=ident: continue
        if what=='ack' or (what=='timeout' and i['level'] not in REMIND):
            s['last_ack' if what=='ack' else 'last_timeout']=[ident,now]
            if i['active'] and i['level'] in REMIND:
                i.update(ack=True,due=now+REMIND[i['level']])
            else: del s['queue'][k]
        return

# Approved physical outputs; never use the default sink or virtual mixer.
PINNED_STREAM = '{"node.dont-fallback":true,"node.dont-move":true,"node.dont-reconnect":true}'

def approved_outputs(sinks):
    bluetooth=os.getenv('SENTRY_BLUETOOTH_ADDRESS','').strip().upper()
    speaker=os.getenv('SENTRY_SPEAKER_DEVICE','').strip()
    primary, laptop = [], []
    for sink in sinks:
        props = sink.get('properties', {})
        serial = str(props.get('object.serial', ''))
        if not serial.isdecimal() or int(serial) <= 0:
            continue
        if (bluetooth and props.get('api.bluez5.address','').upper() == bluetooth
                and props.get('device.bus') == 'bluetooth'):
            primary.append(sink)
        elif (speaker and props.get('device.name') == speaker
                and sink.get('active_port') == 'analog-output-speaker'):
            laptop.append(sink)
    return primary[:1] + laptop[:1]

def play(level):
    try: volume=max(0,min(1,float(os.getenv('SENTRY_VOLUME','0.65'))))
    except ValueError: volume=.65
    if level not in LEVELS:
        return False
    try:
        result = subprocess.run(['/usr/bin/pactl','-f','json','list','sinks'],
                                capture_output=True,text=True,timeout=3,check=True)
        outputs = approved_outputs(json.loads(result.stdout))
    except (OSError,subprocess.SubprocessError,ValueError,TypeError,AttributeError):
        return False
    for sink in outputs:
        # Do not override an intentional mute by playing on another speaker.
        if sink.get('mute') is not False:
            return False
        target = str(sink['properties']['object.serial'])
        try:
            subprocess.run(['/usr/bin/pw-play','--target',target,
                            '--properties',PINNED_STREAM,'--volume',str(volume),
                            str(ROOT/'tones'/(level+'.wav'))],
                           timeout=5,check=True)
            return True
        except (OSError,subprocess.SubprocessError):
            continue
    return False

def main():
    s=detection.read('transmission.json',{})
    last=None
    last_count=None
    poll=0
    snapshot={}
    last_stamp=None
    audio_due=0
    while True:
        now=time.time()
        before=json.dumps(s)
        if now>=poll:
            if not 0<=now-s.get('pulse',0)<15:
                s['pulse']=now
            path=detection.STATE/'snapshot.json'
            try: stamp=path.stat().st_mtime_ns
            except OSError: stamp=None
            if stamp!=last_stamp:
                snapshot=detection.read('snapshot.json',{})
                last_stamp=stamp
            observe(s,snapshot,now)
            req=detection.read('transmission-test.json',{})
            if req.get('level') in LEVELS and 0<=now-req.get('at',0)<30 and req['at']!=s.get('test'):
                s['test']=req['at']
                queue(s,'demo',req['level'],'TEST // '+req['level'].upper(),now)
            poll=now+2
        item=choose(s,now)
        ident=item['id'] if item else 0
        if ident!=last:
            last=ident
            last_count=(item['count'],item['active']) if item else None
            if item: item.update(shown=False,ack=False)
            print(json.dumps(item or {}),flush=True)
            audio_due=0
            sent=now
        elif item and (item['count'],item['active'])!=last_count:
            last_count=(item['count'],item['active'])
            print(json.dumps(item),flush=True)
        if item and not item['shown'] and now-sent>12:
            s['delivery']='display unconfirmed'
            detection.write('transmission.json',s)
            raise SystemExit('Panel did not confirm presentation')
        if item and item['shown'] and now>=audio_due and (item['active'] or not audio_due or s.get('audio',[0,''])[1]=='failed'):
            success=play(item['level'])
            s['audio']=[ident,'played' if success else 'failed',now]
            if not success:
                s['last_audio_failure']=[ident,item['level'],now]
                print('PipeWire delivery failed',file=sys.stderr,flush=True)
            audio_due=now+(REMIND.get(item['level'],86400) if success else 30)
            if success and not item['active']: audio_due=float('inf')
        if before!=json.dumps(s): detection.write('transmission.json',s)
        if select.select([sys.stdin],[],[],.5)[0]:
            line=sys.stdin.buffer.raw.readline(80).decode('ascii','ignore')
            if not line: return
            parts=line.strip().split()
            if not item or len(parts)!=2 or parts[1]!=str(ident): continue
            if parts[0]=='shown':
                item['shown']=True
                s['delivery']=['panel ready',ident,time.time()]
            elif parts[0]=='open':
                subprocess.Popen(['/usr/bin/konsole','-e','/usr/bin/python3',str(ROOT/'sentry.py'),'ui'],
                                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
            else: action(s,ident,parts[0],time.time())
            detection.write('transmission.json',s)

if __name__=='__main__': main()
