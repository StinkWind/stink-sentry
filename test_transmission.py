import json, os, subprocess, unittest, wave
from unittest.mock import patch
import alerts as a

def healthy(epoch, **overrides):
    sensors={k:good for k,(good,_) in a.CHECKS.items()}
    sensors["ClamAV"]="no signatures matched"
    sensors.update(overrides)
    return {"epoch":epoch,"sensors":sensors}

class Alerts(unittest.TestCase):
    def test_log_only(self):
        events=[['','WARN','LISTENERS','udp *:40000 app']]*5000
        self.assertFalse(any(a.counters({},events).values()))

    def test_priority_and_persistence(self):
        s={}
        for level in a.LEVELS:
            a.queue(s,level,level,'test',0)
        for level in reversed(a.LEVELS):
            s=json.loads(json.dumps(s))
            i=a.choose(s,1)
            self.assertEqual(i['level'],level)
            a.action(s,i['id'],'ack',1)
        self.assertIsNone(a.choose(s,1))

    def test_conditions(self):
        for key,period in [('Collector',300),('Defence',1800)]:
            s={}
            x={'status':healthy(0 if key=='Collector' else 100,Defence='partial' if key=='Defence' else 'active')}
            a.observe(s,x,100)
            i=a.choose(s,100)
            a.observe(s,x,101)
            self.assertEqual(len(s['queue']),1)
            a.action(s,i['id'],'timeout',101)
            self.assertEqual(a.choose(s,101),i)
            a.action(s,i['id'],'ack',101)
            self.assertIsNone(a.choose(s,100+period))
            self.assertEqual(a.choose(s,101+period),i)
            x['status']=healthy(102+period)
            a.observe(s,x,102+period)
            a.observe(s,x,103+period)
            self.assertEqual(len(s['queue']),1)
            self.assertEqual(a.choose(s,103+period)['level'],'recovery')

    def test_unseen_gap_and_urgency(self):
        x={'status':healthy(200),
           'transmissions':a.counters({},[['','CRIT','SENSOR','Defence: partial']])}
        s={}
        a.observe(s,x,200)
        a.observe(s,x,201)
        self.assertEqual(a.choose(s,201)['level'],'critical')
        with patch.object(a.subprocess,'run',side_effect=OSError):
            self.assertFalse(a.play('critical'))
        self.assertEqual(a.choose(json.loads(json.dumps(s)),202)['level'],'critical')

    def test_bounded_and_plain(self):
        s={}
        for n in range(1,1001):
            a.observe(s,{'status':healthy(1),'transmissions':{'PROCESS':n,'$(foo)':1}},1)
        self.assertEqual(len(s['queue']),1)
        self.assertEqual(a.choose(s,1)['count'],1000)
        self.assertNotIn('foo',a.choose(s,1)['title'])

    @patch.dict(os.environ,{'SENTRY_BLUETOOTH_ADDRESS':'02:00:00:00:00:01','SENTRY_SPEAKER_DEVICE':'alsa_card.example'})
    def test_approved_audio_priority(self):
        gt = {'properties': {'api.bluez5.address': '02:00:00:00:00:01',
                             'device.bus': 'bluetooth', 'object.serial': '42'}, 'mute': False}
        laptop = {'properties': {'device.name': 'alsa_card.example',
                                 'object.serial': '61'}, 'active_port': 'analog-output-speaker', 'mute': False}
        other = {'properties': {'object.serial': '99', 'device.description': 'Other speaker'}, 'mute': False}
        headphones = dict(laptop, active_port='analog-output-headphones')
        unrelated_gt = {'properties': {'api.bluez5.address': '00:00:00:00:00:00',
                                       'device.bus': 'bluetooth','object.serial': '77'}, 'mute': False}
        self.assertEqual(a.approved_outputs([laptop, other, gt]), [gt,laptop])
        self.assertEqual(a.approved_outputs([other,headphones,unrelated_gt]), [])
        self.assertEqual(a.approved_outputs([other,laptop]), [laptop])
        result = lambda sinks: subprocess.CompletedProcess([],0,json.dumps(sinks),'')
        with patch.object(a.subprocess,'run',side_effect=[result([other,laptop,gt]),None]) as run:
            self.assertTrue(a.play('notice'))
            args=run.call_args.args[0]
            self.assertEqual(args[args.index('--target')+1],'42')
            self.assertEqual(json.loads(args[args.index('--properties')+1]),
                             {'node.dont-fallback':True,'node.dont-move':True,'node.dont-reconnect':True})
            self.assertEqual(run.call_count,2)
        with patch.object(a.subprocess,'run',side_effect=[result([gt,laptop]),OSError(),None]) as run:
            self.assertTrue(a.play('warning'))
            self.assertEqual(run.call_args.args[0][2],'61')
            self.assertEqual(run.call_count,3)
        with patch.object(a.subprocess,'run',side_effect=[result([other,laptop]),None]) as run:
            self.assertTrue(a.play('critical'))
            self.assertEqual(run.call_args.args[0][2],'61')
        with patch.object(a.subprocess,'run',return_value=result([other,headphones])) as run:
            self.assertFalse(a.play('lost'))
            self.assertEqual(run.call_count,1)
        with patch.object(a.subprocess,'run',return_value=result([dict(gt,mute=True),laptop])) as run:
            self.assertFalse(a.play('notice'))
            self.assertEqual(run.call_count,1)
        with patch.object(a.subprocess,'run',side_effect=[result([gt,laptop]),OSError(),OSError()]) as run:
            self.assertFalse(a.play('recovery'))
            self.assertEqual(run.call_count,3)

    @patch.dict(os.environ,{'SENTRY_BLUETOOTH_ADDRESS':'','SENTRY_SPEAKER_DEVICE':''})
    def test_unconfigured_audio_fails_closed(self):
        sink={'properties':{'object.serial':'123','device.bus':'bluetooth',
                            'api.bluez5.address':'02:00:00:00:00:01'},'mute':False}
        self.assertEqual(a.approved_outputs([sink]),[])
        with patch.object(a.subprocess,'run',return_value=subprocess.CompletedProcess([],0,json.dumps([sink]),'')) as run:
            self.assertFalse(a.play('critical'))
            self.assertEqual(run.call_count,1)

    def test_audit_scan_and_missing_sensor(self):
        events=[['','WARN',k,'synthetic'] for k in ('AUDIT','SCAN ERROR','SCAN LIMIT')]
        self.assertEqual(sum(a.counters({},events).values()),3)
        x={'status':healthy(100)}
        del x['status']['sensors']['Defence']
        s={}
        a.observe(s,x,100)
        self.assertEqual(a.choose(s,100)['title'],'NETWORK DEFENCE DEGRADED')
        a.observe(s,{'status':healthy(101)},101)
        self.assertFalse(s['flags']['Defence'])

    def test_pcm(self):
        for level,duration in zip(a.LEVELS,[.12,.25,.35,.8,1.5]):
            with wave.open(str(a.ROOT/'tones'/(level+'.wav'))) as f:
                self.assertEqual(f.getnframes()/f.getframerate(),duration)
                self.assertEqual(f.getnchannels(),1)

    def test_worker_restart_and_heartbeat(self):
        import os, subprocess, sys, tempfile, time, select
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(os.environ,XDG_STATE_HOME=tmp,SENTRY_VOLUME='0')
            def start():
                proc=subprocess.Popen([sys.executable,'-B',str(a.ROOT/'alerts.py')],env=env,
                                      stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
                self.addCleanup(proc.stdout.close)
                self.addCleanup(proc.stdin.close)
                self.addCleanup(proc.wait,timeout=3)
                self.addCleanup(proc.terminate)
                return proc
            def read(proc):
                self.assertTrue(select.select([proc.stdout],[],[],4)[0])
                return json.loads(proc.stdout.readline())
            proc=start()
            lost=read(proc)
            self.assertEqual(lost['level'],'lost')
            state=Path(tmp)/'stink-sentry'/'transmission.json'
            for _ in range(100):
                if state.exists(): break
                time.sleep(.01)
            proc.terminate()
            proc.wait(timeout=3)
            proc=start()
            self.assertEqual(read(proc)['id'],lost['id'])
            proc.stdin.write('ack '+str(lost['id'])+'\n')
            proc.stdin.flush()
            self.assertEqual(read(proc),{})
            (state.parent/'snapshot.json').write_text(json.dumps({'status':healthy(time.time())}))
            self.assertEqual(read(proc)['level'],'recovery')
