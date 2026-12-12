import os, hashlib, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import sentry, detection

class Monitoring(unittest.TestCase):
    def test_warning_window(self):
        msg = 'udp *:45000 Discord'
        history = [sentry.event('WARN','LISTENERS',msg)]
        now = sentry.datetime.fromisoformat(history[0][0]).timestamp()
        for delta, severity in [(-1,'WARN'),(3599,'INFO'),(3600,'WARN')]:
            self.assertEqual(sentry.listener_events([msg],[],history,now+delta)[0][1],severity)
        self.assertEqual(sentry.listener_events(['udp *:45001 Discord'],[],history,now)[0][1],'WARN')

    def test_large_file_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'wallet'
            with p.open('wb') as f:
                f.truncate(34*1024*1024)
            first = sentry.fingerprint(p,True)
            self.assertEqual(len(first),6)
            with patch.object(hashlib,'file_digest',wraps=hashlib.file_digest) as digest:
                self.assertEqual(sentry.fingerprint(p,True),first)
                digest.assert_not_called()
                with p.open('r+b') as f:
                    f.write(b'x')
                self.assertNotEqual(sentry.fingerprint(p,True)[5],first[5])
                digest.assert_called_once()
            link = Path(tmp)/'link'
            link.symlink_to(p)
            self.assertEqual(sentry.fingerprint(link,True)[5],str(p))

    def test_retry_preserves_urgency_and_counts_repeats(self):
        msg = 'udp *:45000 Discord'
        snap = {'pending':1,'pending_critical':True,'baseline':{'listeners':[]},
                'incidents':[sentry.event('WARN','LISTENERS',msg)]}
        with (tempfile.TemporaryDirectory() as tmp, patch.object(sentry,'STATE',Path(tmp)),
              patch.object(detection,'STATE',Path(tmp)), patch.object(sentry,'files',return_value={}),
              patch.object(sentry,'processes',return_value=[]), patch.object(sentry,'health',return_value={}),
              patch.object(detection,'audit',return_value=(None,[],'journal readable')),
              patch.object(sentry,'external_json',return_value={'epoch':time.time(),'state':'active','families':{k:{'active':True,'expires':time.time()+60} for k in '46'}}),
              patch.object(sentry,'run',side_effect=['udp UNCONN 0 0 *:45000 *:* users:(("Discord",pid=1))',None,'','']) as run,
              patch.dict(os.environ,{'SENTRY_TRANSMISSIONS':'1'}),patch.object(time,'sleep',side_effect=StopIteration),patch.object(time,'monotonic',return_value=100)):
            sentry.save('snapshot.json',snap)
            for failed in (True,False):
                with self.assertRaises(StopIteration):
                    sentry.collect_locked(False)
                self.assertEqual(run.call_args.args[2],'critical')
                state = sentry.load('snapshot.json',{})
                self.assertEqual(state['pending_critical'],failed)
                self.assertEqual(state['status']['listener_repeats'],1)

    def test_wallet_review(self):
        current = [0o100755,1000,1000,10,1,'a'*64]
        for ref, expected in [(current,'ok'),(None,'no reference digest'),(current[:5]+['b'*64],'digest changed / review')]:
            self.assertEqual(sentry.wallet_status(current,ref),expected)
        self.assertEqual(sentry.wallet_status(current[:5],current),'unavailable')
