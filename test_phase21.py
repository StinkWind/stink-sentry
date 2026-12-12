"""Offline regression tests; never alter live collector state."""
import json, tempfile, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import detection, sentry

class Phase21(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        for module in (detection,sentry):
            self.addCleanup(setattr,module,"STATE",module.STATE)
            module.STATE=root
    def test_audit_burst_atomic_commit(self):
        rows=[json.dumps({"__CURSOR":str(i),"_AUDIT_TYPE_NAME":"AVC"}) for i in range(1,42)]
        with patch.object(detection.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout="\n".join(rows))):
            cursor,hits,_=detection.audit("0")
        self.assertEqual((cursor,len(hits)),("41",41))
        with patch.object(sentry,"files",return_value={}),patch.object(sentry,"processes",return_value=[]),patch.object(sentry,"health",return_value={}),patch.object(sentry,"run",return_value=""),patch.object(detection,"audit",return_value=(cursor,hits,"journal readable")):
            sentry.collect(True)
        snapshot=detection.read("snapshot.json",{})
        self.assertEqual(snapshot["baseline"]["audit_cursor"],"41")
        self.assertEqual(sum(e[2]=="AUDIT" for e in snapshot["incidents"]),41)
    def test_audit_malformed_preserves_cursor(self):
        rows=json.dumps({"__CURSOR":"1","_AUDIT_TYPE_NAME":"AVC"})+"\n{bad"
        with patch.object(detection.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=rows)):
            self.assertEqual(detection.audit("0"),("0",[],"unavailable"))
    def test_bounded_retention(self):
        records=[sentry.event("WARN","AUDIT","test")]*5001
        retained,evicted=sentry.retain([],records,0)
        self.assertEqual((len(retained),evicted),(5000,1))
    def test_scan_outcomes(self):
        for out,err,rc,state,hits,limits in [
            ("Scanned files: 5\n","",0,"no signatures matched",0,0),
            ("sample: Eicar-Test-Signature FOUND\nScanned files: 1\n","",1,"signature match",1,0),
            ("sample: Heuristics.Limits.Exceeded FOUND\nScanned files: 1\n","",1,"partial / errors",0,1),
            ("sample: Heuristics.Encrypted.Zip FOUND\nScanned files: 1\n","",1,"partial / errors",0,1),
            ("Scanned files: 0\n","",0,"partial / errors",0,0),
            ("","database error",2,"partial / errors",0,0)]:
            with self.subTest(state=state,output=out):
                r=detection.scan_result(SimpleNamespace(stdout=out,stderr=err,returncode=rc))
                self.assertEqual((r["state"],r["hit_count"],r["limit_count"]),(state,hits,limits))
    def test_heartbeat(self):
        with patch.object(detection.subprocess,"run",return_value=SimpleNamespace(returncode=0)) as notify:
            detection.heartbeat(); detection.heartbeat()
            self.assertEqual(notify.call_count,1)
            detection.write("snapshot.json",{"status":{"epoch":time.time()}})
            detection.heartbeat()
            self.assertFalse(detection.read("heartbeat.json",{})["notified"])
    def test_alert_transport_heartbeat(self):
        with patch.object(detection.subprocess,"run",return_value=SimpleNamespace(returncode=0)) as notify:
            detection.write("snapshot.json",{"status":{"epoch":time.time()},"transmission_enabled":True})
            detection.heartbeat(); detection.heartbeat()
            self.assertEqual(notify.call_count,1)
            self.assertIn("ALERT TRANSPORT OFFLINE",notify.call_args.args[0])
            detection.write("transmission.json",{"pulse":time.time()})
            detection.heartbeat()
            self.assertFalse(detection.read("heartbeat.json",{})["transport_notified"])
            detection.write("transmission.json",{"pulse":time.time(),"delivery":"display unconfirmed"})
            detection.heartbeat()
            self.assertEqual(notify.call_count,2)
    def test_reputation_expiry(self):
        def feed(stamp):
            detection.write("drop.json",{"4":{"nets":["8.8.8.0/24"],"metadata":{"timestamp":stamp}}})
        feed(time.time())
        d=detection.Drop()
        self.assertEqual(d.check(["test 8.8.8.8:443"])[1],["test 8.8.8.8:443"])
        feed(time.time()-100000)
        self.assertFalse(d.check(["test 8.8.8.8:443"])[1])
    def test_private_atomic_state(self):
        detection.write("example.json",{"test":1})
        self.assertEqual(detection.read("example.json",{}),{"test":1})
        self.assertEqual((detection.STATE/"example.json").stat().st_mode&0o777,0o600)

if __name__=="__main__": unittest.main()
