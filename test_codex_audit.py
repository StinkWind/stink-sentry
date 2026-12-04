import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import detection
import sentry


class AuditRegression(unittest.TestCase):
    def test_signature_classification_uses_scanner_label(self):
        proc = SimpleNamespace(stdout="Heuristics.Limits.sample: Example FOUND\nScanned files: 1\nInfected files: 1", stderr="", returncode=1)
        self.assertEqual(detection.scan_result(proc)["state"], "signature match")

    def test_partial_scan_preserves_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Downloads").mkdir()
            proc = SimpleNamespace(stdout="Scanned files: 1\nTotal errors: 1", stderr="", returncode=0)
            with patch.object(detection, "HOME", root), patch.object(detection, "STATE", root), patch.object(detection.subprocess, "run", return_value=proc):
                detection.write("scan.json", {"last_complete": 42})
                detection.scan()
                self.assertEqual(detection.read("scan.json", {})["last_complete"], 42)

    def test_defence_sensor_states(self):
        self.assertFalse(sentry.degraded_sensor("Defence", "active"))
        for state in ("partial", "unavailable", "unverified / stale"):
            self.assertTrue(sentry.degraded_sensor("Defence", state))

class DefenseFollowup(unittest.TestCase):
    def test_unreadable_history_is_preserved(self):
        import defense
        with tempfile.TemporaryDirectory() as tmp, patch.object(defense, "ROOT", Path(tmp)):
            path = Path(tmp) / "ledger.json"
            for contents in ("{bad", "null", "{}"):
                path.write_text(contents)
                self.assertIsNone(defense.checkpoint({"4": 1})["total"])
                self.assertEqual(path.read_text(), contents)

    def test_witness_mismatch_retains_previous(self):
        import defense
        from time import time
        old = {"4":{"nets":["8.8.8.0/24"],"metadata":{"timestamp":int(time())}}}
        import json
        def feed(net):
            return json.dumps({"cidr":net}) + "\n" + json.dumps({"type":"metadata","records":1,"timestamp":int(time())})
        records = [{"raw":{"4":feed("8.8.8.0/24")},"errors":[]},{"raw":{"4":feed("9.9.9.0/24")},"errors":[]}]
        with tempfile.TemporaryDirectory() as tmp, patch.object(defense, "ROOT", Path(tmp)), patch.object(defense, "candidates", side_effect=records), patch.object(defense, "apply", return_value={"4":1}) as apply:
            defense.write(Path(tmp)/"drop.json", old)
            defense.update()
            self.assertEqual(apply.call_args.args, (old, old))
            self.assertIn("differs", defense.read(Path(tmp)/"update.json", {})["errors"][0])
