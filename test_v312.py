import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import defense
import sentry

class V312(unittest.TestCase):
    def test_fetch_cache_bypass_preserves_validation(self):
        def raw(v):
            return (json.dumps({"cidr":"8.8.8.0/24" if v==4 else "2606:4700::/32"})+"\n"+json.dumps({"type":"metadata","records":1,"timestamp":time.time()})).encode()
        class Response:
            url="https://www.spamhaus.org/drop/"
            def __init__(self,v): self.v=v
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def read(self,n): return raw(self.v)
        with tempfile.TemporaryDirectory() as tmp, patch.object(defense.urllib.request,"urlopen",side_effect=lambda req,timeout: Response(4 if "drop_v4" in req.full_url else 6)) as fetch:
            defense.fetch(Path(tmp))
            self.assertEqual(set(defense.read(Path(tmp)/"candidate.json",{})["raw"]),{"4","6"})
            for call in fetch.call_args_list:
                req=call.args[0]
                self.assertIn("?sentry_refresh=",req.full_url)
                self.assertEqual(req.get_header("Cache-control"),"no-cache")
    def test_listener_levels(self):
        cases={"tcp 127.0.0.1:8000 app":"INFO","tcp [::1]:9000 app":"INFO","tcp 0.0.0.0:49152 app":"WARN","udp 0.0.0.0:49153 demo":"WARN","udp 0.0.0.0:49153 unknown":"WARN","udp *:5353 app":"WARN"}
        for msg,level in cases.items():
            self.assertEqual(sentry.listener_level(msg),level)
    def test_listener_repeat_preserved_as_info(self):
        msg="tcp 0.0.0.0:9000 app"
        history=[sentry.event("WARN","LISTENERS",msg)]
        self.assertEqual(sentry.listener_events([msg],[],history,time.time())[0][1],"INFO")
        self.assertEqual(sentry.listener_events([msg],[],history,time.time()+3601)[0][1],"WARN")
        self.assertEqual(sentry.listener_events([msg],[msg],[],time.time()),[])
