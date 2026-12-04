"""Offline security regression tests, no live firewall or service changes."""
import copy
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import defense
import detection

class Phase31(unittest.TestCase):
    def fixture(self):
        now=time.time()
        data={"4":{"nets":["8.8.8.0/24"],"metadata":{"timestamp":now}}}
        ident={"family":"inet","table":defense.TABLE}
        sets=[{"set":{**ident,"name":name,"type":kind,"flags":["interval","timeout"],"elem":elem}} for name,kind,elem in (
            ("drop4","ipv4_addr",[{"elem":{"val":{"prefix":{"addr":"8.8.8.0","len":24}},"expires":93599}}]),("drop6","ipv6_addr",[]))]
        rules=[
            [defense.match({"meta":{"key":"oifname"}},"lo"),{"return":None}],
            [defense.match({"ct":{"key":"state"}},["established","related"],"in"),{"return":None}],
            [defense.match({"fib":{"result":"type","flags":["daddr"]}},"local"),{"return":None}]]
        entries=[{"table":{"family":"inet","name":defense.TABLE}},{"chain":{**ident,"name":"output","type":"filter","hook":"output","prio":-5,"policy":"accept"}}]+sets
        entries += [{"rule":{**ident,"chain":"output","expr":r}} for r in rules]
        for v,proto,icmp in ((4,"ip","icmp"),(6,"ip6","icmpv6")):
            entries.append({"rule":{**ident,"chain":"output","comment":f"sentry-drop{v}","expr":[defense.match({"payload":{"protocol":proto,"field":"daddr"}},f"@drop{v}"),{"counter":{"packets":1,"bytes":60}},{"reject":{"type":icmp,"expr":"port-unreachable"}}]}})
        return {"nftables":entries},data,now

    def test_strict_firewall(self):
        raw,data,now=self.fixture()
        self.assertEqual(defense.verify(raw,data,now)[1],{"4":1,"6":1})
        for name,change in [
            ("dormant",lambda e:e[0]["table"].update(flags=["dormant"])),
            ("priority",lambda e:e[1]["chain"].update(prio=0)),
            ("missing range",lambda e:e[2]["set"]["elem"].clear()),
            ("missing expiry",lambda e:e[2]["set"]["elem"][0]["elem"].pop("expires")),
            ("wrong verdict",lambda e:e[-2]["rule"]["expr"].__setitem__(2,{"accept":None})),
            ("wrong destination",lambda e:e[-2]["rule"]["expr"][0]["match"].update(right="@drop6")),
            ("wrong order",lambda e:e.__setitem__(slice(-2,None),list(reversed(e[-2:])))),
            ("extra rule",lambda e:e.append(copy.deepcopy(e[-1])))]:
            with self.subTest(name=name):
                test=copy.deepcopy(raw); change(test["nftables"])
                with self.assertRaises(ValueError): defense.verify(test,data,now)

    def test_refresh_preserves_rules(self):
        _,data,now=self.fixture()
        script,counts=defense.rule_script(data,now,replace=False)
        self.assertEqual(counts,{"4":1})
        self.assertIn("flush set inet stink_sentry drop4",script)
        self.assertNotIn("destroy table",script)
        self.assertNotIn("add rule",script)

    def test_persistent_counter(self):
        with tempfile.TemporaryDirectory() as td,patch.object(defense,"ROOT",Path(td)):
            a=defense.checkpoint({"4":7,"6":0})
            b=defense.checkpoint({"4":7,"6":2})
            c=defense.checkpoint({"4":1,"6":2})
            self.assertEqual((a["total"],b["total"],c["total"]),(7,9,10))
            self.assertTrue(c["counter_gap"])
            self.assertEqual(json.loads((Path(td)/"ledger.json").read_text())["total"],10)

    def test_ambiguous_scan(self):
        for out,code in (("Scanned files: 1\nInfected files: 1\n",1),("Scanned files: 1\n",1),("Scanned files: 1\nInfected files: 1\n",0)):
            r=detection.scan_result(SimpleNamespace(stdout=out,stderr="",returncode=code))
            self.assertTrue(r["unresolved"])
            self.assertEqual(r["state"],"unresolved detection / review")
            self.assertTrue(r["hits"])

    def test_malformed_feed(self):
        for text in ("[]","null","", '{"cidr":"8.8.8.0/24"}\n[]'):
            with self.assertRaises(ValueError): defense.parse(text,4,time.time())

if __name__=="__main__": unittest.main()
