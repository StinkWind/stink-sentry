"""Offline tests for narrow, expiring outbound rules."""
import json,time,unittest
import defense
class Phase3(unittest.TestCase):
    def raw(self,net,stamp,count=1):
        return json.dumps({"cidr":net})+"\n"+json.dumps({"type":"metadata","records":count,"timestamp":stamp})
    def test_valid_feed(self):
        now=time.time()
        self.assertEqual(defense.parse(self.raw("8.8.8.0/24",now),4,now)["nets"],["8.8.8.0/24"])
    def test_unsafe_feeds(self):
        now=time.time()
        for net in ("127.0.0.0/8","0.0.0.0/0","224.0.0.0/4","192.168.0.0/16"):
            with self.subTest(net=net),self.assertRaises(ValueError):
                defense.parse(self.raw(net,now),4,now)
    def test_stale_and_mismatched_metadata(self):
        now=time.time()
        for raw in (self.raw("8.8.8.0/24",now-100000),self.raw("8.8.8.0/24",now,2)):
            with self.assertRaises(ValueError): defense.parse(raw,4,now)
    def test_rule_scope(self):
        now=time.time()
        data={"4":defense.parse(self.raw("8.8.8.0/24",now),4,now)}
        s,c=defense.rule_script(data,now)
        self.assertEqual(c,{"4":1})
        self.assertIn("destroy table inet stink_sentry",s)
        self.assertIn("ct state established,related return",s)
        self.assertIn("policy accept",s)
        self.assertNotIn("flush ruleset",s)
        _,c=defense.rule_script(data,now+100000)
        self.assertEqual(c,{})
if __name__=="__main__": unittest.main()
