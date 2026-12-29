import sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import advisor
import linktriage as n

class AdviceTests(unittest.TestCase):
    def row(self,**changes):
        return dict(ts=datetime.now(timezone.utc).isoformat(),diagnosis="Healthy probes",outage_state="up",adapter_kind="Wi-Fi",adapter_state="Connected",gw_state="ok",a_state="ok",b_state="ok",dns_state="ok",http_state="ok")|changes
    def test_waiting_when_stale(self):
        for rows in ([],[self.row(ts="2000-01-01T00:00:00+00:00")]):
            a=advisor.support_advice(rows,{})
            self.assertEqual(a["summary"],"Waiting for a fresh measurement")
            self.assertEqual(a["evidence"],[])
    def test_link_down(self):
        a=advisor.support_advice([self.row(diagnosis="Wi-Fi disconnected",adapter_state="Disconnected",outage_state="down")],{})
        self.assertIn("Reconnect",a["actions"][0]["title"])
    def test_dns(self):
        a=advisor.support_advice([self.row(diagnosis="System DNS resolution failed",dns_state="failed",dns_cf="ok")],{})
        self.assertIn("DNS",a["actions"][0]["title"])
        self.assertTrue(any(x["label"]=="Independent DNS" for x in a["evidence"]))
    def test_upstream(self):
        a=advisor.support_advice([self.row(diagnosis="External path failure suspected",outage_state="down")],{})
        self.assertIn("WAN",a["actions"][0]["title"])
        self.assertIn("cannot prove",a["actions"][1]["why"])
    def test_activity_specific(self):
        a=advisor.support_advice([self.row()],{"activities":{"gaming":{"level":"poor","detail":"Recent ICMP misses"},"watching":{"level":"unknown","detail":"Not measured"}}})
        self.assertIn("wired",a["contexts"]["gaming"]["action"]["title"])
        self.assertIn("download",a["contexts"]["watching"]["action"]["title"])
    def test_monitor_disconnect_recovery(self):
        current={"down":False}
        def adapter(prev,gateway):
            wifi={"kind":"Wi-Fi","status":"Disconnected" if current["down"] else "Up","interface_id":"secret-guid","ips":[] if current["down"] else ["192.168.1.10"],"gateway":not current["down"],"gateways":[] if current["down"] else ["192.168.1.1"],"prefixes":{"192.168.1.10":24},"dhcp":"Enabled"}
            return n.summarize_adapters([wifi,{"kind":"Ethernet","status":"Up","interface_id":"vpn1"},{"kind":"Ethernet","status":"Up","interface_id":"vm2"}],prev,gateway)
        def ping(host):
            if not host:return "unavailable",None
            return ("no_reply",None) if current["down"] else ("ok",12)
        with tempfile.TemporaryDirectory() as td:
            monitor=n.Monitor(n.Store(Path(td)/"test.db"))
            with patch.object(n,"default_gateway",side_effect=lambda:None if current["down"] else "192.168.1.1"),patch.object(n,"adapter_snapshot",side_effect=adapter),patch.object(n,"ping",side_effect=ping),patch.object(n,"dns_probe",side_effect=lambda:("failed",None) if current["down"] else ("ok",8)),patch.object(n,"https_probe",side_effect=lambda:("failed",None,"test","offline") if current["down"] else ("ok",100,"test","HTTP 204")):
                healthy=monitor.capture()
                self.assertEqual(healthy["diagnosis"],"Healthy probes")
                current["down"]=True
                down=monitor.capture()
                self.assertEqual(down["diagnosis"],"Wi-Fi disconnected")
                self.assertEqual(down["adapter_state"],"Disconnected")
                self.assertIn("Reconnect",monitor.extra_status(monitor.store.all())["assistant"]["actions"][0]["title"])
                current["down"]=False
                recovery=monitor.capture()
                self.assertEqual(recovery["diagnosis"],"Healthy probes")
            self.assertNotIn("secret-guid",str(monitor.store.all()))
if __name__=="__main__":unittest.main()
