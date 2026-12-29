import sys, struct, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import deep_probe as d
import linktriage as n

class DeepTests(unittest.TestCase):
    def row(self,**kwargs):
        return dict(gw_state="ok",a_state="no_reply",b_state="no_reply",dns_state="failed",http_state="failed",adapter_state="Connected",ipv4_state="Configured",dhcp_state="Enabled")|kwargs
    def answer(self,id=42,flags=0x8180):
        return struct.pack("!6H",id,flags,1,1,0,0)+d.QUESTION+b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+b"\x01\x02\x03\x04"
    def test_dns_valid(self):
        self.assertEqual(d.parse_dns(self.answer(),42),"ok")
    def test_dns_mismatch_and_truncated(self):
        self.assertEqual(d.parse_dns(self.answer(),41),"invalid")
        self.assertEqual(d.parse_dns(self.answer()[:-1],42),"invalid")
        self.assertEqual(d.parse_dns(self.answer(flags=0x8380),42),"truncated")
        self.assertEqual(d.parse_dns(self.answer(flags=0x8182),42),"rcode 2")
    def test_dns_query_wrong_name(self):
        self.assertEqual(d.parse_dns(self.answer().replace(b"example",b"unknown"),42),"invalid")
    def test_system_dns(self):
        row=self.row(dns_cf="ok")
        self.assertEqual(d.refine(row,n.classify(row))[0],"System DNS resolution failed")
        self.assertEqual(n.outage_state(row),"up")
    def test_tcp_partial(self):
        row=self.row(tcp_google="ok")
        self.assertEqual(d.refine(row,n.classify(row))[0],"Partial external reachability")
        self.assertEqual(n.outage_state(row),"up")
    def test_dhcp_apipa(self):
        row=self.row(gw_state="unavailable",ipv4_state="Link-local (APIPA)")
        self.assertEqual(d.refine(row,n.classify(row))[0],"DHCP address not obtained")
    def test_dhcp_missing_transient(self):
        row=self.row(gw_state="unavailable",ipv4_state="Missing",dhcp_samples=1)
        self.assertEqual(d.refine(row,n.classify(row))[0],"Possible DHCP issue")
        row["dhcp_samples"]=3
        self.assertEqual(d.refine(row,n.classify(row))[0],"DHCP address not obtained")
    def test_gateway_arp(self):
        row=self.row(gw_state="no_reply",gateway_arp="unresolved",gateway_tcp="timeout")
        self.assertEqual(d.refine(row,n.classify(row))[0],"Gateway address resolution unsuccessful")
    def test_upstream(self):
        row=self.row(dns_cf="timeout",dns_google="timeout",tcp_cf="timeout",tcp_google="timeout")
        self.assertEqual(d.refine(row,n.classify(row))[0],"External path failure suspected")
        row["tcp_cf"]="unavailable"
        self.assertEqual(d.refine(row,n.classify(row))[0],"Possible upstream issue")
    def test_disconnected_not_overridden(self):
        row=self.row(gw_state="unavailable",adapter_kind="Wi-Fi",adapter_state="Disconnected")
        self.assertEqual(d.refine(row,n.classify(row))[0],"Wi-Fi disconnected")
    def test_capture_extended_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            monitor=n.Monitor(n.Store(Path(td)/"test.db"),"192.168.1.1")
            with patch.object(n,"ping",return_value=("no_reply",None)),patch.object(n,"dns_probe",return_value=("failed",None)),patch.object(n,"https_probe",return_value=("failed",None,None,"timeout")),patch.object(n,"adapter_snapshot",return_value=dict(adapter_state="Connected",adapter_kind="Wi-Fi",ipv4_state="Configured",dhcp_state="Enabled")),patch.object(d,"dns_direct",return_value="ok"),patch.object(d,"tcp_direct",return_value="timeout"),patch.object(d,"gateway_tcp",return_value="timeout"):
                row=monitor.capture()
            self.assertEqual(row["diagnosis"],"System DNS resolution failed")
            self.assertEqual(monitor.store.recent()[0]["dns_cf"],"ok")
if __name__=="__main__": unittest.main()
