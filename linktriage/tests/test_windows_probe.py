import ctypes as C
import sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_probe as w
import linktriage as n

class NativeTests(unittest.TestCase):
    def failed(self):
        return dict(gw_state="unavailable",a_state="no_reply",b_state="no_reply",dns_state="failed",http_state="failed",outage_state="down")

    def test_native_state_mapping(self):
        self.assertEqual(w._status(2,1,4),"Disconnected")
        self.assertEqual(w._status(2,2,None),"Disabled")
        self.assertEqual(w._status(2,None,None),"Link down")
        self.assertEqual(w._status(1,1,1),"Up")
        self.assertEqual(w._status(1,1,5),"Transitioning")

    def test_native_ipv4_structure(self):
        buf=C.create_string_buffer(512); start=C.addressof(buf)
        node=w.AddressNode.from_address(start)
        node.next=None; node.socket.address=start+128; node.socket.length=16
        C.memmove(start+128,b'\x02\x00\x00\x00\xc0\xa8\x01\x01'+b'\0'*8,16)
        self.assertEqual(w._ipv4_addresses(start,start,start+512),["192.168.1.1"])
        node.next=start
        with self.assertRaises(ValueError): w._ipv4_addresses(start,start,start+512)

    def test_native_adapter_mocked_api_buffer(self):
        dll=Mock()
        def gaa(family,flags,reserved,buf,size):
            start=C.addressof(buf)
            a=w.Adapter.from_address(start)
            a.length=C.sizeof(w.Adapter); a.index=5; a.iftype=71; a.oper=2
            a.flags=4; a.next=None
            return 0
        def entry(ptr):
            C.cast(ptr,C.POINTER(w.IfRow)).contents.admin=1
            return 0
        dll.GetAdaptersAddresses.side_effect=gaa; dll.GetIfEntry.side_effect=entry
        with patch.object(w.C,"WinDLL",return_value=dll,create=True),patch.object(w,"_wlan_states",return_value={}):
            self.assertEqual(w.native_adapters()[0]["status"],"Link down")
            self.assertEqual(w.native_adapters()[0]["kind"],"Wi-Fi")
    def test_native_outage_path(self):
        adapter=dict(kind="Wi-Fi",status="Disconnected",ips=[],gateway=False,dhcp="Enabled",source="Windows IP Helper + WLAN API")
        with patch.object(n,"WIN",True),patch.object(w,"native_adapters",return_value=[adapter]),patch.object(n,"run") as run:
            info=n.adapter_snapshot("Wi-Fi")
            run.assert_not_called()
        row=self.failed()|info
        row["diagnosis"]=n.classify(row)[0]
        self.assertEqual(row["diagnosis"],"Wi-Fi disconnected")
        self.assertEqual(n.evidence_level(row),"Observed local link state")
    def test_down_link_without_wlan_not_called_disabled(self):
        row=self.failed()|dict(adapter_kind="Wi-Fi",adapter_state="Link down")
        row["diagnosis"]=n.classify(row)[0]
        self.assertEqual(row["diagnosis"],"Wi-Fi link down")
        self.assertEqual(n.evidence_level(row),"Observed local link state")
    def test_healthy_alternate_route(self):
        row=self.failed()|dict(adapter_kind="Wi-Fi",adapter_state="Disconnected",a_state="ok",b_state="ok",dns_state="ok",http_state="ok")
        self.assertEqual(n.classify(row)[0],"Healthy probes")
    def test_router_local_suspected(self):
        row=self.failed()|dict(adapter_state="Connected",gw_state="no_reply",ipv4_state="Configured")
        row["diagnosis"]=n.classify(row)[0]
        self.assertEqual(row["diagnosis"],"Possible local gateway issue")
        self.assertEqual(n.evidence_level(row),"Suspected fault area")
    def test_upstream_only_suspected(self):
        row=self.failed()|dict(adapter_state="Connected",gw_state="ok",ipv4_state="Configured")
        row["diagnosis"]=n.classify(row)[0]
        self.assertEqual(row["diagnosis"],"Possible upstream issue")
        self.assertEqual(n.evidence_level(row),"Suspected fault area")
    def test_conflicting_unrouted_adapter(self):
        items=[dict(kind="Wi-Fi",status="Disconnected"),dict(kind="Ethernet",status="Up",gateway=False)]
        self.assertEqual(n.summarize_adapters(items,"Wi-Fi")["adapter_state"],"Unknown")
    def test_new_column_stored(self):
        with tempfile.TemporaryDirectory() as td:
            store=n.Store(Path(td)/"test.db")
            store.add(dict(ts="2026-12-29T12:00:00+00:00",evidence_level="Observed local link state"))
            self.assertEqual(store.recent()[0]["evidence_level"],"Observed local link state")
if __name__=="__main__": unittest.main()
