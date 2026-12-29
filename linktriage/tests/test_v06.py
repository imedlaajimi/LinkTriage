import sys, tempfile, time, unittest, ctypes as C
from pathlib import Path
from unittest.mock import patch, Mock, MagicMock
from datetime import datetime,timezone
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import linktriage as n
import connection_tools as e
import windows_probe as w

class V06Tests(unittest.TestCase):
    def wifi(self,status="Up",gateway=True):
        return dict(kind="Wi-Fi",status=status,interface_id="{WIFI-1}",ips=["192.168.1.10"] if gateway else [],gateway=gateway,gateways=["192.168.1.1"] if gateway else [],prefixes={"192.168.1.10":24},dhcp="Enabled")
    def test_exact_interface_disconnected_over_multiple_other_adapters(self):
        items=[self.wifi("Disconnected",False),dict(kind="Ethernet",status="Up",interface_id="vpn1",gateway=False),dict(kind="Ethernet",status="Up",interface_id="vm2",gateway=False)]
        prev={"id":"wifi-1","kind":"Wi-Fi"}
        info=n.summarize_adapters(items,prev,None)
        self.assertEqual(info["adapter_kind"],"Wi-Fi")
        self.assertEqual(info["adapter_state"],"Disconnected")
        row=dict(gw_state="unavailable",a_state="no_reply",b_state="no_reply",dns_state="failed",http_state="failed")|info
        self.assertEqual(n.classify(row)[0],"Wi-Fi disconnected")
    def test_route_switch_uses_new_adapter(self):
        items=[self.wifi("Disconnected",False),dict(kind="Ethernet",status="Up",interface_id="eth1",gateway=True,gateways=["10.0.0.1"],ips=["10.0.0.5"],prefixes={"10.0.0.5":24})]
        info=n.summarize_adapters(items,{"id":"wifi-1","kind":"Wi-Fi"},"10.0.0.1")
        self.assertEqual(info["_interface_id"],"eth1")
        self.assertEqual(info["_local_ip"],"10.0.0.5")
    def test_missing_previous_never_invents_disconnect(self):
        info=n.summarize_adapters([dict(kind="Ethernet",status="Up",interface_id="eth1")],{"id":"wifi-1","kind":"Wi-Fi"},None)
        self.assertTrue(info["_tracked_missing"])
        self.assertEqual(info["adapter_state"],"Unknown")
    def test_route_match_prefix(self):
        info=n.summarize_adapters([self.wifi()],"Wi-Fi","192.168.1.1")
        self.assertTrue(info["_route_match"])
        self.assertEqual(info["_prefix"],24)
    def test_scope_is_local_private_bounded(self):
        self.assertEqual(str(e.discovery_scope("10.43.64.5",16,"10.43.64.1")),"10.43.64.0/24")
        self.assertEqual(str(e.discovery_scope("192.168.0.4",28,"192.168.0.1")),"192.168.0.0/28")
        for args in [("8.8.8.8",24,"8.8.8.1"),("192.168.0.4",24,"192.168.1.1"),("192.168.0.1",32,"192.168.0.1")]:
            with self.assertRaises(ValueError): e.discovery_scope(*args)
    def test_discovery_mask_and_bound(self):
        with patch.object(e,"arp_mapping",side_effect=lambda ip,source:"AA:BB:CC:DD:EE:FF" if ip=="192.168.1.1" else None) as p:
            out=e.discover("192.168.1.2",30,"192.168.1.1")
        self.assertEqual(len(out["devices"]),2)
        self.assertEqual(out["devices"][1]["mac"],"••:••:••:DD:EE:FF")
        self.assertEqual(p.call_count,1)
    def rows(self,n=8):
        return [dict(ts=datetime.now(timezone.utc).isoformat(),a_state="ok",a_ms=25+i%2,outage_state="up",dns_state="ok",http_state="ok",http_ms=100) for i in range(n)]
    def test_quality_no_speed_no_video_claim(self):
        a=e.assess(self.rows(),{})["activities"]
        self.assertEqual(a["gaming"]["level"],"good")
        self.assertEqual(a["watching"]["level"],"unknown")
        self.assertEqual(a["streaming"]["level"],"unknown")
        self.assertEqual(a["browsing"]["level"],"good")
    def test_quality_speeds(self):
        a=e.assess(self.rows(),dict(download_mbps=35,upload_mbps=1))["activities"]
        self.assertEqual(a["watching"]["level"],"good")
        self.assertEqual(a["streaming"]["level"],"poor")
    def test_quality_outage_and_stale(self):
        rows=self.rows();rows[-1]["outage_state"]="down"
        self.assertEqual(e.assess(rows,dict(download_mbps=35))["activities"]["watching"]["level"],"poor")
        rows[-1]["ts"]="2000-01-01T00:00:00+00:00"
        self.assertEqual(e.assess(rows,{})["activities"]["gaming"]["level"],"unknown")
    def test_speed_data_not_inferred_without_body(self):
        fake=Mock(); response=MagicMock();response.status=200;response.__enter__.return_value=response;response.read.return_value=b""
        fake.open.return_value=response
        with patch.object(e.urllib.request,"build_opener",return_value=fake):
            out=e.measure_speed()
        self.assertIsNone(out["download_mbps"])
        self.assertIsNotNone(out["upload_mbps"])
    def test_native_prefix_structure(self):
        buf=C.create_string_buffer(512);start=C.addressof(buf)
        node=w.UnicastNode.from_address(start);node.alignment=C.sizeof(w.UnicastNode);node.next=None;node.dad=4;node.prefix_length=24;node.socket.address=start+128;node.socket.length=16
        C.memmove(start+128,b'\x02\x00\x00\x00\xc0\xa8\x01\x02'+b'\0'*8,16)
        self.assertEqual(w._ipv4_prefixes(start,start,start+512),{"192.168.1.2":24})
    def test_current_results_invalidated_on_network_change(self):
        with tempfile.TemporaryDirectory() as td:
            monitor=n.Monitor(n.Store(Path(td)/"test.db"))
            monitor.speed={"state":"finished","generation":1,"finished":time.time(),"download_mbps":30,"upload_mbps":10}
            monitor.devices={"state":"finished","generation":1,"finished":time.time(),"devices":[{"ip":"192.168.1.1"}]}
            monitor.network_generation=2
            data=monitor.extra_status(self.rows())
            self.assertEqual(data["speed"]["state"],"stale")
            self.assertNotIn("devices",data["devices"])
            self.assertEqual(data["quality"]["activities"]["watching"]["level"],"unknown")

if __name__=="__main__": unittest.main()
