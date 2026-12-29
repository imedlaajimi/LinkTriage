import sys, tempfile, unittest, io, ssl, sqlite3, urllib.error
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import linktriage as n

class LinkTriageTests(unittest.TestCase):
    def row(self,gw="ok",a="ok",b="ok",dns="ok",http="ok"):
        return dict(gw_state=gw,a_state=a,b_state=b,dns_state=dns,http_state=http)
    def test_windows_ping(self):
        self.assertEqual(n.parse_ping("Reply from 1.1.1.1: bytes=32 time=24ms TTL=57"),("ok",24.0))
        self.assertEqual(n.parse_ping("Réponse de 192.168.1.1 : octets=32 temps<1ms TTL=64"),("ok",.5))
    def test_linux_ping(self):
        self.assertEqual(n.parse_ping("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.6 ms"),("ok",14.6))
    def test_ping_failure(self):
        self.assertEqual(n.parse_ping("Destination host unreachable"),("no_reply",None))
    def test_dns(self):
        self.assertEqual(n.classify(self.row(dns="failed"))[0],"Possible DNS issue")
    def test_upstream(self):
        self.assertEqual(n.classify(self.row(a="no_reply",b="no_reply",http="failed"))[0],"Possible upstream issue")
    def test_filter(self):
        self.assertEqual(n.classify(self.row(a="no_reply",b="no_reply"))[0],"ICMP limited")
    def test_healthy(self):
        self.assertEqual(n.classify(self.row())[0],"Healthy probes")
    def test_storage_and_export(self):
        with tempfile.TemporaryDirectory() as td:
            store=n.Store(Path(td)/"test.db")
            row=self.row(); row.update(ts="2026-12-22T12:00:00+00:00",a_ms=24.0)
            store.add(row)
            self.assertEqual(store.recent()[0]["a_ms"],24.0)
            self.assertIn(b"2026-12-22T12:00:00+00:00",n.csv_bytes(store.all()))
    def test_wifi_disconnection_after_connected(self):
        wifi=dict(kind="Wi-Fi",status="Up",ips=["192.168.1.10"],gateway=True,dhcp="Enabled")
        ethernet=dict(kind="Ethernet",status="Disconnected",ips=[],gateway=False)
        self.assertEqual(n.summarize_adapters([wifi,ethernet])["adapter_kind"],"Wi-Fi")
        down=n.summarize_adapters([dict(wifi,status="Disconnected"),ethernet],"Wi-Fi")
        row=self.row(gw="unavailable",a="no_reply",b="no_reply",dns="failed",http="failed")|down
        self.assertEqual(n.classify(row)[0],"Wi-Fi disconnected")
        self.assertEqual(n.outage_state(row),"down")
        self.assertEqual(n.classify(self.row()|down)[0],"Healthy probes")
    def test_ethernet_preferred_when_wifi_down(self):
        info=n.summarize_adapters([dict(kind="Wi-Fi",status="Disconnected"),dict(kind="Ethernet",status="Up",ips=["10.0.0.2"],gateway=True)],"Wi-Fi")
        self.assertEqual(info["adapter_kind"],"Ethernet")
        self.assertEqual(info["adapter_state"],"Connected")
    def test_dhcp_gateway(self):
        row=self.row(gw="unavailable",a="no_reply",b="no_reply",dns="failed",http="failed")
        adapter=dict(kind="Wi-Fi",status="Up",ips=["169.254.1.3"],gateway=False,dhcp="Enabled")
        self.assertEqual(n.classify(row|n.summarize_adapters([adapter]))[0],"Possible DHCP issue")
        adapter["ips"]=["10.0.0.2"]
        self.assertEqual(n.classify(row|n.summarize_adapters([adapter]))[0],"No IPv4 default gateway")
    def test_interruption_and_recovery(self):
        rows=[dict(ts=f"2026-12-22T14:53:{sec:02}+00:00",outage_state=state,diagnosis="Wi-Fi disconnected" if state=="down" else "Healthy probes") for sec,state in [(15,"up"),(19,"down"),(24,"down"),(30,"down"),(35,"up")]]
        result=n.incidents(rows)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["cycles"],3)
        self.assertEqual(result[0]["seconds"],16)
        self.assertEqual(result[0]["status"],"Reachability restored")
        self.assertEqual(n.incidents(rows[:-1])[0]["status"],"Ongoing at last sample")
    def test_gap_not_counted_as_recovery(self):
        a=dict(ts="2026-12-22T14:53:00+00:00",outage_state="down",diagnosis="Unknown")
        b=dict(ts="2026-12-22T14:55:00+00:00",outage_state="up")
        self.assertEqual(n.incidents([a,b])[0]["status"],"Observation interrupted")
        self.assertEqual(n.incidents([a,b])[0]["seconds"],0)
    def test_windows_adapter_snapshot_mock(self):
        from types import SimpleNamespace
        response=SimpleNamespace(returncode=0,stdout='[{"kind":"Wi-Fi","status":"Up","ips":["10.0.0.2"],"gateway":true,"dhcp":"Enabled"}]')
        signal=SimpleNamespace(returncode=0,stdout="    Signal : 87%")
        with patch.object(n,"WIN",True),patch("windows_probe.native_adapters",side_effect=OSError("test fallback")),patch.object(n,"run",side_effect=[response,signal]):
            self.assertEqual(n.adapter_snapshot()["wifi_signal"],87)
    def test_unknown_adapter_and_http_reachable(self):
        row=self.row(gw="unavailable",a="no_reply",b="no_reply",dns="failed",http="failed")
        self.assertEqual(n.classify(row|n.summarize_adapters([]))[0],"External reachability lost")
        self.assertEqual(n.outage_state(row|dict(http_state="reachable")),"up")
    def test_baseline(self):
        model=n.Baseline()
        if not model.enabled: self.skipTest("scikit-learn optional")
        history=[{"a_ms":float(20+(i%11))} for i in range(60)]
        self.assertEqual(model.score(history[:10],{"a_ms":25})[0],"learning")
        state,anomaly,score=model.score(history,{"a_ms":900})
        self.assertEqual(state,"active")
        self.assertIsNotNone(score)
        self.assertIn(anomaly,(0,1))
    def test_capture(self):
        with tempfile.TemporaryDirectory() as td:
            monitor=n.Monitor(n.Store(Path(td)/"test.db"),"192.168.1.1")
            with patch.object(n,"ping",return_value=("ok",23.0)), patch.object(n,"dns_probe",return_value=("ok",7.0)),patch.object(n,"https_probe",return_value=("ok",80.0,"www.gstatic.com","HTTP 204")):
                self.assertEqual(monitor.capture()["diagnosis"],"Healthy probes")
            self.assertEqual(len(monitor.store.all()),1)
    def _response(self,url,status=204):
        from unittest.mock import MagicMock
        response=MagicMock()
        response.__enter__.return_value=response
        response.status=status
        response.geturl.return_value=url
        return response
    def test_https_primary_ok(self):
        with patch.object(n.urllib.request,"urlopen",return_value=self._response(n.HTTPS_TARGETS[0])) as open_mock:
            result=n.https_probe()
        self.assertEqual(result[0],"ok")
        self.assertEqual(result[2],"www.gstatic.com")
        self.assertEqual(open_mock.call_count,1)
        self.assertEqual(open_mock.call_args.args[0].get_method(),"GET")
    def test_https_fallback(self):
        with patch.object(n.urllib.request,"urlopen",side_effect=[urllib.error.URLError(TimeoutError()),self._response(n.HTTPS_TARGETS[1],200)]):
            result=n.https_probe()
        self.assertEqual(result[0],"ok")
        self.assertEqual(result[2],"www.cloudflare.com")
        self.assertIn("timed out",result[3])
        self.assertEqual(n.classify(self.row()|dict(http_target=result[2]))[0],"HTTPS fallback succeeded")
    def test_https_http_error_not_outage(self):
        errors=[urllib.error.HTTPError(url,403,"Forbidden",{},io.BytesIO()) for url in n.HTTPS_TARGETS]
        with patch.object(n.urllib.request,"urlopen",side_effect=errors):
            result=n.https_probe()
        self.assertEqual(result[0],"reachable")
        self.assertIn("HTTP 403",result[3])
        self.assertEqual(n.classify(self.row(http="reachable"))[0],"HTTPS responded with HTTP error")
    def test_https_cert_error_and_timeout(self):
        errors=[urllib.error.URLError(ssl.SSLCertVerificationError(1,"certificate verify failed")),urllib.error.URLError(TimeoutError())]
        with patch.object(n.urllib.request,"urlopen",side_effect=errors):
            result=n.https_probe()
        self.assertEqual(result[0],"failed")
        self.assertIn("certificate verification failed",result[3])
        self.assertIn("timed out",result[3])
    def test_https_non_tls_redirect_is_not_success(self):
        with patch.object(n.urllib.request,"urlopen",side_effect=[self._response("http://example.com/"),urllib.error.URLError(TimeoutError())]):
            result=n.https_probe()
        self.assertEqual(result[0],"failed")
        self.assertIn("non-HTTPS",result[3])
    def test_v01_migration_preserves_history(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"test.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE samples (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, gateway TEXT, gw_state TEXT, gw_ms REAL, a_state TEXT, a_ms REAL, b_state TEXT, b_ms REAL, dns_state TEXT, dns_ms REAL, http_state TEXT, http_ms REAL, diagnosis TEXT, detail TEXT, model_state TEXT, anomaly INTEGER, score REAL)")
                db.execute("INSERT INTO samples(ts,http_state) VALUES ('old','failed')")
            store=n.Store(path)
            self.assertEqual(store.recent()[0]["ts"],"old")
            self.assertIsNone(store.recent()[0]["http_detail"])
            store.add({"ts":"new","http_target":"test","http_detail":"test result"})
            self.assertEqual(store.recent()[-1]["http_detail"],"test result")
if __name__=="__main__": unittest.main()
