"""LinkTriage: local-only network measurements, diagnostics and reports."""
from __future__ import annotations
import argparse, csv, io, json, os, re, socket, sqlite3, struct, subprocess, sys, ipaddress
import threading, time, urllib.request, urllib.error, ssl, webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from urllib.parse import urlparse
import deep_probe as deep
import connection_tools as extras
import advisor

ROOT = Path(__file__).resolve().parent
TARGETS = ("1.1.1.1", "8.8.8.8")
HTTPS_TARGETS = ("https://www.gstatic.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace")
INTERVAL = 5
COLS = ("ts","gateway","gw_state","gw_ms","a_state","a_ms","b_state","b_ms",
        "dns_state","dns_ms","http_state","http_ms","http_target","http_detail","diagnosis","detail","model_state","anomaly","score","adapter_kind","adapter_state","ipv4_state","dhcp_state","wifi_signal","local_detail","outage_state","evidence_level","tracked_missing","speed_test_active")+deep.FIELDS
WIN = os.name == "nt"

def run(args, timeout=4):
    return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout,
                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0) if WIN else 0)

def default_gateway():
    try:
        if WIN:
            result = run(["route","print","-4"])
            rows = re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(\d+)\s*$",result.stdout,re.M)
            return min(rows,key=lambda row:int(row[1]))[0] if rows else None
        if sys.platform.startswith("linux"):
            result = run(["ip","-4","route","show","default"])
            for line in result.stdout.splitlines():
                match = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)",line)
                if match: return match[1]
        elif sys.platform == "darwin":
            match = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)",run(["route","-n","get","default"]).stdout)
            if match: return match[1]
    except (OSError, subprocess.SubprocessError): pass
    return None

def parse_ping(output):
    for line in output.splitlines():
        # A reply line contains TTL, unlike a localized summary. Search the
        # measurement on that line, not min/max/average summary values.
        if re.search(r"\bttl[=\s]",line,re.I):
            match = re.search(r"([=<])\s*(\d+(?:[.,]\d+)?)\s*ms\b",line,re.I)
            if match:
                value=float(match[2].replace(",","."))
                return "ok", (value/2 if match[1]=="<" else value)
    return "no_reply", None

def ping(host):
    if not host: return "unavailable",None
    args=["ping","-n","1","-w","1200",host] if WIN else ["ping","-c","1","-W","1" if sys.platform!="darwin" else "1000",host]
    try:
        result=run(args,3)
        return parse_ping(result.stdout)
    except FileNotFoundError: return "unavailable",None
    except subprocess.TimeoutExpired: return "no_reply",None
    except OSError: return "unavailable",None

def dns_probe():
    code="import socket,time;t=time.perf_counter();socket.getaddrinfo('example.com',443);print((time.perf_counter()-t)*1000)"
    try:
        result=run([sys.executable,"-c",code],4)
        if result.returncode==0: return "ok",round(float(result.stdout.strip()),1)
        return "failed",None
    except subprocess.TimeoutExpired: return "failed",None
    except (ValueError,OSError): return "unavailable",None

def https_error_reason(exc):
    """Distinguish certificate, DNS, timeout, proxy and connection failures."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "TLS certificate verification failed: " + str(getattr(reason,"verify_message","certificate verification failed"))
    if isinstance(reason, ssl.SSLError):
        return "TLS handshake failed: " + str(getattr(reason,"reason",None) or "SSL error")
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "Connection or response timed out"
    if isinstance(reason, socket.gaierror):
        return "DNS resolution failed for HTTPS target"
    if isinstance(reason, ConnectionRefusedError):
        return "TCP connection refused"
    if isinstance(reason, ConnectionResetError):
        return "Connection reset"
    if isinstance(reason, OSError):
        # Keep errors useful without copying a configured proxy URL or credentials.
        message=str(reason)
        if "tunnel" in message.lower() or "proxy" in message.lower():
            return "Proxy or HTTPS tunnel connection failed"
        return f"Network/OS error ({reason.errno if reason.errno is not None else type(reason).__name__})"
    return f"HTTPS request failed ({type(reason).__name__})"

def https_probe():
    """GET a lightweight HTTPS resource; fall back to an independent host.
    A verified HTTPS HTTP error response proves a response was received but
    is not treated as an application success. Never bypass TLS verification.
    """
    attempts=[]
    first_response=None
    for url in HTTPS_TARGETS:
        host=urlparse(url).hostname
        start=time.perf_counter()
        try:
            req=urllib.request.Request(url,method="GET",headers={"User-Agent":"LinkTriage/0.6","Accept":"*/*"})
            with urllib.request.urlopen(req,timeout=3.0) as response:
                status=response.status
                if urlparse(response.geturl()).scheme != "https":
                    attempts.append(f"{host}: redirected to a non-HTTPS URL")
                    continue
                ms=round((time.perf_counter()-start)*1000,1)
                if 200<=status<400:
                    attempts.append(f"{host}: HTTP {status}")
                    return "ok",ms,host,"; ".join(attempts)
                attempts.append(f"{host}: HTTP {status} — response received")
                if first_response is None: first_response=(ms,host)
        except urllib.error.HTTPError as exc:
            ms=round((time.perf_counter()-start)*1000,1)
            if urlparse(exc.geturl()).scheme != "https":
                attempts.append(f"{host}: non-HTTPS redirect returned HTTP {exc.code}")
                exc.close()
                continue
            attempts.append(f"{host}: HTTP {exc.code} — response received")
            if first_response is None: first_response=(ms,host)
            exc.close()
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            attempts.append(f"{host}: {https_error_reason(exc)}")
    if first_response:
        return "reachable",first_response[0],first_response[1],"; ".join(attempts)
    return "failed",None,None,"; ".join(attempts)

# Only generic adapter information is stored; no SSID, MAC or local host IP.
ADAPTER_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$items = foreach ($a in Get-NetAdapter -Physical) {
    $c = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue
    $i = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    [pscustomobject]@{
        kind = if ($a.InterfaceType -eq 71 -or [string]$a.NdisPhysicalMedium -match '802.11|Wireless' -or ($a.Name+' '+$a.InterfaceDescription) -match 'Wi-Fi|WLAN|Wireless|802.11') {'Wi-Fi'} elseif ($a.InterfaceType -eq 6 -or ($a.Name+' '+$a.InterfaceDescription) -match 'Ethernet') {'Ethernet'} else {'Other'}
        interface_id = [string]$a.InterfaceGuid
        status = [string]$a.Status
        ips = @($c.IPv4Address | ForEach-Object {$_.IPAddress})
        gateways = @($c.IPv4DefaultGateway | ForEach-Object {$_.NextHop})
        gateway = [bool]($c.IPv4DefaultGateway | Where-Object {$_.NextHop})
        prefixes = @($c.IPv4Address | ForEach-Object { [pscustomobject]@{ ip=$_.IPAddress; prefix=$_.PrefixLength } })
        dhcp = [string]$i.Dhcp
    }
}
ConvertTo-Json -InputObject @($items) -Depth 4 -Compress
"""

def normalize_id(value):
    return str(value or "").strip("{}").lower()

def summarize_adapters(items, previous=None, gateway=None):
    blank = dict(adapter_kind="Unknown",adapter_state="Unknown",ipv4_state="Unknown",
                 dhcp_state="Unknown",dhcp_server_state="Unknown",wifi_signal=None,local_detail="No usable adapter observation.")
    if not isinstance(items,list) or not items: return blank
    items=[x for x in items if isinstance(x,dict)]
    active=[x for x in items if x.get("status","").lower()=="up"]
    routed=[x for x in active if x.get("gateway")]
    previous_kind=previous.get("kind") if isinstance(previous,dict) else previous
    previous_id=normalize_id(previous.get("id")) if isinstance(previous,dict) else ""
    route_matches=[x for x in routed if gateway and gateway in (x.get("gateways") or [])]
    exact_previous=[x for x in items if previous_id and normalize_id(x.get("interface_id"))==previous_id]
    if len(route_matches)==1:
        candidates=route_matches
    elif previous_id and not gateway:
        if len(exact_previous)==1:
            candidates=exact_previous
        else:
            return dict(blank,adapter_kind=previous_kind or "Unknown",local_detail="Previously routed adapter is not in this inventory; cannot determine its link state.",_tracked_missing=True)
    elif len(route_matches)>1:
        same=[x for x in route_matches if previous_id and normalize_id(x.get("interface_id"))==previous_id]
        candidates=same if len(same)==1 else route_matches
    else:
        candidates=routed or active
    if len(candidates)>1:
        return dict(blank,adapter_state="Connected",local_detail="Multiple active adapters; cannot isolate a single interface.")
    # An unrouted active interface does not exclude failure of the previously
    # used interface. Do not select either one as the cause without route evidence.
    if not previous_id and active and not routed and previous_kind and any(x.get("kind")==previous_kind and x.get("status","").lower()!="up" for x in items) and all(x.get("kind")!=previous_kind for x in active):
        return dict(blank,local_detail="Previous adapter is not up; another adapter is active without an IPv4 gateway. Multiple possible causes.")
    if candidates: a=candidates[0]
    else:
        known=[x for x in items if x.get("kind")==previous_kind]
        if len(known)==1: a=known[0]
        elif len(items)==1: a=items[0]
        else:
            if items and all(x.get("status","").lower() in ("disconnected","disabled","not present","link down") for x in items):
                return dict(blank,adapter_state="Link down",local_detail="No connected candidate adapter was observed; previous interface is unknown.")
            return blank
    state={"up":"Connected","disconnected":"Disconnected","disabled":"Disabled","link down":"Link down","transitioning":"Transitioning"}.get(a.get("status","").lower(),"Unknown")
    addresses=[]
    for value in a.get("ips") or []:
        try:
            ip=ipaddress.IPv4Address(value)
            if not ip.is_unspecified and not ip.is_loopback: addresses.append(ip)
        except (ValueError,TypeError): pass
    ip_state=("Configured" if any(not x.is_link_local for x in addresses) else "Link-local (APIPA)" if addresses else "Missing") if state=="Connected" else "Not connected"
    dhcp={"enabled":"Enabled","disabled":"Disabled","link down":"Link down","transitioning":"Transitioning"}.get(a.get("dhcp","").lower(),"Unknown")
    if state=="Connected" and ip_state=="Configured" and not a.get("gateway"): ip_state="No IPv4 gateway"
    prefixes=a.get("prefixes") or {}
    if isinstance(prefixes,list): prefixes={v.get("ip"):v.get("prefix") for v in prefixes if isinstance(v,dict)}
    local_ip=None;prefix=None
    for ip in addresses:
        if ip.is_link_local: continue
        try:
            length=int(prefixes.get(str(ip)))
            if gateway and ipaddress.IPv4Address(gateway) in ipaddress.IPv4Network(f"{ip}/{length}",strict=False):
                local_ip=str(ip);prefix=length;break
        except (ValueError,TypeError): pass
    return dict(blank,adapter_kind=a.get("kind","Unknown"),adapter_state=state,ipv4_state=ip_state,dhcp_state=dhcp,dhcp_server_state=a.get("dhcp_server","Unknown"),
                local_detail=a.get("source","Windows PowerShell")+" — selected "+("previously routed interface" if previous_id and normalize_id(a.get("interface_id"))==previous_id else "route-matched interface" if a in route_matches else "candidate interface")+".",
                _interface_id=normalize_id(a.get("interface_id")),_route_match=a in route_matches,_local_ip=local_ip,_prefix=prefix)

def adapter_snapshot(previous=None,gateway=None):
    if not WIN: return summarize_adapters([])
    from windows_probe import native_adapters
    try:
        items=native_adapters()
        info=summarize_adapters(items,previous,gateway)
    except (OSError,ValueError,AttributeError) as exc:
        info=summarize_adapters([])
        info["local_detail"]="Native Windows probe unavailable ("+type(exc).__name__+")."
    if info["adapter_state"]=="Unknown" or (isinstance(previous,dict) and previous.get("kind")=="Wi-Fi" and not gateway and info["adapter_state"]=="Connected") or (info["adapter_kind"]=="Unknown" and (previous.get("kind") if isinstance(previous,dict) else previous) in ("Wi-Fi","Ethernet") and info["adapter_state"]=="Link down"):
        try:
            result=run(["powershell.exe","-NoProfile","-NonInteractive","-Command",ADAPTER_SCRIPT],8)
            fallback=summarize_adapters(json.loads(result.stdout),previous,gateway) if result.returncode==0 else summarize_adapters([])
            if fallback["adapter_state"]!="Unknown": info=fallback
            else: info["local_detail"]+=" PowerShell did not return usable adapter data."
        except (OSError,ValueError,subprocess.SubprocessError):
            info["local_detail"]+=" PowerShell fallback unavailable."
    if info["adapter_kind"]=="Wi-Fi" and info["adapter_state"]=="Connected":
        try:
            # netsh may withhold signal strength if location permission is disabled.
            raw=run(["netsh","wlan","show","interfaces"],3).stdout
            matches=re.findall(r"^\s*(?:signal|se.al|sinal|signalst.rke)\s*:\s*(\d{1,3})\s*%",raw,re.I|re.M)
            if len(matches)==1 and 0<=int(matches[0])<=100: info["wifi_signal"]=int(matches[0])
        except (OSError,subprocess.SubprocessError): pass
    return info

def outage_state(row):
    if deep.public_observed(row): return "up"
    if row.get("http_state") in ("ok","reachable") or "ok" in (row.get("a_state"),row.get("b_state")): return "up"
    if row.get("a_state")==row.get("b_state")=="no_reply" and row.get("http_state")=="failed": return "down"
    return "unknown"

def incidents(rows):
    result=[]; current=None; prev=None
    for row in rows:
        try: stamp=datetime.fromisoformat(row["ts"])
        except (ValueError,TypeError,KeyError): continue
        if current and (prev is None or not 0 <= (stamp-prev).total_seconds() <= 30 or row.get("outage_state") not in ("up","down")):
            current["status"]="Observation interrupted"; result.append(current); current=None
        if row.get("outage_state")=="down":
            if current is None: current=dict(start=row["ts"],end=row["ts"],seconds=0,cycles=0,status="Ongoing at last sample",findings=[])
            current["end"]=row["ts"]; current["cycles"]+=1
            current["seconds"]=max(0,int((stamp-datetime.fromisoformat(current["start"])).total_seconds()))
            if row.get("diagnosis") not in current["findings"]: current["findings"].append(row.get("diagnosis"))
        elif row.get("outage_state")=="up" and current:
            current["end"]=row["ts"]; current["seconds"]=int((stamp-datetime.fromisoformat(current["start"])).total_seconds())
            current["status"]="Reachability restored"; result.append(current); current=None
        prev=stamp
    if current: result.append(current)
    return result

def classify(row):
    gw,a,b,dns,http=[row[k] for k in ("gw_state","a_state","b_state","dns_state","http_state")]
    wan_ok = a=="ok" or b=="ok"
    wan_failed = a==b=="no_reply"
    if wan_failed and http=="failed":
        kind=row.get("adapter_kind","Unknown"); state=row.get("adapter_state")
        if state in ("Disconnected","Disabled","Link down"):
            label=kind if kind in ("Wi-Fi","Ethernet") else "Local network"
            return f"{label} {state.lower()}", "Windows reports the local adapter link is "+state.lower()+" and neither external ping nor HTTPS succeeded. This does not identify why the link went down."
        if state=="Transitioning":
            return "Local link changing","Windows reports a Wi-Fi association or disconnection in progress; wait for another measurement."
        if state=="Connected":
            ip=row.get("ipv4_state")
            if ip in ("Missing","Link-local (APIPA)"):
                return ("Possible DHCP issue" if row.get("dhcp_state")=="Enabled" else "IPv4 configuration issue"),"The adapter is connected but lacks a usable assigned IPv4 address. Check address assignment; IPv6 connectivity is not isolated by these probes."
            if ip=="No IPv4 gateway" and not row.get("gateway"):
                return "No IPv4 default gateway","The local adapter has an IPv4 address but no default IPv4 gateway was detected. Check router or IP configuration."
        if gw=="unavailable" and row.get("adapter_kind")=="Wi-Fi" and row.get("adapter_state")=="Unknown" and row.get("tracked_missing"):
            return "Previously routed Wi-Fi unavailable","The previously used Wi-Fi interface was not observed and no IPv4 route or external reachability was found. Windows did not report its actual link state; it may be disabled or unavailable."
        if gw=="unavailable":
            return "External reachability lost","Both public pings and HTTPS failed; no gateway measurement is available. The location of the fault remains unknown."
    if dns=="failed" and wan_ok:
        return "Possible DNS issue","At least one public IP replied, but the system resolver failed. Check DNS settings or resolver availability."
    if gw=="ok" and wan_failed and http=="failed":
        return "Possible upstream issue","The gateway replied, while both external pings and HTTPS failed. Investigate beyond the local gateway; this does not prove an ISP fault."
    if gw=="no_reply" and wan_failed and http=="failed" and row.get("adapter_state")=="Connected":
        return "Possible local gateway issue","The adapter reports an active link, but the configured gateway and external endpoints are not responding. Check the Wi-Fi access point or router; ICMP filtering or upstream faults remain possible."
    if gw=="no_reply" and wan_failed and http=="failed":
        return "Connectivity unavailable","Gateway and external probes gave no reply and HTTPS failed. Local access, upstream connectivity, or filtering may be involved."
    if http=="ok" and (wan_failed or gw=="no_reply"):
        return "ICMP limited","HTTPS succeeded despite unanswered pings. The device or network may filter ICMP; a failed ping alone is not an outage."
    if http=="reachable":
        return "HTTPS responded with HTTP error","At least one HTTPS server returned an HTTP error. The web connection reached a responding endpoint, but the request was not accepted. Review the endpoint details."
    if wan_ok and http=="failed" and dns=="ok":
        return "HTTPS test failed","Public IP and system DNS probes succeeded, but neither HTTPS endpoint was reached. Review the specific timeout, certificate, proxy, or connection error before attributing a fault."
    if http=="ok" and row.get("http_target")==urlparse(HTTPS_TARGETS[1]).hostname:
        return "HTTPS fallback succeeded","The backup HTTPS endpoint worked. Check the first endpoint's response or error details; this is not evidence of a general web outage."
    if wan_ok and dns=="ok" and http=="ok":
        if a=="no_reply" or b=="no_reply":
            return "Partial reachability","One external probe failed while another and HTTPS succeeded. It may be a target-specific issue."
        return "Healthy probes","Public reachability, DNS and HTTPS probes succeeded. This does not guarantee every application is working."
    if http=="ok": return "Web reachable","HTTPS succeeded; other measurements are unavailable or incomplete."
    return "Inconclusive","There is not enough successful probe evidence to isolate the fault. Review unavailable measurements."

def evidence_level(row):
    diagnosis=row.get("diagnosis","")
    if diagnosis in ("System DNS resolution failed","DHCP address not obtained","Gateway address resolution unsuccessful"): return "Corroborated symptom"
    if diagnosis=="External path failure suspected": return "Suspected fault area"
    if diagnosis=="Partial external reachability": return "Reachability observed"
    state=row.get("adapter_state")
    if row.get("outage_state")=="down" and state in ("Disconnected","Disabled","Link down") and diagnosis.endswith(("disconnected","disabled","link down")):
        return "Observed local link state"
    if diagnosis in ("No IPv4 default gateway","IPv4 configuration issue","Possible DHCP issue"):
        return "Observed configuration symptom"
    if diagnosis.startswith("Possible") or diagnosis=="Local link changing":
        return "Suspected fault area"
    if diagnosis in ("Healthy probes","Partial reachability","Web reachable","HTTPS fallback succeeded","ICMP limited","HTTPS responded with HTTP error"):
        return "Reachability observed"
    return "Cause unresolved"

class Baseline:
    def __init__(self):
        self.model=None; self.fitted_count=0; self.enabled=True
        try:
            from sklearn.ensemble import IsolationForest
            self.estimator=IsolationForest
        except ImportError:
            self.enabled=False
    def score(self,history,row):
        if not self.enabled: return "not installed",None,None
        vals=[r["a_ms"] for r in history if r["a_ms"] is not None]
        if len(vals)<30 or row["a_ms"] is None: return "learning" if len(vals)<30 else "no valid sample",None,None
        # Refitting uses only PREVIOUS valid latency samples, not the current reading.
        if self.model is None or self.fitted_count>=12:
            self.model=self.estimator(n_estimators=50,contamination=.05,random_state=42,n_jobs=1)
            self.model.fit([[x] for x in vals[-240:]])
            self.fitted_count=0
        self.fitted_count+=1
        score=float(self.model.decision_function([[row["a_ms"]]])[0])
        return "active",int(score<0),round(score,4)

class Store:
    def __init__(self,path):
        self.path=str(path)
        with self.conn() as db:
            db.execute("CREATE TABLE IF NOT EXISTS samples (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, gateway TEXT, gw_state TEXT, gw_ms REAL, a_state TEXT, a_ms REAL, b_state TEXT, b_ms REAL, dns_state TEXT, dns_ms REAL, http_state TEXT, http_ms REAL, diagnosis TEXT, detail TEXT, model_state TEXT, anomaly INTEGER, score REAL)")
            existing={r[1] for r in db.execute("PRAGMA table_info(samples)")}
            for col in ("http_target","http_detail","adapter_kind","adapter_state","ipv4_state","dhcp_state","wifi_signal","local_detail","outage_state","evidence_level","tracked_missing","speed_test_active")+deep.FIELDS:
                if col not in existing:
                    db.execute(f"ALTER TABLE samples ADD COLUMN {col} TEXT")
    def conn(self):
        db=sqlite3.connect(self.path,timeout=10)
        db.row_factory=sqlite3.Row
        return db
    def add(self,row):
        with self.conn() as db:
            db.execute("INSERT INTO samples ("+",".join(COLS)+") VALUES ("+",".join("?" for _ in COLS)+")",tuple(row.get(c) for c in COLS))
    def recent(self,limit=240):
        with self.conn() as db:
            return [dict(r) for r in reversed(db.execute("SELECT * FROM samples ORDER BY id DESC LIMIT ?",(limit,)).fetchall())]
    def all(self):
        with self.conn() as db:
            return [dict(r) for r in db.execute("SELECT * FROM samples ORDER BY id")]

class Monitor:
    def __init__(self,store,gateway=None):
        self.store=store; self.gateway=gateway; self.stop=threading.Event(); self.baseline=Baseline()
        self.thread=None; self.last_kind=None; self.last_interface=None; self.network_lock=threading.Lock(); self.network_context={}; self.network_generation=0; self.last_outage=None; self.network_at=0; self.extra_lock=threading.Lock(); self.speed={"state":"idle"}; self.devices={"state":"idle","devices":[]}; self.dhcp_samples=0; self.last_dhcp_kind=None; self.last_dhcp_at=0; self.trace_lock=threading.Lock(); self.trace={"state":"idle","output":""}
    def capture(self):
        with self.extra_lock: loaded=self.speed["state"]=="running"
        gateway=self.gateway or default_gateway()
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs=[pool.submit(ping,gateway),pool.submit(ping,TARGETS[0]),pool.submit(ping,TARGETS[1]),pool.submit(dns_probe),pool.submit(https_probe),pool.submit(adapter_snapshot,self.last_interface or self.last_kind,gateway)]
            values=[job.result() for job in jobs]
        row={"ts":datetime.now(timezone.utc).isoformat(timespec="seconds"),"gateway":gateway}
        for prefix,(state,ms) in zip(("gw","a","b","dns"),values[:4]):
            row[prefix+"_state"]=state; row[prefix+"_ms"]=ms
        row["http_state"],row["http_ms"],row["http_target"],row["http_detail"]=values[4]
        adapter=values[5]
        row.update({k:v for k,v in adapter.items() if not k.startswith("_")})
        if adapter.get("_tracked_missing"): row["tracked_missing"]="1"
        if row["adapter_state"]=="Connected" and row["adapter_kind"] in ("Wi-Fi","Ethernet") and gateway and (row["gw_state"]=="ok" or adapter.get("_route_match")):
            self.last_kind=row["adapter_kind"]
            if adapter.get("_interface_id"): self.last_interface={"id":adapter["_interface_id"],"kind":row["adapter_kind"]}
        context={"id":adapter.get("_interface_id"),"ip":adapter.get("_local_ip"),"prefix":adapter.get("_prefix"),"gateway":gateway} if row["adapter_state"]=="Connected" and gateway else {}
        with self.network_lock:
            if context!=self.network_context:
                self.network_generation+=1
                self.network_context=context
        if row["adapter_state"]=="Connected" and row["adapter_kind"] in ("Wi-Fi","Ethernet") and row["dhcp_state"]=="Enabled" and row["ipv4_state"] in ("Missing","Link-local (APIPA)"):
            now=time.monotonic()
            self.dhcp_samples=(self.dhcp_samples+1 if self.last_dhcp_kind==row["adapter_kind"] and now-self.last_dhcp_at<30 else 1)
            self.last_dhcp_kind=row["adapter_kind"]; self.last_dhcp_at=now
        else: self.dhcp_samples=0
        row["dhcp_samples"]=self.dhcp_samples
        if row["dns_state"]=="failed" or row["http_state"]=="failed" or row["a_state"]==row["b_state"]=="no_reply":
            # Avoid unnecessary external traffic when local link is known down.
            if row["adapter_state"] not in ("Disconnected","Disabled","Link down"):
                with ThreadPoolExecutor(max_workers=6) as pool:
                    jobs={k:pool.submit(fn,*args) for k,fn,args in [
                        ("dns_cf",deep.dns_direct,(TARGETS[0],)),("dns_google",deep.dns_direct,(TARGETS[1],)),
                        ("tcp_cf",deep.tcp_direct,(TARGETS[0],)),("tcp_google",deep.tcp_direct,(TARGETS[1],))]}
                    if gateway and row["gw_state"]!="ok":
                        jobs["gateway_tcp"]=pool.submit(deep.gateway_tcp,gateway)
                        if WIN: jobs["gateway_arp"]=pool.submit(self.gateway_arp,gateway)
                    row.update({k:v.result() for k,v in jobs.items()})
        row["ts"]=datetime.now(timezone.utc).isoformat(timespec="seconds")
        row["outage_state"]=outage_state(row)
        with self.extra_lock: loaded=loaded or self.speed["state"]=="running"
        row["speed_test_active"]=1 if loaded else None
        with self.network_lock:
            if row["outage_state"]=="down" and self.last_outage!="down": self.network_generation+=1
            self.last_outage=row["outage_state"]; self.network_at=time.monotonic()
        row["diagnosis"],row["detail"]=deep.refine(row,classify(row))
        row["evidence_level"]=evidence_level(row)
        if loaded: row["model_state"],row["anomaly"],row["score"]="test running",None,None
        else: row["model_state"],row["anomaly"],row["score"]=self.baseline.score([r for r in self.store.recent(240) if not r.get("speed_test_active")],row)
        self.store.add(row)
        return row
    def gateway_arp(self,gateway):
        try:
            r=run([sys.executable,str(ROOT/"windows_probe.py"),gateway],4)
            return r.stdout.strip() if r.returncode==0 and r.stdout.strip() in ("mapped","unresolved","unavailable") else "unavailable"
        except (OSError,subprocess.SubprocessError): return "unavailable"
    def start_extra(self,kind):
        with self.network_lock:
            context=dict(self.network_context); generation=self.network_generation; outage=self.last_outage; fresh=time.monotonic()-self.network_at<30
        if not fresh: return False,"Wait for a fresh measurement before running a test."
        if kind=="speed":
            if outage!="up": return False,"Wait for external reachability before testing."
            args=["speed"];timeout=30
        else:
            if not WIN or not all(context.get(k) is not None for k in ("ip","prefix","gateway")):
                return False,"A uniquely routed private Windows IPv4 interface is required."
            try: extras.discovery_scope(context["ip"],context["prefix"],context["gateway"])
            except (ValueError,TypeError): return False,"Only an authorized, private on-link IPv4 subnet can be inspected."
            args=["discover",context["ip"],str(context["prefix"]),context["gateway"]];timeout=65
        with self.extra_lock:
            if self.speed["state"]=="running" or self.devices["state"]=="running": return False,"Another test is running."
            setattr(self,kind,{"state":"running","generation":generation,"started":time.time()})
        def work():
            try:
                result=run([sys.executable,str(ROOT/"connection_tools.py"),*args],timeout)
                if result.returncode: raise ValueError()
                data=json.loads(result.stdout)
                if not isinstance(data,dict): raise ValueError()
                if kind=="speed" and all(data.get(k) is None for k in ("download_mbps","upload_mbps")): raise ValueError()
                outcome=dict(data,state="finished",generation=generation,finished=time.time())
            except (OSError,ValueError,subprocess.SubprocessError):
                outcome=dict(state="error",generation=generation,message="Test did not complete; no result was inferred.")
            with self.extra_lock: setattr(self,kind,outcome)
        threading.Thread(target=work,daemon=True).start()
        return True,"Started"

    def extra_status(self,rows):
        with self.network_lock: generation=self.network_generation
        with self.extra_lock: speed=dict(self.speed); devices=dict(self.devices)
        for data in (speed,devices):
            if data.get("state")=="finished" and (data.get("generation")!=generation or time.time()-data.get("finished",0)>900):
                data["state"]="stale"
        if devices.get("state")=="stale": devices.pop("devices",None)
        quality=extras.assess(rows,speed if speed.get("state")=="finished" else {})
        # No private interface identifiers or raw neighbor MACs returned.
        for data in (speed,devices): data.pop("generation",None)
        return {"speed":speed,"devices":devices,"quality":quality,"assistant":advisor.support_advice(rows,quality)}
    def start_trace(self):
        with self.trace_lock:
            if self.trace["state"]=="running": return False
            self.trace={"state":"running","output":"","ts":datetime.now(timezone.utc).isoformat()}
        def work():
            args=["tracert","-d","-h","12","-w","500",TARGETS[0]] if WIN else ["traceroute","-n","-m","12","-w","1",TARGETS[0]]
            try:
                result=run(args,45)
                output=(result.stdout+"\n"+result.stderr).strip()[:16000]
                state="finished" if result.returncode==0 else "error"
            except subprocess.TimeoutExpired: state,output="error","Trace timed out; no conclusive route result."
            except OSError: state,output="error","Traceroute is unavailable on this computer."
            with self.trace_lock: self.trace.update(state=state,output=output)
        threading.Thread(target=work,daemon=True).start()
        return True
    def start(self):
        def loop():
            while not self.stop.is_set():
                started=time.monotonic()
                try: self.capture()
                except Exception as exc: print("Measurement error:",exc,file=sys.stderr)
                self.stop.wait(max(0,INTERVAL-(time.monotonic()-started)))
        self.thread=threading.Thread(target=loop,daemon=True); self.thread.start()

def csv_bytes(rows):
    out=io.StringIO(); writer=csv.DictWriter(out,fieldnames=COLS,extrasaction="ignore")
    writer.writeheader(); writer.writerows(rows)
    return out.getvalue().encode("utf-8-sig")

def create_server(monitor,port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def respond(self,data,content_type,status=200,filename=None):
            self.send_response(status); self.send_header("Content-Type",content_type)
            self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff")
            if filename: self.send_header("Content-Disposition",f'attachment; filename="{filename}"')
            self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
        def do_POST(self):
            if self.path not in ("/api/trace","/api/speed","/api/devices"): return self.respond(b"Not found","text/plain",404)
            if self.headers.get("X-LinkTriage-Local")!="1" or self.headers.get("Origin") not in (None,f"http://127.0.0.1:{self.server.server_port}"):
                return self.respond(b"Forbidden","text/plain",403)
            if self.headers.get("Host")!=f"127.0.0.1:{self.server.server_port}":
                return self.respond(b"Forbidden","text/plain",403)
            if self.path!="/api/trace":
                accepted,message=monitor.start_extra("speed" if self.path=="/api/speed" else "devices")
                return self.respond(json.dumps({"started":accepted,"message":message}).encode(),"application/json",202 if accepted else 409)
            accepted=monitor.start_trace()
            self.respond(json.dumps({"started":accepted}).encode(),"application/json",202 if accepted else 409)
        def do_GET(self):
            if self.headers.get("Host") not in (f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}"):
                return self.respond(b"Forbidden","text/plain",403)
            path=urlparse(self.path).path
            if path=="/":
                self.respond((ROOT/"web/index.html").read_bytes(),"text/html; charset=utf-8")
            elif path=="/api/status":
                rows=monitor.store.recent(720)
                self.respond(json.dumps({"rows":rows,"interval":INTERVAL,"model_available":monitor.baseline.enabled,"incidents":incidents(rows),"trace":dict(monitor.trace),**monitor.extra_status(rows)}).encode(),"application/json")
            elif path=="/api/export.csv":
                self.respond(csv_bytes(monitor.store.all()),"text/csv; charset=utf-8",filename="linktriage-measurements.csv")
            else: self.respond(b"Not found","text/plain",404)
    return ThreadingHTTPServer(("127.0.0.1",port),Handler)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway",help="Optional IPv4 address of your router if auto-detection fails")
    parser.add_argument("--port",type=int,default=8765)
    parser.add_argument("--db",type=Path,default=ROOT/"data"/"measurements.db")
    parser.add_argument("--no-browser",action="store_true")
    args=parser.parse_args()
    if args.gateway:
        try: socket.inet_pton(socket.AF_INET,args.gateway)
        except OSError: parser.error("--gateway must be an IPv4 address")
    args.db.parent.mkdir(parents=True,exist_ok=True)
    monitor=Monitor(Store(args.db),args.gateway)
    server=create_server(monitor,args.port)
    monitor.start()
    url=f"http://127.0.0.1:{server.server_port}"
    print(f"LinkTriage: {url}\nCollecting local measurements. Press Ctrl+C to stop.")
    if not args.no_browser: threading.Timer(.5,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: monitor.stop.set(); server.server_close()
if __name__=="__main__": main()
