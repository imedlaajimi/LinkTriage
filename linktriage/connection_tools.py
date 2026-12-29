"""User-triggered, bounded bandwidth and local IPv4 discovery tools."""
import argparse, ctypes as C, ipaddress, json, os, socket, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from statistics import median

DOWN_BYTES=10_000_000
UP_BYTES=2_000_000
SPEED_ORIGIN="https://speed.cloudflare.com"
PRIVATE=[ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def measure_speed():
    """Application-layer short transfer, not maximum contracted line speed."""
    opener=urllib.request.build_opener(NoRedirect())
    result={}
    for name,size,endpoint,body in (
        ("download_mbps",DOWN_BYTES,f"/__down?bytes={DOWN_BYTES}",None),
        ("upload_mbps",UP_BYTES,"/__up",os.urandom(UP_BYTES))):
        try:
            req=urllib.request.Request(SPEED_ORIGIN+endpoint,data=body,headers={"Cache-Control":"no-cache","Accept-Encoding":"identity","Content-Type":"application/octet-stream","User-Agent":"LinkTriage/0.6"})
            started=time.monotonic()
            with opener.open(req,timeout=8) as response:
                if not 200<=response.status<300: raise ValueError("unexpected status")
                if body is None:
                    received=0
                    while received<=size:
                        chunk=response.read(min(65536,size+1-received))
                        if not chunk: break
                        received+=len(chunk)
                        if time.monotonic()-started>12: raise TimeoutError()
                    if received!=size: raise ValueError("unexpected download size")
                else:
                    response.read(4096)
            result[name]=round(size*8/max(.001,time.monotonic()-started)/1e6,2)
        except (OSError,ValueError,urllib.error.URLError): result[name]=None
    return result

def discovery_scope(ip,prefix,gateway):
    """Only private directly connected IPv4 ranges; at most 254 hosts."""
    local=ipaddress.IPv4Address(ip);router=ipaddress.IPv4Address(gateway)
    actual=ipaddress.IPv4Network(f"{local}/{int(prefix)}",strict=False)
    if not any(actual.subnet_of(private) for private in PRIVATE) or router not in actual or actual.prefixlen>=31:
        raise ValueError("Unsupported or non-private on-link subnet")
    scope=actual if actual.prefixlen>=24 else ipaddress.IPv4Network(f"{local}/24",strict=False)
    return scope

def arp_mapping(ip,source):
    from windows_probe import U32,P
    dll=C.WinDLL("iphlpapi.dll");fn=dll.SendARP
    fn.argtypes=[U32,U32,P,C.POINTER(U32)];fn.restype=U32
    dst=int.from_bytes(socket.inet_aton(ip),"little")
    src=int.from_bytes(socket.inet_aton(source),"little")
    mac=(U32*2)();length=U32(8)
    code=fn(dst,src,C.byref(mac),C.byref(length))
    if code==0 and 6<=length.value<=8:
        raw=C.string_at(C.addressof(mac),6)
        if raw!=b"\0"*6 and not raw[0]&1:
            return ":".join(f"{x:02X}" for x in raw)
    return None

def discover(ip,prefix,gateway):
    scope=discovery_scope(ip,prefix,gateway)
    # This inventory is not persisted. No hostname lookups, port scans or metadata collection.
    targets=[str(x) for x in scope.hosts() if str(x)!=ip]
    items=[{"ip":ip,"role":"This computer","evidence":"Selected local interface","mac":"—"}]
    def inspect(target):
        try: mac=arp_mapping(target,ip)
        except (OSError,ValueError,AttributeError): return None
        if mac: return {"ip":target,"role":"Gateway" if target==gateway else "Local neighbor","evidence":"ARP mapping (may be cached)","mac":"••:••:••:"+":".join(mac.split(":")[-3:])}
        return None
    with ThreadPoolExecutor(max_workers=20) as pool:
        items.extend(x for x in pool.map(inspect,targets) if x)
    return {"scope":str(scope),"devices":items,"scope_limited":int(prefix)<24,"gateway_in_scope":ipaddress.IPv4Address(gateway) in scope}

def assess(rows,speed):
    latest=rows[-1] if rows else {}
    from datetime import datetime,timezone
    try: fresh=(datetime.now(timezone.utc)-datetime.fromisoformat(latest["ts"])).total_seconds()<30
    except (ValueError,TypeError,KeyError): fresh=False
    def verdict(level,detail): return dict(level=level,detail=detail)
    # Use recent samples only; no fabricated speed from ping.
    window=[r for r in rows[-20:] if not r.get("speed_test_active")]
    tested=[r for r in window if r.get("a_state") in ("ok","no_reply")]
    valid=[r["a_ms"] for r in tested if r.get("a_state")=="ok" and isinstance(r.get("a_ms"),(int,float))]
    differences=[abs(a["a_ms"]-b["a_ms"]) for a,b in zip(window,window[1:]) if a.get("a_state")==b.get("a_state")=="ok" and isinstance(a.get("a_ms"),(int,float)) and isinstance(b.get("a_ms"),(int,float))]
    loss=round(100*sum(r["a_state"]=="no_reply" for r in tested)/len(tested),1) if tested else None
    rtt=round(median(valid),1) if valid else None
    jitter=round(sum(differences)/len(differences),1) if differences else None
    metrics={"median_rtt":rtt,"rtt_variation":jitter,"nonresponse":loss,"samples":len(tested)}
    if not fresh or latest.get("outage_state")!="up":
        note="Waiting for a fresh reachable sample" if not fresh else "External reachability is unavailable or unverified"
        level="unknown" if not fresh or latest.get("outage_state")!="down" else "poor"
        return dict(metrics=metrics,activities={k:verdict(level,note) for k in ("gaming","watching","streaming","browsing")})
    if len(tested)<5 or len(valid)<3 or jitter is None: gaming=verdict("unknown","Collecting latency samples")
    elif loss>=5 or rtt>120 or jitter>30: gaming=verdict("poor","Recent ICMP misses, delay or variation are high")
    elif loss>1 or rtt>60 or jitter>15: gaming=verdict("fair","Playable estimate; latency or variation may be noticeable")
    else: gaming=verdict("good","Low measured delay and variation")
    browsing=verdict("good","DNS and HTTPS responded promptly") if latest.get("dns_state")=="ok" and latest.get("http_state")=="ok" and (latest.get("http_ms") or 0)<=800 else verdict("fair","DNS/HTTPS is slow or not fully verified")
    download=speed.get("download_mbps");upload=speed.get("upload_mbps")
    def bandwidth(value,good,fair,label):
        if value is None: return verdict("unknown","Run the short speed check to measure "+label)
        if value<fair: return verdict("poor",f"{value:g} Mbps {label}; limited headroom")
        if value<good or (loss is not None and loss>=5): return verdict("fair",f"{value:g} Mbps {label}; limited or unstable headroom")
        return verdict("good",f"{value:g} Mbps {label}; suitable estimate")
    # Conservative app heuristics, not a platform-specific guarantee.
    watch=bandwidth(download,10,5,"download")
    if watch["level"]=="good": watch["detail"]=f"{download:g} Mbps down; "+("4K headroom estimate" if download>=25 else "HD video headroom estimate")
    live=bandwidth(upload,15,5,"upload")
    if live["level"]=="good": live["detail"]=f"{upload:g} Mbps up; 1080p headroom estimate (codec dependent)"
    return dict(metrics=metrics,activities={"gaming":gaming,"watching":watch,"streaming":live,"browsing":browsing})

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("mode",choices=("speed","discover"));parser.add_argument("args",nargs="*");a=parser.parse_args()
    if a.mode=="speed": print(json.dumps(measure_speed()))
    elif len(a.args)==3: print(json.dumps(discover(a.args[0],int(a.args[1]),a.args[2])))
