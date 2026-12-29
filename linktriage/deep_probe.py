"""Small bounded independent probes, used on abnormal samples only."""
import socket, struct, secrets, time
from concurrent.futures import ThreadPoolExecutor

DOMAIN=b"\x07example\x03com\x00"
QUESTION=DOMAIN+struct.pack("!HH",1,1)
TARGETS=("1.1.1.1","8.8.8.8")
FIELDS=("dns_cf","dns_google","tcp_cf","tcp_google","gateway_tcp","gateway_arp","dhcp_server_state","dhcp_samples")

def skip_name(data,pos):
    for _ in range(128):
        if pos>=len(data): raise ValueError("truncated name")
        n=data[pos];pos+=1
        if n==0: return pos
        if n&0xc0==0xc0:
            if pos>=len(data) or ((n&63)<<8|data[pos])>=len(data): raise ValueError("invalid pointer")
            return pos+1
        if n>63 or pos+n>len(data): raise ValueError("invalid label")
        pos+=n
    raise ValueError("too many labels")

def parse_dns(data, ident):
    if len(data)<12: return "invalid"
    tid,flags,qd,an,_,_=struct.unpack_from("!6H",data)
    if tid!=ident or not flags&0x8000 or flags&0x7800 or qd!=1: return "invalid"
    if data[12:12+len(QUESTION)].lower()!=QUESTION: return "invalid"
    if flags&0x0200: return "truncated"
    if flags&15: return "rcode "+str(flags&15)
    pos=12+len(QUESTION)
    try:
        # Validate structure and require a returned IPv4 answer.
        found=False
        for _ in range(an):
            pos=skip_name(data,pos)
            typ,cls,_,length=struct.unpack_from("!HHIH",data,pos);pos+=10
            if pos+length>len(data): return "invalid"
            if typ==1 and cls==1 and length==4: found=True
            pos+=length
        return "ok" if found else "no A answer"
    except (ValueError,struct.error): return "invalid"

def dns_direct(host):
    ident=secrets.randbits(16)
    packet=struct.pack("!6H",ident,0x0100,1,0,0,0)+QUESTION
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.7);sock.connect((host,53));sock.send(packet)
            return parse_dns(sock.recv(4096),ident)
    except TimeoutError: return "timeout"
    except OSError: return "unavailable"

def tcp_direct(host,port=443):
    try:
        with socket.create_connection((host,port),timeout=1.5): return "ok"
    except ConnectionRefusedError: return "refused"
    except TimeoutError: return "timeout"
    except OSError: return "unavailable"

def gateway_tcp(host):
    if not host: return "unavailable"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda p:tcp_direct(host,p),(80,443)))
    if "ok" in results: return "ok"
    if "refused" in results: return "refused"
    return "timeout" if "timeout" in results else "unavailable"

def public_observed(row):
    return any(row.get(k)=="ok" for k in ("dns_cf","dns_google","tcp_cf","tcp_google"))

def refine(row,base):
    """Refine only when corroborating measurements exist; never name a provider fault."""
    diag,detail=base
    direct=any(row.get(k)=="ok" for k in ("dns_cf","dns_google"))
    public=public_observed(row)
    local=row.get("adapter_state")
    no_primary=row.get("a_state")==row.get("b_state")=="no_reply" and row.get("http_state")=="failed"
    if row.get("dns_state")=="failed" and direct:
        return "System DNS resolution failed","System name resolution failed while an independent DNS query for the same name returned an IPv4 answer. The system resolver path or its configuration is affected; the physical DNS server fault is not established."
    if no_primary and public:
        return "Partial external reachability","Basic external pings/HTTPS failed, but a direct DNS or TCP probe returned a valid response. Complete loss of internet connectivity is not established."
    if not no_primary: return base
    if local=="Connected" and row.get("dhcp_state")=="Enabled":
        if row.get("ipv4_state")=="Link-local (APIPA)" or (row.get("ipv4_state")=="Missing" and int(row.get("dhcp_samples") or 0)>=3):
            return "DHCP address not obtained","The link is connected and DHCP enabled, but only a link-local address is present or no IPv4 address was observed over three consecutive samples. Address acquisition is affected; the server, relay or client may be responsible."
    if local in ("Disconnected","Disabled","Link down","Transitioning") or row.get("ipv4_state") in ("Missing","Link-local (APIPA)","No IPv4 gateway"):
        return base
    unreachable=all(row.get(k)=="timeout" for k in ("dns_cf","dns_google")) and all(row.get(k) in ("timeout","refused") for k in ("tcp_cf","tcp_google"))
    gateway_replied=row.get("gw_state")=="ok" or row.get("gateway_tcp")=="ok"
    if gateway_replied and unreachable:
        return "External path failure suspected","Gateway responded to ICMP or accepted a TCP connection, but two public IP pings, public TCP connections, independent DNS probes and HTTPS failed. Investigate router WAN, firewall, VPN or ISP; provider fault is not confirmed."
    if local=="Connected" and row.get("ipv4_state")=="Configured" and row.get("gateway_arp")=="unresolved" and not gateway_replied:
        return "Gateway address resolution unsuccessful","The configured gateway did not respond to ICMP/TCP and Windows could not resolve its link-layer address. Local access, gateway or interface configuration is implicated; the router hardware itself is not proven faulty."
    return base
