"""Read-only native Windows adapter probing; no PowerShell or localized text required.
Only generic observations are returned; identifiers are used transiently to match WLAN.
"""
import ctypes as C
import socket
import uuid

U32 = C.c_uint32
U64 = C.c_uint64
P = C.c_void_p

class SocketAddress(C.Structure):
    _fields_ = [("address", P), ("length", C.c_int32)]

class AddressNode(C.Structure):
    _fields_ = [("alignment", U64), ("next", P), ("socket", SocketAddress)]

# IP_ADAPTER_ADDRESSES_LH through FirstGatewayAddress (Windows Vista+).
class UnicastNode(C.Structure):
    _fields_ = AddressNode._fields_ + [("prefix_origin",U32),("suffix_origin",U32),("dad",U32),
        ("valid",U32),("preferred",U32),("lease",U32),("prefix_length",C.c_uint8)]

class Adapter(C.Structure):
    _fields_ = [
        ("length", U32), ("index", U32), ("next", P), ("name", C.c_char_p),
        ("unicast", P), ("anycast", P), ("multicast", P), ("dns", P),
        ("suffix", P), ("description", P), ("friendly_name", P),
        ("mac", C.c_ubyte * 8), ("mac_len", U32), ("flags", U32),
        ("mtu", U32), ("iftype", U32), ("oper", U32), ("ipv6index", U32),
        ("zones", U32 * 16), ("prefix", P), ("tx", U64), ("rx", U64),
        ("wins", P), ("gateway", P), ("ipv4metric", U32), ("ipv6metric", U32), ("luid", U64), ("dhcpv4server", SocketAddress),
    ]

class IfRow(C.Structure):
    # MIB_IFROW, using fixed-width Windows WCHAR even on test hosts.
    _fields_ = [("name", C.c_uint16 * 256), ("index", U32), ("type", U32),
        ("mtu", U32), ("speed", U32), ("mac_len", U32), ("mac", C.c_ubyte * 8),
        ("admin", U32), ("oper", U32), ("last_change", U32),
        ("counters", U32 * 12), ("descr_len", U32), ("descr", C.c_ubyte * 256)]

class WlanInfo(C.Structure):
    _fields_ = [("guid", C.c_ubyte * 16), ("description", C.c_uint16 * 256), ("state", U32)]

def _walk(ptr, typ, start, end):
    seen = set()
    while ptr:
        if ptr in seen or not start <= ptr <= end-C.sizeof(typ):
            raise ValueError("Invalid native adapter list")
        seen.add(ptr)
        node = typ.from_address(ptr)
        yield node
        ptr = node.next

def _ipv4_addresses(ptr, start, end):
    result=[]
    for node in _walk(ptr, AddressNode, start, end):
        sa=node.socket
        if sa.length < 16 or not sa.address or not start <= sa.address <= end-16:
            continue
        raw=C.string_at(sa.address,16)
        if int.from_bytes(raw[:2],"little")==socket.AF_INET:
            result.append(socket.inet_ntoa(raw[4:8]))
    return result

def _ipv4_prefixes(ptr,start,end):
    result={}
    for node in _walk(ptr,AddressNode,start,end):
        addr=C.addressof(node)
        if (node.alignment & 0xffffffff) < UnicastNode.prefix_length.offset+1 or addr+C.sizeof(UnicastNode)>end: continue
        full=UnicastNode.from_address(addr);sa=full.socket
        if full.dad!=4 or full.prefix_length>32 or not sa.address or sa.length<16 or not start<=sa.address<=end-16: continue
        raw=C.string_at(sa.address,16)
        if int.from_bytes(raw[:2],"little")==socket.AF_INET: result[socket.inet_ntoa(raw[4:8])]=int(full.prefix_length)
    return result

def _wlan_states():
    """WLAN service may be unavailable; an empty list is not proof of disabled Wi-Fi."""
    dll=C.WinDLL("wlanapi.dll")
    handle=P(); version=U32(); data=P()
    dll.WlanOpenHandle.argtypes=[U32,P,C.POINTER(U32),C.POINTER(P)]
    dll.WlanOpenHandle.restype=U32
    dll.WlanEnumInterfaces.argtypes=[P,P,C.POINTER(P)]
    dll.WlanEnumInterfaces.restype=U32
    dll.WlanFreeMemory.argtypes=[P]
    dll.WlanFreeMemory.restype=None
    dll.WlanCloseHandle.argtypes=[P,P]
    dll.WlanCloseHandle.restype=U32
    if dll.WlanOpenHandle(2,None,C.byref(version),C.byref(handle)): return {}
    try:
        if dll.WlanEnumInterfaces(handle,None,C.byref(data)) or not data.value: return {}
        count=U32.from_address(data.value).value
        if count>256: return {}
        return {str(uuid.UUID(bytes_le=bytes(info.guid))): info.state
                for info in (WlanInfo.from_address(data.value+8+i*C.sizeof(WlanInfo)) for i in range(count))}
    finally:
        if data.value: dll.WlanFreeMemory(data)
        dll.WlanCloseHandle(handle,None)

def _status(oper, admin, wlan):
    if admin == 2: return "Disabled"
    if wlan == 4: return "Disconnected"
    if wlan == 0: return "Link down"
    if wlan in (3,5,6,7): return "Transitioning"
    if oper == 1: return "Up"
    if oper in (2,7): return "Link down"
    return "Unknown"

def native_adapters():
    dll=C.WinDLL("iphlpapi.dll")
    gaa=dll.GetAdaptersAddresses
    gaa.argtypes=[U32,U32,P,P,C.POINTER(U32)]
    gaa.restype=U32
    entry=dll.GetIfEntry
    entry.argtypes=[C.POINTER(IfRow)]
    entry.restype=U32
    size=U32(16384)
    for _ in range(3):
        if size.value>2_000_000: raise OSError("Adapter buffer too large")
        buf=C.create_string_buffer(size.value)
        # AF_UNSPEC also lists adapters that have only IPv6; include gateways
        # and interfaces without an address, skip unused address categories.
        code=gaa(0,0x100|0x80|0x02|0x04|0x08,None,buf,C.byref(size))
        if code==0: break
        if code!=111: raise OSError(f"IP Helper error {code}")
    else: raise OSError("Adapter inventory changed repeatedly")
    try: wlan=_wlan_states()
    except (OSError,ValueError,AttributeError): wlan={}
    items=[]; matched_wlan=set(); start=C.addressof(buf); end=start+C.sizeof(buf)
    for adapter in _walk(start,Adapter,start,end):
        if adapter.length < Adapter.gateway.offset+C.sizeof(P):
            continue
        if adapter.iftype == 24: continue  # loopback
        kind={71:"Wi-Fi",6:"Ethernet"}.get(adapter.iftype,"Other")
        ips=_ipv4_addresses(adapter.unicast,start,end)
        gateways=_ipv4_addresses(adapter.gateway,start,end)
        guid=(adapter.name or b"").decode("ascii","ignore").strip("{}").lower()
        wlan_state=wlan.get(guid)
        if wlan_state is not None: kind="Wi-Fi"; matched_wlan.add(guid)
        row=IfRow(); row.index=adapter.index
        admin=row.admin if adapter.index and entry(C.byref(row))==0 else None
        status=_status(adapter.oper,admin,wlan_state)
        # Known unrouted virtual Ethernet / Wi-Fi Direct interfaces can mask
        # the physical interface in the candidate list. Keep routed ones.
        description=C.wstring_at(adapter.description).lower() if adapter.description else ""
        if not gateways and any(marker in description for marker in ("wi-fi direct","wifi direct","virtual ethernet","virtualbox","vmware virtual","hyper-v virtual","loopback")):
            continue
        # Keep connected non-physical routes (e.g. VPN) to avoid blaming an
        # unused Wi-Fi adapter, but discard inactive unrelated interfaces.
        if kind=="Other" and not (status=="Up" and gateways): continue
        dhcp_server="Unknown"
        if adapter.length>=Adapter.dhcpv4server.offset+C.sizeof(SocketAddress):
            sa=adapter.dhcpv4server
            if sa.address and sa.length>=16 and start<=sa.address<=end-16:
                raw=C.string_at(sa.address,16)
                if int.from_bytes(raw[:2],"little")==socket.AF_INET and raw[4:8]!=b"\0"*4: dhcp_server="Recorded"
            if dhcp_server=="Unknown": dhcp_server="Not recorded"
        items.append(dict(kind=kind,status=status,ips=ips,gateway=bool(gateways),gateways=gateways,interface_id=guid,prefixes=_ipv4_prefixes(adapter.unicast,start,end),dhcp_server=dhcp_server,
                          dhcp="Enabled" if adapter.flags & 4 else "Disabled",
                          source="Windows IP Helper"+(" + WLAN API" if wlan_state is not None else "")))
    for guid,state in wlan.items():
        if guid not in matched_wlan and state in (0,4):
            items.append(dict(kind="Wi-Fi",status="Disconnected" if state==4 else "Link down",interface_id=guid,ips=[],gateway=False,
                              dhcp="Unknown",source="Windows WLAN API"))
    return items


def gateway_arp(host):
    """Resolve the configured IPv4 gateway via IP Helper. Never return the MAC."""
    dll=C.WinDLL("iphlpapi.dll")
    fn=dll.SendARP;fn.argtypes=[U32,U32,P,C.POINTER(U32)];fn.restype=U32
    dst=int.from_bytes(socket.inet_aton(host),"little")
    mac=(U32*2)();length=U32(8)
    code=fn(dst,0,C.byref(mac),C.byref(length))
    if code==0 and length.value>=6: return "mapped"
    if code in (67,1168): return "unresolved"
    return "unavailable"

if __name__=="__main__":
    import sys
    try:
        if len(sys.argv)==2: print(gateway_arp(sys.argv[1]))
    except (OSError,ValueError,AttributeError): print("unavailable")
