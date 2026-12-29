"""Deterministic evidence-based support assistant. Never claims to repair or prove ISP faults."""
from datetime import datetime, timezone

def support_advice(rows, quality):
    r=rows[-1] if rows else {}
    try: fresh=(datetime.now(timezone.utc)-datetime.fromisoformat(r["ts"])).total_seconds()<30
    except (ValueError,TypeError,KeyError): fresh=False
    def step(title,why): return {"title":title,"why":why}
    if not fresh:
        return {"summary":"Waiting for a fresh measurement","evidence":[],"actions":[step("Keep LinkTriage running","A current sample is needed before recommending a fault-specific action.")],"contexts":{}}
    diag=r.get("diagnosis") or "Unresolved"
    evidence=[{"label":"Local adapter","value":f'{r.get("adapter_kind") or "Unknown"} · {r.get("adapter_state") or "Unknown"}'},
              {"label":"Gateway","value":r.get("gw_state") or "Not measured"},
              {"label":"Public ping targets","value":f'{r.get("a_state") or "Unknown"} / {r.get("b_state") or "Unknown"}'},
              {"label":"System DNS / HTTPS","value":f'{r.get("dns_state") or "Unknown"} / {r.get("http_state") or "Unknown"}'}]
    if r.get("gateway_arp"): evidence.append({"label":"Gateway ARP","value":r["gateway_arp"]})
    if r.get("dns_cf") or r.get("dns_google"): evidence.append({"label":"Independent DNS","value":f'{r.get("dns_cf") or "Not run"} / {r.get("dns_google") or "Not run"}'})
    if r.get("ipv4_state"): evidence.append({"label":"IPv4 / DHCP","value":f'{r["ipv4_state"]} / {r.get("dhcp_state") or "Unknown"}'})
    if r.get("outage_state")=="down":
        if r.get("adapter_state") in ("Disconnected","Disabled","Link down"):
            actions=[step("Reconnect the previously used network interface","Windows reported the link is down. Check Wi-Fi or the Ethernet cable."),
                     step("Wait for a new successful gateway and internet probe","A recovery sample is stronger evidence than restarting software.")]
        elif "DHCP" in diag or "IPv4" in diag:
            actions=[step("Check whether automatic IPv4 addressing is expected","The observed address or gateway configuration is incomplete."),
                     step("Reconnect once, then compare another device","If both devices lack addresses, investigate router DHCP with its administrator; do not reset it.")]
        elif "gateway" in diag.lower() and "External" not in diag:
            actions=[step("Check access point or gateway power and cable","The local path is not responding."),
                     step("Compare another authorized device on the same network","If both fail locally, inspect the router; a blocked ICMP probe alone is not proof.")]
        elif "upstream" in diag.lower() or "External path failure" in diag:
            actions=[step("Compare another device and inspect router WAN status","The local gateway answered, but external tests failed."),
                     step("Share timestamps and results with support","The provider can correlate line telemetry; the laptop cannot prove an ISP fault.")]
        else:
            actions=[step("Check the Wi-Fi association or Ethernet connection","The external path failed but a local cause has not been isolated."),
                     step("Compare another device, then recheck the gateway","This distinguishes one-device trouble from a shared network problem.")]
    elif "DNS" in diag:
        actions=[step("Inspect configured DNS and VPN/proxy settings","System DNS failed while other reachability evidence may exist."),
                 step("Retest the same domain and compare a second device","Do not change DNS configuration until the current settings are recorded.")]
    elif "HTTPS" in diag and r.get("http_state")!="ok":
        actions=[step("Review the HTTPS endpoint error","A proxy, certificate, timeout or endpoint error may affect HTTPS even when ping works."),
                 step("Compare the failing application with another HTTPS site","A responding IP alone does not establish web service health.")]
    else:
        actions=[step("Reproduce the problem while LinkTriage is running","The latest tests show some external reachability; intermittent or application-specific faults can still occur."),
                 step("Select your activity below","Use the measured stability or a short speed check to narrow the next action.")]
    metrics=quality.get("metrics",{})
    activities=quality.get("activities",{})
    contexts={}
    for key in ("gaming","watching","streaming","browsing"):
        value=activities.get(key,{})
        level=value.get("level","unknown")
        notes=value.get("detail","Not measured")
        if key=="gaming":
            advice=step("Compare a wired connection with Wi-Fi" if level in ("fair","poor") else "Test the actual game server during lag",
                        f"Public ping assessment: {notes}. Public probes are not game-server measurements; latency variation and ICMP non-response are indicators only.")
        elif key=="watching":
            advice=step("Run a short download check" if level=="unknown" else "Reduce playback resolution and compare" if level in ("fair","poor") else "Compare the affected video service",
                        f"Video assessment: {notes}. Sustained bitrate and the service path may differ.")
        elif key=="streaming":
            advice=step("Run a short upload check" if level=="unknown" else "Lower encoder bitrate and test a private stream" if level in ("fair","poor") else "Test the configured streaming bitrate",
                        f"Broadcast assessment: {notes}. Allow headroom and monitor dropped frames.")
        else:
            advice=step("Check the affected domain and browser" if level!="good" else "Compare the slow website with another site",
                        f"Browsing assessment: {notes}. A successful probe to one site does not validate every website.")
        contexts[key]={"assessment":level,"action":advice}
    return {"summary":diag,"evidence":evidence,"actions":actions,"contexts":contexts}
