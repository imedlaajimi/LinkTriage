# LinkTriage

**Find where your connection is failing.**

LinkTriage is an original, local-first network troubleshooting prototype built by Imed Laajimi for an AI4CI portfolio. It is designed to help a Windows user or IT support technician locate observable connection problems from the user's computer, without logging into the router or requiring an ISP account.

The project was previously called NetPulse AI; it was renamed to distinguish it from similarly named projects. Its focus is endpoint-side troubleshooting, not router fleet administration.

## What it does (v0.6)

- Continuous lightweight probes to the local IPv4 gateway, 1.1.1.1, 8.8.8.8, system DNS and two HTTPS endpoints.
- Windows adapter, connection type, IPv4 configuration and DHCP observations via native IP Helper and WLAN APIs; PowerShell fallback. Wi-Fi signal strength is optional and may depend on Windows permissions.
- Conditional extended fault-isolation tests: direct DNS A queries to two public resolvers; TCP connection attempts to public port 443; gateway TCP (80/443) and Windows ARP when the gateway does not respond.
- Evidence-based diagnosis: distinguish observed symptoms from suspected causes. DHCP address acquisition observations are not proof that the DHCP server itself failed. A recorded DHCP server is not a live health check. ARP mappings may be cached, and failed ICMP or TCP alone is not proof of a fault.
- Anomaly detection with an unsupervised Isolation Forest baseline, trained locally on preceding successful latency measurements.
- Three dashboards: a live animated connection path, a measurement-driven diagnostic assistant, and incident history/CSV/text reports. The diagram summarizes measured reachability; the animated lines do not represent captured network packets.
- Manual traceroute with bounded hops and time-outs. Missing hop responses do not prove a fault.
- Tracks the previously routed Windows interface in memory to distinguish manual Wi-Fi disconnection from unrelated active virtual/Ethernet adapters. If Windows does not report its state, the tool explicitly says the cause remains unverified.
- A local diagnostic assistant explains measured evidence, suggests ordered checks, and tailors recommendations to gaming, video playback, live streaming or web browsing. Recommendations are deterministic rules, not a chatbot or a claim of automatic repair.
- Activity ratings use recent measured public RTT, RTT variation, ICMP non-response, DNS, HTTPS and optional measured transfer speed. The gaming rating does not measure a specific game server. Video and streaming ratings require a fresh short speed result; ratings are estimates, not service guarantees.
- Optional short speed check downloads 10 MB and uploads 2 MB of synthetic test data via Cloudflare, plus protocol overhead. This measures a short transfer, not maximum contracted line speed. Results expire after 15 minutes or a connection change.
- Optional Windows IPv4 local neighbor discovery (explicit user consent, authorized private on-link network only, maximum 254 addresses). The results represent ARP mappings that may be cached, not a complete list of online devices. Client isolation, sleeping devices and larger networks can limit results. No port scans or device fingerprinting; raw MAC addresses are not displayed or retained.

## Run on Windows

1. Install Python 3.10+ from https://www.python.org/downloads/ if necessary. Select **Add Python to PATH**.
2. Extract this release.
3. Double-click `start_windows.bat`. On first run it creates a virtual environment and installs the optional scikit-learn package if online.
4. Open http://127.0.0.1:8765 if the browser does not open automatically. Keep the command window open while measuring. Stop it with Ctrl+C.

No administrator access is normally required. If scikit-learn cannot be installed, standard rule-based measurements still operate.

To keep your earlier history, first stop the older version, then copy its `data` folder into the new `linktriage` directory. The schema migration adds new fields without deleting prior records. Otherwise start fresh.

## Run manually

```bash
python -m pip install -r requirements.txt
python linktriage.py
```

Basic monitoring also works on Linux/macOS, with platform-specific limitations. On Linux, system `ping` and `ip` are needed for router/ICMP detection. Native adapter and ARP details are Windows-only. You may set a known IPv4 gateway with `python linktriage.py --gateway 192.168.1.1` (replace with your own gateway).

## Diagnostic architecture

```
Computer / adapter → Gateway → Public IPs → DNS / HTTPS
         \              \          /
          +---- Conditional deeper probes
                          |
           Evidence rules + Isolation Forest
                          |
                  Local SQLite database
                          |
           Local dashboard / report / CSV
```

The diagnostic rules use measured outcomes rather than an arbitrary score or a generative model. The Isolation Forest flags atypical primary ping latency; it does not estimate the probability of a particular fault.

| Observation | Interpretation |
| --- | --- |
| Windows reports disconnected/disabled link and external probes fail | Observed adapter/link symptom |
| DHCP enabled with APIPA or repeated missing IPv4 address | Address acquisition not obtained; possible client/server/relay problem |
| System resolver fails but direct query succeeds | System DNS resolution failure observed; resolver path/configuration implicated |
| Gateway ARP resolution unsuccessful plus other failed gateway/public probes | Gateway address resolution unsuccessful; possible local link or gateway fault |
| Gateway responds but independent remote tests time out | External path failure suspected; router WAN, firewall, VPN or ISP possible |
| Direct public DNS/TCP succeeds despite basic failed probes | Partial external reachability; not a complete outage |

## Privacy

The server listens on localhost only. Data remains in `data/measurements.db` and is not included in this repository. No account, remote dashboard, browsing history, passwords, packet capture or SSIDs are collected. Optional discovery resolves link-layer addresses transiently and shows only partially masked MAC addresses, in memory. Device discovery, raw adapter identifiers and speed test results are not stored in the database or exported. The speed check sends synthetic bytes to Cloudflare; it does not upload user files. Internet services receive ordinary connection metadata such as the source public IP. The tool sends the listed active probes (including public DNS queries for example.com) and limited gateway checks when trouble is observed. CSV includes gateway IP addresses and timestamps; review before sharing. Traceroute may show addresses in the browser.

## Tests

```bash
python -m unittest discover -s tests -v
```

Automated tests cover storage migrations, localized ping output, HTTPS behavior, simulated native Windows APIs, DNS packet response parsing, evidence rule scenarios, incident recovery, latency anomaly detection, selection of the previously routed adapter, bounded discovery scope, measured speed handling, activity ratings and assistant recommendations. The project still needs real-world Windows validation.

## Using the new assistant

1. Run LinkTriage and allow at least five measurement cycles to build a short latency window.
2. Select **Diagnostic assistant** and choose the activity that is affected. Read the observed evidence and recommended checks in order.
3. For video playback or live broadcasts, click the optional short speed check on the live page. Avoid running it during a sensitive call or game if you do not want to affect throughput.
4. Only on a network you own or have permission to inspect, use **Discover devices** on the diagnostic page. Review any private network information before sharing screenshots.
5. For a first hardware validation, intentionally disconnect Wi-Fi, wait until a new measurement is recorded, then reconnect. Confirm the assistant reports the observed link state and eventual recovery. A missing adapter state is not proof of disconnection.

Activity thresholds are conservative local heuristics: gaming considers median public RTT and mean absolute change between adjacent responding samples, plus recent ICMP non-response; video uses 5/10 Mbps thresholds with a 25 Mbps 4K headroom indication; streaming uses 5/15 Mbps thresholds for a rough 1080p headroom estimate. Real application requirements vary by codec, server, resolution, traffic and network conditions.

## Limitations and roadmap

This is a prototype, not a production ISP support platform. Client observations cannot prove an exact fault inside provider infrastructure: correlate customer-approved diagnostics with router, access-line and provider telemetry. VPNs, proxies, DNS interception, IPv6-only networks, changing connection state during probes, multiple adapters, and blocked traffic can limit attribution. Direct DNS queries check a fixed test name, not all domains. Extended probes are conditional, so a recorded cycle can take longer than five seconds. Interruption times are sample-based estimates.

Next steps: Windows hardware verification, IPv6-specific probes, accessible installer, labeled fault validation, customer-approved support-session reporting and ISP-side telemetry integration.

## Technical references

- [Windows IP Helper adapter information](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)
- [Windows WLAN interface enumeration](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlanenuminterfaces)
- [Windows SendARP](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp)
- [Automatic Private IP Addressing (APIPA)](https://learn.microsoft.com/en-us/windows-server/troubleshoot/how-to-use-automatic-tcpip-addressing-without-a-dh)

- [Cloudflare speed test implementation](https://github.com/cloudflare/speedtest)
- [Netflix connection speed recommendations](https://help.netflix.com/en/node/306)
- [YouTube live encoder settings](https://support.google.com/youtube/answer/2853702)
