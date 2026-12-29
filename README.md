# LinkTriage

### Find where your internet connection is failing.

LinkTriage is a local-first network diagnostics prototype for Windows, developed as an AI4CI portfolio project. It combines network measurements, machine learning and evidence-based recommendations to help users troubleshoot internet connectivity.

## Features

- Live monitoring of gateway, public IP, DNS and HTTPS connectivity
- Interactive connection-path visualization
- Latency, variation and ping non-response monitoring
- Isolation Forest anomaly detection
- Evidence-based diagnostic assistant with recommended troubleshooting steps
- Connection quality estimates for gaming, video, streaming and browsing
- Short download and upload speed checks
- Windows Wi-Fi signal, adapter and DHCP status
- Authorized local IPv4 device discovery using ARP observations
- Traceroute and extended fault-isolation checks
- Historical measurements, incident timelines and recovery detection
- CSV export and downloadable diagnostic reports

## Screenshots

*Development screenshots with private network addresses redacted*

### Live monitoring
![Live monitoring](screenshots/live-monitoring.png)

### Diagnostic assistant
![Diagnostic assistant](screenshots/diagnostic-assistant.png)

### Local network discovery
![Device discovery](screenshots/device-discovery.png)

### History and reports
![History and reports](screenshots/history-reports.png)

## Technologies

Python · scikit-learn · Isolation Forest · SQLite · HTML · CSS · JavaScript · Windows networking APIs

## Getting started

1. Install Python 3.10 or later.
2. Download or clone this repository.
3. Open the `linktriage` folder.
4. Double-click `start_windows.bat`.
5. Open http://127.0.0.1:8765 if the dashboard does not open automatically.

## Testing

From the `linktriage` folder:

    python -m unittest discover -s tests -v

62 automated tests passed for v0.6. Windows-specific hardware behavior still requires further validation.

## Privacy and limitations

Measurements are stored locally. Device discovery must only be used on networks you own or have permission to inspect. ARP observations may omit connected devices or include cached mappings; they are not a complete router client list. Diagnosis is based on observable evidence and cannot prove an ISP fault. Activity ratings are estimates, not guarantees.

## Status

Version 0.6 — functional prototype under active development.

[Full technical documentation](linktriage/README.md)

## About

Imed Laajimi — MSc student in Artificial Intelligence for Connected Industries, UPC BarcelonaTech.

[LinkedIn](https://www.linkedin.com/in/imed-laajimi953abb175)
