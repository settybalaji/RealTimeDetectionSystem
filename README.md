# Real-Time Intrusion Detection System

Python IDS that watches network traffic and raises alerts in real time.

## Features
- **Rule-based detection**: port scans, SYN floods, SSH/login brute force (sliding-window thresholds)
- **ML anomaly detection**: Isolation Forest trained on baseline "normal" traffic, scored per source IP per window
- **Three input modes**: simulator (no root needed), `.pcap` file analysis, live capture with Scapy
- **Web dashboard** (Flask) with live alert table and counters
- Alerts also saved to `alerts.jsonl`

## Setup (macOS / VS Code)
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Run
```bash
python main.py --mode simulate --dashboard      # open http://127.0.0.1:5001
python main.py --mode simulate --speed 0        # console only, instant
python main.py --mode pcap --pcap capture.pcap
sudo venv/bin/python main.py --mode live --iface en0 --dashboard   # live capture needs sudo
```
Only capture traffic on networks you own or are authorised to monitor.

## Project layout
| File | Purpose |
|---|---|
| `main.py` | CLI entry point |
| `ids/config.py` | Thresholds |
| `ids/detector.py` | Rule engine + Isolation Forest |
| `ids/engine.py` | Pipeline, alert store, logging |
| `ids/sniffer.py` | Scapy live capture / pcap reader |
| `ids/simulator.py` | Synthetic normal + attack traffic |
| `ids/dashboard.py` | Flask dashboard |

## Screenshots to add for submission
Console alerts, dashboard, `alerts.jsonl`.
# RealTimeDetectionSystem
