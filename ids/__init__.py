"""Real-Time Intrusion Detection System package.

Modules:
    config     - detection thresholds
    detector   - rule engine (port scan, SYN flood, brute force) + Isolation Forest anomaly detector
    engine     - alert store and the IDS pipeline
    simulator  - synthetic normal and attack traffic
    sniffer    - Scapy live capture and pcap reader
    dashboard  - Flask web dashboard
"""
from .detector import AnomalyDetector, RuleEngine
from .engine import IDS, AlertStore
from .simulator import generate_demo, generate_normal, replay

__version__ = "1.0.0"

__all__ = [
    "IDS", "AlertStore", "RuleEngine", "AnomalyDetector",
    "generate_demo", "generate_normal", "replay",
]