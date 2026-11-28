"""Glue: alert store, logging, and the IDS pipeline."""
import json
import threading
import time
from collections import Counter, deque

from . import config
from .detector import AnomalyDetector, RuleEngine
from .simulator import generate_normal

COLORS = {"CRITICAL": "\033[95m", "HIGH": "\033[91m", "MEDIUM": "\033[93m"}


class AlertStore:
    def __init__(self, log_path=config.ALERT_LOG, quiet=False):
        self.alerts = deque(maxlen=500)
        self.counts = Counter()
        self.packets = 0
        self.lock = threading.Lock()
        self.log_path = log_path
        self.quiet = quiet

    def add(self, alert):
        with self.lock:
            self.alerts.appendleft(alert)
            self.counts[alert["type"]] += 1
        with open(self.log_path, "a") as f:
            f.write(json.dumps(alert) + "\n")
        if not self.quiet:
            t = time.strftime("%H:%M:%S", time.localtime(alert["ts"]))
            c = COLORS.get(alert["severity"], "")
            print(f"{c}[{t}] {alert['severity']:<8} {alert['type']:<11} {alert['src']:<16} "
                  f"{alert['detail']}\033[0m", flush=True)

    def snapshot(self):
        with self.lock:
            return {"alerts": list(self.alerts), "counts": dict(self.counts), "packets": self.packets}


class IDS:
    def __init__(self, store):
        self.store = store
        self.rules = RuleEngine()
        self.anomaly = AnomalyDetector()
        self.anomaly.fit(generate_normal(duration=120, seed=1))  # baseline of "normal" traffic

    def handle(self, ev):
        if ev["type"] == "packet":
            self.store.packets += 1
        for a in self.rules.process(ev) + self.anomaly.process(ev):
            self.store.add(a)

    def finish(self):
        for a in self.anomaly.flush(time.time()):
            self.store.add(a)
