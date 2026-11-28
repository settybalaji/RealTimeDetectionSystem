"""Detection engine: signature/threshold rules plus an Isolation Forest anomaly detector."""
from collections import defaultdict, deque

import numpy as np
from sklearn.ensemble import IsolationForest

from . import config


def make_alert(ts, kind, severity, src, detail):
    return {"ts": ts, "type": kind, "severity": severity, "src": src, "detail": detail}


class RuleEngine:
    """Threshold rules evaluated over a sliding time window per source IP."""

    def __init__(self):
        self.syns = defaultdict(deque)   # src -> deque[(ts, dport)]
        self.auth = defaultdict(deque)   # src -> deque[ts]
        self.last_alert = {}

    def _cooldown_ok(self, kind, src, now):
        last = self.last_alert.get((kind, src))
        if last is not None and now - last < config.ALERT_COOLDOWN:
            return False
        self.last_alert[(kind, src)] = now
        return True

    def process(self, ev):
        alerts, now, src = [], ev["ts"], ev["src"]
        win = config.WINDOW_SECONDS

        if ev["type"] == "auth_fail":
            dq = self.auth[src]
            dq.append(now)
            while dq and now - dq[0] > win:
                dq.popleft()
            if len(dq) >= config.BRUTE_FORCE_THRESHOLD and self._cooldown_ok("BRUTE_FORCE", src, now):
                alerts.append(make_alert(now, "BRUTE_FORCE", "HIGH", src,
                              f"{len(dq)} failed {ev.get('service', 'login')} attempts in {win}s"))
            return alerts

        if ev.get("proto") != "TCP" or ev.get("flags") != "S":
            return alerts

        dq = self.syns[src]
        dq.append((now, ev["dport"]))
        while dq and now - dq[0][0] > win:
            dq.popleft()
        ports = {p for _, p in dq}

        if len(ports) >= config.PORT_SCAN_THRESHOLD and self._cooldown_ok("PORT_SCAN", src, now):
            alerts.append(make_alert(now, "PORT_SCAN", "MEDIUM", src,
                          f"SYN probes to {len(ports)} distinct ports in {win}s"))
        elif len(dq) >= config.SYN_FLOOD_THRESHOLD and len(ports) < config.PORT_SCAN_THRESHOLD \
                and self._cooldown_ok("SYN_FLOOD", src, now):
            alerts.append(make_alert(now, "SYN_FLOOD", "CRITICAL", src,
                          f"{len(dq)} SYN packets in {win}s"))
        return alerts


class AnomalyDetector:
    """Per-source, per-window traffic features scored by an Isolation Forest."""

    def __init__(self):
        self.model = None
        self.stats = {}
        self.current_window = None

    @staticmethod
    def _new_stats():
        return {"n": 0, "ports": set(), "dsts": set(), "syn": 0, "bytes": 0}

    @staticmethod
    def _features(s):
        n = s["n"]
        return [n, len(s["ports"]), s["syn"] / n, len(s["dsts"]), s["bytes"] / n]

    def _update(self, stats, ev):
        s = stats.setdefault(ev["src"], self._new_stats())
        s["n"] += 1
        s["ports"].add(ev["dport"])
        s["dsts"].add(ev["dst"])
        s["syn"] += 1 if ev.get("flags") == "S" else 0
        s["bytes"] += ev.get("size", 0)

    def fit(self, events):
        windows = defaultdict(dict)
        for ev in events:
            if ev["type"] == "packet":
                self._update(windows[int(ev["ts"] // config.WINDOW_SECONDS)], ev)
        rows = [self._features(s) for w in windows.values() for s in w.values()
                if s["n"] >= config.ANOMALY_MIN_PACKETS]
        self.model = IsolationForest(n_estimators=150, contamination=0.01, random_state=42)
        self.model.fit(np.array(rows))

    def _score_window(self, ts):
        alerts = []
        for src, s in self.stats.items():
            if s["n"] < config.ANOMALY_MIN_PACKETS:
                continue
            feats = self._features(s)
            if self.model.predict([feats])[0] == -1:
                alerts.append(make_alert(ts, "ANOMALY", "MEDIUM", src,
                              f"Unusual traffic: {feats[0]} pkts, {feats[1]} ports, "
                              f"SYN ratio {feats[2]:.2f}, {feats[3]} dests"))
        return alerts

    def process(self, ev):
        if self.model is None or ev["type"] != "packet":
            return []
        wid = int(ev["ts"] // config.WINDOW_SECONDS)
        alerts = []
        if self.current_window is not None and wid > self.current_window:
            alerts = self._score_window(ev["ts"])
            self.stats = {}
        self.current_window = wid
        self._update(self.stats, ev)
        return alerts

    def flush(self, ts):
        alerts = self._score_window(ts) if self.model else []
        self.stats = {}
        return alerts
