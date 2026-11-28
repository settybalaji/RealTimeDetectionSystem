"""Synthetic traffic generator so the IDS can be demonstrated without root or a real network."""
import random
import time

CLIENTS = [f"10.0.0.{i}" for i in range(10, 20)]
SERVERS = [("10.0.1.5", 80), ("10.0.1.5", 443), ("10.0.1.8", 53), ("10.0.1.9", 22)]


def _pkt(ts, src, dst, sport, dport, flags, size):
    return {"type": "packet", "ts": ts, "src": src, "dst": dst, "sport": sport,
            "dport": dport, "flags": flags, "size": size, "proto": "TCP"}


def generate_normal(duration=60, seed=1):
    rng = random.Random(seed)
    events = []
    for client in CLIENTS:
        t = rng.random()
        while t < duration:
            dst, dport = rng.choice(SERVERS)
            sport = rng.randint(40000, 60000)
            events.append(_pkt(t, client, dst, sport, dport, "S", 60))
            t += 0.05
            events.append(_pkt(t, client, dst, sport, dport, "A", 52))
            for _ in range(rng.randint(2, 8)):
                t += rng.uniform(0.05, 0.4)
                events.append(_pkt(t, client, dst, sport, dport, "PA", rng.randint(100, 1400)))
            t += rng.uniform(1, 4)
    return events


def _port_scan(start, attacker="192.168.1.66", target="10.0.1.5", ports=40):
    return [_pkt(start + i * 0.05, attacker, target, 44444, 20 + i, "S", 60) for i in range(ports)]


def _syn_flood(start, attacker="203.0.113.9", target="10.0.1.5", count=400):
    rng = random.Random(5)
    return [_pkt(start + i * 0.01, attacker, target, rng.randint(1024, 65535), 80, "S", 60)
            for i in range(count)]


def _brute_force(start, attacker="198.51.100.7", attempts=12):
    return [{"type": "auth_fail", "ts": start + i * 0.5, "src": attacker, "dst": "10.0.1.9",
             "service": "ssh"} for i in range(attempts)]


def generate_demo(duration=60):
    events = generate_normal(duration)
    events += _port_scan(20) + _syn_flood(35) + _brute_force(45)
    events.sort(key=lambda e: e["ts"])
    return events


def replay(events, handler, speed=1.0):
    """Feed events to handler. speed=0 means as fast as possible."""
    base = time.time()
    last = 0.0
    for ev in events:
        if speed > 0:
            time.sleep(max(0.0, (ev["ts"] - last) / speed))
        last = ev["ts"]
        handler(dict(ev, ts=base + ev["ts"]))
