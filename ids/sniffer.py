"""Packet sources: live capture (Scapy), pcap file, or simulator."""


def packet_to_event(pkt):
    from scapy.layers.inet import IP, TCP, UDP
    if IP not in pkt:
        return None
    ip = pkt[IP]
    ev = {"type": "packet", "ts": float(pkt.time), "src": ip.src, "dst": ip.dst,
          "size": len(pkt), "proto": "OTHER", "sport": 0, "dport": 0, "flags": ""}
    if TCP in pkt:
        t = pkt[TCP]
        ev.update(proto="TCP", sport=t.sport, dport=t.dport, flags=str(t.flags))
    elif UDP in pkt:
        u = pkt[UDP]
        ev.update(proto="UDP", sport=u.sport, dport=u.dport)
    return ev


def run_live(handler, iface=None):
    """Needs administrator rights (sudo on macOS/Linux)."""
    from scapy.all import sniff

    def cb(pkt):
        ev = packet_to_event(pkt)
        if ev:
            handler(ev)

    sniff(prn=cb, store=False, iface=iface)


def run_pcap(path, handler):
    from scapy.all import PcapReader
    with PcapReader(path) as reader:
        for pkt in reader:
            ev = packet_to_event(pkt)
            if ev:
                handler(ev)
