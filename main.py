"""Real-Time Intrusion Detection System - entry point.

Examples:
  python main.py --mode simulate --dashboard          # demo, no root needed
  python main.py --mode pcap --pcap capture.pcap      # analyse a capture file
  sudo venv/bin/python main.py --mode live --iface en0 --dashboard
"""
import argparse
import threading

from ids.engine import IDS, AlertStore
from ids.simulator import generate_demo, replay


def main():
    ap = argparse.ArgumentParser(description="Real-Time Intrusion Detection System")
    ap.add_argument("--mode", choices=["simulate", "pcap", "live"], default="simulate")
    ap.add_argument("--pcap", help="pcap file for --mode pcap")
    ap.add_argument("--iface", help="network interface for --mode live (e.g. en0)")
    ap.add_argument("--dashboard", action="store_true", help="start web dashboard")
    ap.add_argument("--port", type=int, default=5001)
    ap.add_argument("--speed", type=float, default=1.0,
                    help="simulation speed multiplier, 0 = as fast as possible")
    args = ap.parse_args()

    store = AlertStore()
    print("Training anomaly model on baseline traffic...")
    ids = IDS(store)

    def worker():
        if args.mode == "simulate":
            replay(generate_demo(60), ids.handle, args.speed)
        elif args.mode == "pcap":
            from ids.sniffer import run_pcap
            run_pcap(args.pcap, ids.handle)
        else:
            from ids.sniffer import run_live
            print("Sniffing... press Ctrl+C to stop")
            run_live(ids.handle, args.iface)
        ids.finish()
        print(f"\nDone. {store.packets} packets analysed, "
              f"{sum(store.counts.values())} alerts {dict(store.counts)}")

    if args.mode == "pcap" and not args.pcap:
        ap.error("--pcap is required for --mode pcap")

    if args.dashboard:
        from ids.dashboard import create_app
        threading.Thread(target=worker, daemon=True).start()
        print(f"Dashboard: http://127.0.0.1:{args.port}")
        create_app(store).run(host="127.0.0.1", port=args.port, threaded=True)
    else:
        try:
            worker()
        except KeyboardInterrupt:
            print("\nStopped.")


if __name__ == "__main__":
    main()
