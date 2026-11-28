"""Detection thresholds. Tune these for your network."""
WINDOW_SECONDS = 10          # sliding window used by rules
ALERT_COOLDOWN = 30          # seconds before the same alert (type + source) repeats
PORT_SCAN_THRESHOLD = 15     # distinct destination ports probed with SYN in a window
SYN_FLOOD_THRESHOLD = 100    # SYN packets from one source in a window
BRUTE_FORCE_THRESHOLD = 5    # failed logins from one source in a window
ANOMALY_MIN_PACKETS = 20     # ignore tiny windows in the ML detector
ALERT_LOG = "alerts.jsonl"
