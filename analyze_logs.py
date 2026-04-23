"""
analyze_logs.py - Honeypot Log Analyzer
Reads all JSON log files from honeypot_logs/ and prints a report.
Usage: python3 analyze_logs.py
"""

import json
import datetime
import sys
from pathlib import Path

LOG_DIR = Path("honeypot_logs")


def analyze(log_dir: Path = LOG_DIR):
    log_files = sorted(log_dir.glob("*.json"))
    if not log_files:
        print(f"No log files found in {log_dir}/")
        sys.exit(0)

    ip_stats     = {}
    port_stats   = {}
    hourly       = {}
    payload_freq = {}
    total        = 0

    for lf in log_files:
        with open(lf) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e   = json.loads(line)
                    ts  = datetime.datetime.fromisoformat(e["timestamp"])
                    ip  = e["remote_ip"]
                    p   = e["port"]
                    svc = e.get("service", "?")
                    d   = e.get("data", "").strip()
                    total += 1

                    # ── IP stats ─────────────────────────────
                    if ip not in ip_stats:
                        ip_stats[ip] = {
                            "attempts": 0, "first": ts, "last": ts,
                            "ports": set(), "payloads": set(),
                        }
                    s = ip_stats[ip]
                    s["attempts"] += 1
                    s["last"]      = max(s["last"], ts)
                    s["first"]     = min(s["first"], ts)
                    s["ports"].add(p)
                    if d:
                        s["payloads"].add(d)

                    # ── Port stats ───────────────────────────
                    if p not in port_stats:
                        port_stats[p] = {"service": svc, "attempts": 0,
                                         "ips": set(), "payloads": set()}
                    port_stats[p]["attempts"] += 1
                    port_stats[p]["ips"].add(ip)
                    if d:
                        port_stats[p]["payloads"].add(d)

                    # ── Hourly ───────────────────────────────
                    hourly[ts.hour] = hourly.get(ts.hour, 0) + 1

                    # ── Payload frequency ────────────────────
                    if d:
                        payload_freq[d] = payload_freq.get(d, 0) + 1

                except (json.JSONDecodeError, KeyError):
                    continue

    # ═══════════════════════════════════════════════
    print("\n╔══════════════════════════════════════════════╗")
    print("║         🍯  HONEYPOT ANALYSIS REPORT          ║")
    print("╚══════════════════════════════════════════════╝")
    print(f"  Log files analysed : {len(log_files)}")
    print(f"  Total events       : {total}")
    print(f"  Unique attackers   : {len(ip_stats)}")

    # ── Port summary ──────────────────────────────
    print("\n── Port Targeting ──────────────────────────────")
    for p, s in sorted(port_stats.items(), key=lambda x: -x[1]["attempts"]):
        print(f"  Port {p:>4} ({s['service']:<5}): "
              f"{s['attempts']:>5} attempts | "
              f"{len(s['ips']):>3} unique IPs | "
              f"{len(s['payloads']):>3} unique payloads")

    # ── Top IPs ───────────────────────────────────
    print("\n── Top 10 Attacking IPs ────────────────────────")
    for ip, s in sorted(ip_stats.items(),
                        key=lambda x: -x[1]["attempts"])[:10]:
        duration   = s["last"] - s["first"]
        score      = len(s["ports"]) * 0.4 + len(s["payloads"]) * 0.6
        print(f"  {ip:<15}  attempts={s['attempts']:<5} "
              f"ports={len(s['ports'])}  payloads={len(s['payloads'])}  "
              f"score={score:.1f}  duration={str(duration).split('.')[0]}")

    # ── Hourly distribution ───────────────────────
    print("\n── Hourly Attack Distribution ──────────────────")
    for h in range(24):
        count = hourly.get(h, 0)
        bar   = "█" * min(count, 40)
        print(f"  {h:02d}:00  {bar} {count}")

    # ── Top payloads ──────────────────────────────
    print("\n── Top 10 Payloads ─────────────────────────────")
    for payload, cnt in sorted(payload_freq.items(),
                               key=lambda x: -x[1])[:10]:
        snippet = payload[:70].replace("\n"," ").replace("\r","")
        if len(payload) > 70:
            snippet += "…"
        print(f"  [{cnt:>4}x]  {snippet!r}")

    print("\n────────────────────────────────────────────────\n")


if __name__ == "__main__":
    analyze()
