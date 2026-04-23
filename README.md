# 🍯 Python Honeypot

A lightweight, educational honeypot built in Python using only the standard library.

---

## Files

| File | Purpose |
|---|---|
| `honeypot.py` | Core honeypot server |
| `honeypot_simulator.py` | Simulates attacks for testing |
| `analyze_logs.py` | Analyzes collected log data |

---

## Quick Start

### 1. Run the Honeypot

```bash
# Ports 21/22/80/443 require sudo on Linux/Mac
sudo python3 honeypot.py

# To use only high ports (no sudo needed):
# Edit PORTS in honeypot.py to e.g. [2121, 2222, 8080, 8443]
```

The honeypot will:
- Listen on ports 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS)
- Log all connections to `honeypot_logs/honeypot_YYYYMMDD.json`
- Print live alerts to the terminal
- Print a stats summary every 30 seconds

---

### 2. Test It (optional simulator)

Open a **second terminal** and run:

```bash
# Default: medium intensity, localhost, 120 seconds
python3 honeypot_simulator.py

# Custom options
python3 honeypot_simulator.py --target 127.0.0.1 --intensity high --duration 60
```

---

### 3. Analyze the Logs

```bash
python3 analyze_logs.py
```

This prints a full report:
- Total events and unique attackers
- Per-port breakdown
- Top attacking IPs with a sophistication score
- Hourly attack distribution (bar chart)
- Most common payloads

---

## Log Format

Each line in the JSON log is one event:

```json
{
  "timestamp": "2024-12-19T14:32:01.123456",
  "remote_ip": "192.168.1.50",
  "port": 22,
  "service": "SSH",
  "data": "root:password123"
}
```

---

## Security Notes

> ⚠️ **Run this only on your own machine or an isolated lab VM.**

- Do **not** expose this to the public internet without proper isolation
- Run behind a firewall / NAT
- Do **not** run as root in production — use a dedicated low-privilege user
- Collected data may contain malware strings — handle logs carefully

---

## Customization Ideas

- Add more ports (e.g., 3306 MySQL, 5432 Postgres, 6379 Redis)
- Email/Slack alert on first connection from a new IP
- Block repeat offenders via `iptables`
- Feed logs into a dashboard (e.g., Grafana + SQLite)
