"""
honeypot.py - Core Honeypot Server
Run this first, then optionally run honeypot_simulator.py to test it.
Usage: python3 honeypot.py
"""

import socket
import sys
import time
import datetime
import json
import threading
from pathlib import Path

# ── Configuration ──────────────────────────────────────────────
LOG_DIR = Path("honeypot_logs")
LOG_DIR.mkdir(exist_ok=True)

PORTS = [2121, 22, 80, 443]   # FTP, SSH, HTTP, HTTPS

SERVICE_BANNERS = {
    2121:  "220 FTP server ready\r\n",
    22:  "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n",
    80:  "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Length: 0\r\n\r\n",
    443: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Length: 0\r\n\r\n",
}


class Honeypot:
    def __init__(self, bind_ip: str = "0.0.0.0", ports: list = None):
        self.bind_ip   = bind_ip
        self.ports     = ports or PORTS
        self.log_file  = LOG_DIR / f"honeypot_{datetime.date.today():%Y%m%d}.json"
        self._lock     = threading.Lock()           # thread-safe log writes
        self._stats    = {p: 0 for p in self.ports} # live hit counter

    # ── Logging ────────────────────────────────────────────────
    def log_activity(self, port: int, remote_ip: str, data: bytes):
        entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "remote_ip": remote_ip,
            "port":      port,
            "service":   {21:"FTP", 22:"SSH", 80:"HTTP", 443:"HTTPS"}.get(port, "UNKNOWN"),
            "data":      data.decode("utf-8", errors="ignore").strip(),
        }
        with self._lock:
            with open(self.log_file, "a") as f:
                json.dump(entry, f)
                f.write("\n")
            self._stats[port] = self._stats.get(port, 0) + 1

        # Print a live alert
        preview = entry["data"][:60].replace("\n", " ").replace("\r", "")
        print(f"  [ALERT] {remote_ip:<15} → port {port} ({entry['service']})  |  {preview!r}")

    # ── Per-connection handler ──────────────────────────────────
    def handle_connection(self, client_socket: socket.socket,
                          remote_ip: str, port: int):
        try:
            if port in SERVICE_BANNERS:
                client_socket.send(SERVICE_BANNERS[port].encode())

            client_socket.settimeout(10)
            while True:
                data = client_socket.recv(1024)
                if not data:
                    break
                self.log_activity(port, remote_ip, data)
                client_socket.send(b"Command not recognized.\r\n")

        except (socket.timeout, ConnectionResetError):
            pass
        except Exception as e:
            print(f"  [ERR] handle_connection port {port}: {e}")
        finally:
            client_socket.close()

    # ── Per-port listener ───────────────────────────────────────
    def start_listener(self, port: int):
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.bind_ip, port))
            srv.listen(5)
            print(f"  [*] Listening on {self.bind_ip}:{port}")

            while True:
                client, addr = srv.accept()
                print(f"  [+] Connection from {addr[0]}:{addr[1]} → port {port}")
                threading.Thread(
                    target=self.handle_connection,
                    args=(client, addr[0], port),
                    daemon=True,
                ).start()

        except PermissionError:
            print(f"  [!] Permission denied on port {port}. "
                  "Run with sudo or use ports > 1024.")
        except OSError as e:
            print(f"  [!] Cannot bind port {port}: {e}")

    # ── Stats printer ───────────────────────────────────────────
    def print_stats(self):
        while True:
            time.sleep(30)
            print("\n  ── Live Stats ──────────────────────────────")
            for p, hits in self._stats.items():
                svc = {21:"FTP", 22:"SSH", 80:"HTTP", 443:"HTTPS"}.get(p, "?")
                print(f"     Port {p:>4} ({svc}): {hits} hits")
            print(f"     Log file: {self.log_file}\n")

    # ── Start everything ────────────────────────────────────────
    def run(self):
        print("\n╔══════════════════════════════════════╗")
        print("║         🍯  HONEYPOT RUNNING          ║")
        print("╚══════════════════════════════════════╝\n")

        for port in self.ports:
            threading.Thread(
                target=self.start_listener,
                args=(port,),
                daemon=True,
            ).start()

        threading.Thread(target=self.print_stats, daemon=True).start()

        print(f"\n  Logging to: {self.log_file}")
        print("  Press Ctrl+C to stop.\n")

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n\n  [*] Shutting down honeypot. Goodbye!")
            sys.exit(0)


if __name__ == "__main__":
    Honeypot().run()
