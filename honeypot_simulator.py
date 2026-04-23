"""
honeypot_simulator.py - Attack Simulator
Simulates realistic attack patterns against the honeypot for testing.
Usage: python3 honeypot_simulator.py [--target IP] [--intensity low|medium|high] [--duration SECS]
"""

import socket
import time
import random
import threading
import argparse
from concurrent.futures import ThreadPoolExecutor


class HoneypotSimulator:
    def __init__(self, target_ip: str = "127.0.0.1", intensity: str = "medium"):
        self.target_ip = target_ip
        self.intensity = intensity

        self.target_ports = [21, 22, 80, 443]

        self.attack_patterns = {
            21: [           # FTP
                "USER admin\r\n",
                "PASS admin123\r\n",
                "LIST\r\n",
                "STOR malware.exe\r\n",
            ],
            22: [           # SSH
                "SSH-2.0-OpenSSH_7.9\r\n",
                "admin:password123\n",
                "root:toor\n",
            ],
            80: [           # HTTP
                "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "POST /admin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                "GET /wp-admin HTTP/1.1\r\nHost: localhost\r\n\r\n",
            ],
            443: [          # HTTPS (treated as raw TCP here)
                "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            ],
        }

        self.intensity_settings = {
            "low":    {"max_threads": 2,  "delay": (1.0, 3.0)},
            "medium": {"max_threads": 5,  "delay": (0.5, 1.5)},
            "high":   {"max_threads": 10, "delay": (0.1, 0.5)},
        }

    # ── Single connection ───────────────────────────────────────
    def simulate_connection(self, port: int):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((self.target_ip, port))

            banner = sock.recv(1024)
            print(f"  [SIM] port {port} banner: {banner.decode('utf-8','ignore').strip()[:60]!r}")

            for cmd in self.attack_patterns.get(port, []):
                sock.send(cmd.encode())
                try:
                    resp = sock.recv(1024)
                    print(f"  [SIM] port {port} response: {resp.decode('utf-8','ignore').strip()!r}")
                except socket.timeout:
                    pass
                time.sleep(random.uniform(*self.intensity_settings[self.intensity]["delay"]))

            sock.close()

        except (ConnectionRefusedError, socket.timeout):
            print(f"  [SIM] port {port} – no response (honeypot not listening?)")
        except Exception as e:
            print(f"  [SIM] port {port} error: {e}")

    # ── Port scan ───────────────────────────────────────────────
    def simulate_port_scan(self):
        print("\n  [SIM] ── Starting port scan ──")
        for port in self.target_ports:
            self.simulate_connection(port)
            time.sleep(random.uniform(0.1, 0.3))

    # ── Brute force ─────────────────────────────────────────────
    def simulate_brute_force(self, port: int):
        usernames  = ["admin", "root", "user", "test"]
        passwords  = ["password123", "admin123", "123456", "root"]
        print(f"\n  [SIM] ── Brute force on port {port} ──")

        for username in usernames:
            for password in passwords:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    sock.connect((self.target_ip, port))
                    sock.recv(1024)   # consume banner

                    if port == 21:
                        sock.send(f"USER {username}\r\n".encode()); sock.recv(1024)
                        sock.send(f"PASS {password}\r\n".encode())
                    elif port == 22:
                        sock.send(f"{username}:{password}\n".encode())

                    print(f"  [SIM] tried {username}:{password} on port {port}")
                    sock.close()
                    time.sleep(random.uniform(0.1, 0.3))

                except Exception:
                    pass

    # ── Continuous run ──────────────────────────────────────────
    def run(self, duration: int = 120):
        print(f"\n╔══════════════════════════════════════╗")
        print(f"║      🎯  ATTACK SIMULATOR             ║")
        print(f"╚══════════════════════════════════════╝")
        print(f"  Target   : {self.target_ip}")
        print(f"  Intensity: {self.intensity}")
        print(f"  Duration : {duration}s")
        print(f"  Press Ctrl+C to stop early.\n")

        end_time = time.time() + duration
        attacks  = [
            lambda: self.simulate_port_scan(),
            lambda: self.simulate_brute_force(21),
            lambda: self.simulate_brute_force(22),
            lambda: self.simulate_connection(80),
            lambda: self.simulate_connection(443),
        ]

        cfg = self.intensity_settings[self.intensity]
        with ThreadPoolExecutor(max_workers=cfg["max_threads"]) as pool:
            try:
                while time.time() < end_time:
                    pool.submit(random.choice(attacks))
                    time.sleep(random.uniform(*cfg["delay"]))
            except KeyboardInterrupt:
                pass

        print("\n  [SIM] Simulation complete.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Honeypot Attack Simulator")
    parser.add_argument("--target",    default="127.0.0.1")
    parser.add_argument("--intensity", choices=["low","medium","high"], default="medium")
    parser.add_argument("--duration",  type=int, default=120)
    args = parser.parse_args()

    HoneypotSimulator(args.target, args.intensity).run(args.duration)
