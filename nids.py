#!/usr/bin/env python3
"""
Network Intrusion Detection System (NIDS)
==========================================
Run: sudo python3 nids.py

Features:
  - Rule-based threat detection (port scans, SYN floods, ICMP floods, suspicious ports)
  - Continuous traffic monitoring
  - Alert logging to nids_alerts.log
  - Live dashboard in terminal
  - Response mechanism (auto-block via iptables, optional)
"""

import socket
import struct
import time
import os
import json
from datetime import datetime
from collections import defaultdict

# ─── ANSI Colors ─────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"
DIM    = "\033[2m"

# ─── CONFIG ───────────────────────────────────────────────────────────────────
LOG_FILE        = "nids_alerts.log"
AUTO_BLOCK      = False   # Set True to enable iptables blocking (requires root)
BLOCK_THRESHOLD = 50      # Block IP after N alerts

# ─── DETECTION RULES ─────────────────────────────────────────────────────────
# Each rule: { name, condition_fn, severity, description }

SUSPICIOUS_PORTS = {
    4444:  "Metasploit default shell",
    1337:  "Common backdoor port",
    31337: "Elite backdoor port",
    6667:  "IRC (botnet C2)",
    6668:  "IRC (botnet C2)",
    6669:  "IRC (botnet C2)",
    9001:  "Tor default",
    9050:  "Tor SOCKS proxy",
    23:    "Telnet (plaintext)",
    21:    "FTP (plaintext)",
    69:    "TFTP (often abused)",
}

THRESHOLDS = {
    "syn_flood":       {"window": 5,  "count": 100, "label": "SYN Flood"},
    "icmp_flood":      {"window": 5,  "count": 50,  "label": "ICMP Flood"},
    "port_scan":       {"window": 10, "count": 15,  "label": "Port Scan"},
    "udp_flood":       {"window": 5,  "count": 80,  "label": "UDP Flood"},
}

# ─── STATE ────────────────────────────────────────────────────────────────────
alerts      = []          # list of alert dicts
blocked_ips = set()       # auto-blocked IPs
stats       = {
    "total_packets": 0,
    "total_alerts":  0,
    "by_severity":   {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
    "by_type":       defaultdict(int),
}

# Per-IP counters: ip -> { "syn": [(timestamp), ...], "icmp": [], "ports": set(), "udp": [] }
ip_tracker = defaultdict(lambda: {
    "syn":   [],
    "icmp":  [],
    "udp":   [],
    "ports": defaultdict(list),  # dst_port -> [timestamps]
    "alerts": 0,
})

# ─── HELPERS ──────────────────────────────────────────────────────────────────
def mac_addr(raw):
    return ":".join(f"{b:02x}" for b in raw)

def parse_ip_header(data):
    ihl    = (data[0] & 0x0F) * 4
    proto  = data[9]
    src    = socket.inet_ntoa(data[12:16])
    dst    = socket.inet_ntoa(data[16:20])
    ttl    = data[8]
    length = struct.unpack("!H", data[2:4])[0]
    return ihl, proto, src, dst, ttl, length

def parse_tcp(data):
    src_port, dst_port = struct.unpack("!HH", data[:4])
    offset  = ((data[12] >> 4) * 4)
    flags   = data[13]
    syn     = bool(flags & 0x02)
    ack     = bool(flags & 0x10)
    fin     = bool(flags & 0x01)
    rst     = bool(flags & 0x04)
    psh     = bool(flags & 0x08)
    payload = data[offset:]
    return src_port, dst_port, syn, ack, fin, rst, psh, payload

def parse_udp(data):
    src_port, dst_port = struct.unpack("!HH", data[:4])
    return src_port, dst_port

def parse_icmp(data):
    return data[0], data[1]  # type, code

def now():
    return time.time()

def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def prune(lst, window):
    """Remove timestamps older than window seconds."""
    cutoff = now() - window
    while lst and lst[0] < cutoff:
        lst.pop(0)

# ─── ALERT SYSTEM ─────────────────────────────────────────────────────────────
SEVERITY_COLOR = {
    "CRITICAL": RED + BOLD,
    "HIGH":     RED,
    "MEDIUM":   YELLOW,
    "LOW":      CYAN,
}

def raise_alert(src_ip, dst_ip, alert_type, severity, detail, proto=""):
    t = ts()
    alert = {
        "timestamp": t,
        "src_ip":    src_ip,
        "dst_ip":    dst_ip,
        "type":      alert_type,
        "severity":  severity,
        "detail":    detail,
        "proto":     proto,
    }
    alerts.append(alert)
    stats["total_alerts"] += 1
    stats["by_severity"][severity] += 1
    stats["by_type"][alert_type]   += 1
    ip_tracker[src_ip]["alerts"]   += 1

    # Print alert
    col = SEVERITY_COLOR.get(severity, RESET)
    print(f"\n{col}[!] ALERT  [{severity}]  {alert_type}{RESET}")
    print(f"    Time   : {t}")
    print(f"    Src IP : {src_ip}  -->  Dst IP: {dst_ip}")
    print(f"    Detail : {detail}")

    # Log to file
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(alert) + "\n")

    # Auto-block response
    if AUTO_BLOCK and ip_tracker[src_ip]["alerts"] >= BLOCK_THRESHOLD:
        block_ip(src_ip)

def block_ip(ip):
    if ip in blocked_ips:
        return
    blocked_ips.add(ip)
    print(f"{RED}[BLOCK] Blocking IP: {ip} via iptables{RESET}")
    os.system(f"iptables -A INPUT -s {ip} -j DROP 2>/dev/null")
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps({"timestamp": ts(), "action": "BLOCK", "ip": ip}) + "\n")

# ─── DETECTION RULES ─────────────────────────────────────────────────────────

def detect_syn_flood(src_ip, dst_ip):
    cfg = THRESHOLDS["syn_flood"]
    lst = ip_tracker[src_ip]["syn"]
    lst.append(now())
    prune(lst, cfg["window"])
    if len(lst) >= cfg["count"]:
        raise_alert(src_ip, dst_ip, "SYN Flood", "CRITICAL",
                    f"{len(lst)} SYN packets in {cfg['window']}s", "TCP")
        lst.clear()

def detect_icmp_flood(src_ip, dst_ip):
    cfg = THRESHOLDS["icmp_flood"]
    lst = ip_tracker[src_ip]["icmp"]
    lst.append(now())
    prune(lst, cfg["window"])
    if len(lst) >= cfg["count"]:
        raise_alert(src_ip, dst_ip, "ICMP Flood", "HIGH",
                    f"{len(lst)} ICMP packets in {cfg['window']}s", "ICMP")
        lst.clear()

def detect_udp_flood(src_ip, dst_ip):
    cfg = THRESHOLDS["udp_flood"]
    lst = ip_tracker[src_ip]["udp"]
    lst.append(now())
    prune(lst, cfg["window"])
    if len(lst) >= cfg["count"]:
        raise_alert(src_ip, dst_ip, "UDP Flood", "HIGH",
                    f"{len(lst)} UDP packets in {cfg['window']}s", "UDP")
        lst.clear()

def detect_port_scan(src_ip, dst_ip, dst_port):
    cfg   = THRESHOLDS["port_scan"]
    ports = ip_tracker[src_ip]["ports"]
    ports[dst_port].append(now())
    # Prune old entries
    for p in list(ports.keys()):
        prune(ports[p], cfg["window"])
        if not ports[p]:
            del ports[p]
    unique_ports = len(ports)
    if unique_ports >= cfg["count"]:
        raise_alert(src_ip, dst_ip, "Port Scan", "HIGH",
                    f"Scanned {unique_ports} unique ports in {cfg['window']}s", "TCP")
        ports.clear()

def detect_suspicious_port(src_ip, dst_ip, dst_port, proto):
    if dst_port in SUSPICIOUS_PORTS:
        desc = SUSPICIOUS_PORTS[dst_port]
        raise_alert(src_ip, dst_ip, "Suspicious Port", "MEDIUM",
                    f"Port {dst_port} ({desc}) accessed", proto)

def detect_null_scan(src_ip, dst_ip, syn, ack, fin, rst, psh):
    # NULL scan: no flags set
    if not any([syn, ack, fin, rst, psh]):
        raise_alert(src_ip, dst_ip, "NULL Scan", "MEDIUM",
                    "TCP packet with no flags (NULL scan)", "TCP")

def detect_xmas_scan(src_ip, dst_ip, fin, psh, rst):
    # XMAS scan: FIN + PSH + RST set
    if fin and psh and rst:
        raise_alert(src_ip, dst_ip, "XMAS Scan", "MEDIUM",
                    "TCP FIN+PSH+RST flags (XMAS scan)", "TCP")

def detect_large_icmp(src_ip, dst_ip, size):
    if size > 1000:
        raise_alert(src_ip, dst_ip, "Large ICMP", "LOW",
                    f"ICMP packet size {size} bytes (possible ping of death)", "ICMP")

# ─── DASHBOARD ────────────────────────────────────────────────────────────────
last_dash = 0

def print_dashboard():
    global last_dash
    if now() - last_dash < 10:
        return
    last_dash = now()
    print(f"\n{BOLD}{CYAN}{'═'*65}")
    print(f"  LIVE DASHBOARD  |  {ts()}")
    print(f"{'═'*65}{RESET}")
    print(f"  Total Packets  : {stats['total_packets']}")
    print(f"  Total Alerts   : {stats['total_alerts']}")
    print(f"  Blocked IPs    : {len(blocked_ips)}")
    print(f"\n  Alerts by Severity:")
    for sev, col in [("CRITICAL", RED+BOLD), ("HIGH", RED), ("MEDIUM", YELLOW), ("LOW", CYAN)]:
        n = stats['by_severity'][sev]
        bar = "█" * min(n, 20)
        print(f"    {col}{sev:<10}{RESET}  {n:>4}  {col}{bar}{RESET}")
    if stats["by_type"]:
        print(f"\n  Alerts by Type:")
        for atype, n in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            print(f"    {atype:<25} {n}")
    if blocked_ips:
        print(f"\n  {RED}Blocked IPs:{RESET}")
        for ip in blocked_ips:
            print(f"    {ip}")
    print(f"{CYAN}{'═'*65}{RESET}\n")

# ─── MAIN CAPTURE LOOP ────────────────────────────────────────────────────────

def main():
    print(f"{BOLD}{RED}")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║         NETWORK INTRUSION DETECTION SYSTEM               ║")
    print("║         Monitoring traffic...  Press Ctrl+C to stop      ║")
    print(f"╚══════════════════════════════════════════════════════════╝{RESET}")
    print(f"  Log file : {LOG_FILE}")
    print(f"  Auto-block: {'ENABLED' if AUTO_BLOCK else 'DISABLED'}")
    print(f"  Rules active: SYN Flood, ICMP Flood, UDP Flood,")
    print(f"                Port Scan, NULL Scan, XMAS Scan,")
    print(f"                Suspicious Ports, Large ICMP\n")

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except PermissionError:
        print(f"{RED}[ERROR] Run as root: sudo python3 nids.py{RESET}")
        return

    try:
        while True:
            raw, _ = sock.recvfrom(65535)
            stats["total_packets"] += 1

            # Skip non-IPv4
            if len(raw) < 14:
                continue
            eth_type = struct.unpack("!H", raw[12:14])[0]
            if eth_type != 0x0800:
                continue

            ip_data = raw[14:]
            if len(ip_data) < 20:
                continue

            ihl, proto_num, src_ip, dst_ip, ttl, ip_len = parse_ip_header(ip_data)

            # Skip blocked IPs
            if src_ip in blocked_ips:
                continue

            transport = ip_data[ihl:]

            # ── TCP ──────────────────────────────────────────────────────────
            if proto_num == 6 and len(transport) >= 20:
                sp, dp, syn, ack, fin, rst, psh, payload = parse_tcp(transport)

                # SYN Flood: SYN only (no ACK)
                if syn and not ack:
                    detect_syn_flood(src_ip, dst_ip)

                # Port Scan
                detect_port_scan(src_ip, dst_ip, dp)

                # Suspicious port
                detect_suspicious_port(src_ip, dst_ip, dp, "TCP")

                # NULL scan
                detect_null_scan(src_ip, dst_ip, syn, ack, fin, rst, psh)

                # XMAS scan
                detect_xmas_scan(src_ip, dst_ip, fin, psh, rst)

            # ── UDP ──────────────────────────────────────────────────────────
            elif proto_num == 17 and len(transport) >= 8:
                sp, dp = parse_udp(transport)
                detect_udp_flood(src_ip, dst_ip)
                detect_suspicious_port(src_ip, dst_ip, dp, "UDP")

            # ── ICMP ─────────────────────────────────────────────────────────
            elif proto_num == 1 and len(transport) >= 4:
                icmp_type, icmp_code = parse_icmp(transport)
                if icmp_type == 8:  # Echo Request
                    detect_icmp_flood(src_ip, dst_ip)
                detect_large_icmp(src_ip, dst_ip, ip_len)

            # Live dashboard every 10s
            print_dashboard()

    except KeyboardInterrupt:
        print(f"\n{BOLD}[*] Stopping NIDS...{RESET}")
        print(f"    Total packets  : {stats['total_packets']}")
        print(f"    Total alerts   : {stats['total_alerts']}")
        print(f"    Log saved to   : {LOG_FILE}\n")
        sock.close()

if __name__ == "__main__":
    main()
