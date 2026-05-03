#!/usr/bin/env python3
# sudo python3 packet_analyzer.py

import socket
import struct
import time
from datetime import datetime

PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP"}

def mac_addr(raw):
    return ":".join(f"{b:02x}" for b in raw)

def parse_ip(data):
    ihl = (data[0] & 0x0F) * 4
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    ttl = data[8]
    length = struct.unpack("!H", data[2:4])[0]
    return ihl, proto, src, dst, ttl, length

def parse_tcp(data):
    src_port, dst_port = struct.unpack("!HH", data[:4])
    offset = ((data[12] >> 4) * 4)
    flags = data[13]
    flag_str = ""
    if flags & 0x02: flag_str += "SYN "
    if flags & 0x10: flag_str += "ACK "
    if flags & 0x01: flag_str += "FIN "
    if flags & 0x04: flag_str += "RST "
    if flags & 0x08: flag_str += "PSH "
    payload = data[offset:]
    return src_port, dst_port, flag_str.strip(), payload

def parse_udp(data):
    src_port, dst_port, length = struct.unpack("!HHH", data[:6])
    payload = data[8:]
    return src_port, dst_port, length, payload

def parse_icmp(data):
    icmp_type = data[0]
    icmp_code = data[1]
    types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "Time Exceeded"}
    return icmp_type, icmp_code, types.get(icmp_type, f"Type {icmp_type}")

def payload_preview(data, limit=32):
    chunk = data[:limit]
    hex_str = " ".join(f"{b:02x}" for b in chunk)
    ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"{hex_str}   |{ascii_str}|"

def main():
    print("=" * 65)
    print("         NETWORK PACKET ANALYZER")
    print("         Press Ctrl+C to stop")
    print("=" * 65)

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except PermissionError:
        print("[ERROR] Root required. Run: sudo python3 packet_analyzer.py")
        return

    pkt_count = 0
    start = time.time()

    try:
        while True:
            raw, _ = sock.recvfrom(65535)

            eth_dst = mac_addr(raw[:6])
            eth_src = mac_addr(raw[6:12])
            eth_type = struct.unpack("!H", raw[12:14])[0]

            if eth_type != 0x0800:
                continue

            ip_data = raw[14:]
            if len(ip_data) < 20:
                continue

            ihl, proto_num, src_ip, dst_ip, ttl, ip_len = parse_ip(ip_data)
            proto_name = PROTOS.get(proto_num, f"PROTO-{proto_num}")
            transport = ip_data[ihl:]

            pkt_count += 1
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

            print(f"\n{'─'*65}")
            print(f"  Packet #{pkt_count}  |  {ts}  |  {proto_name}  |  {ip_len} bytes")
            print(f"{'─'*65}")
            print(f"  [Ethernet]  {eth_src}  -->  {eth_dst}")
            print(f"  [IP]        {src_ip}  -->  {dst_ip}  |  TTL={ttl}")

            if proto_num == 6 and len(transport) >= 20:
                sp, dp, flags, payload = parse_tcp(transport)
                print(f"  [TCP]       :{sp}  -->  :{dp}  |  Flags: [{flags}]")
                if payload:
                    print(f"  [Payload]   {payload_preview(payload)}")

            elif proto_num == 17 and len(transport) >= 8:
                sp, dp, udp_len, payload = parse_udp(transport)
                print(f"  [UDP]       :{sp}  -->  :{dp}  |  Len={udp_len}")
                if payload:
                    print(f"  [Payload]   {payload_preview(payload)}")

            elif proto_num == 1 and len(transport) >= 4:
                icmp_type, icmp_code, icmp_name = parse_icmp(transport)
                print(f"  [ICMP]      Type={icmp_type} ({icmp_name})  Code={icmp_code}")

    except KeyboardInterrupt:
        elapsed = time.time() - start
        print(f"\n\n{'='*65}")
        print(f"  Captured {pkt_count} packets in {elapsed:.1f}s  ({pkt_count/max(elapsed,1):.1f} pkt/s)")
        print(f"{'='*65}\n")
        sock.close()

if __name__ == "__main__":
    main()
