"""
signatures.py – Signature-based attack detection rules.
Each function inspects a Scapy packet and returns a dict if an attack is found,
otherwise None.
The returned dict must contain at least 'category', 'attack' and 'detail'
(if no details provided, it will show the number of packets recived from the source).
Extra fields like 'dst_port', 'protocol' are used to enrich the alert.
"""

import time
from scapy.layers.inet import IP, TCP, UDP, ICMP

# Shared state for flood detection (per source IP)
_flood_counts = {}   # {src_ip: [timestamps]}

FLOOD_PPS = 100       # packets per second threshold
FLOOD_WINDOW = 2.0    # seconds


def _check_flood(packet):
    """
    Generic flood counter – tracks the number of packets from a source IP
    within FLOOD_WINDOW. Returns a dict with basic info if threshold exceeded,
    otherwise None.
    """
    if not packet.haslayer(IP):
        return None
    ip = packet[IP]
    src = ip.src
    now = time.time()
    if src not in _flood_counts:
        _flood_counts[src] = []
    timestamps = _flood_counts[src]
    # remove old entries
    timestamps[:] = [t for t in timestamps if now - t < FLOOD_WINDOW]
    timestamps.append(now)

    if len(timestamps) >= FLOOD_PPS:
        # extract additional packet details
        dst_port = None
        proto = "TCP"
        if packet.haslayer(TCP):
            dst_port = packet[TCP].dport
            proto = "TCP"
        elif packet.haslayer(UDP):
            dst_port = packet[UDP].dport
            proto = "UDP"
        elif packet.haslayer(ICMP):
            proto = "ICMP"

        return {
            "src": src,
            "count": len(timestamps),
            "window": FLOOD_WINDOW,
            "dst_port": dst_port,
            "protocol": proto
        }
    return None


def land_attack(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip = packet[IP]
        if ip.src == ip.dst:
            return {
                "category": "DoS",
                "attack": "Land Attack",
                "detail": f"src={ip.src} == dst={ip.dst}",
                "protocol": "TCP",
                "dst_port": packet[TCP].dport
            }
    return None


def smurf_attack(packet):
    if packet.haslayer(ICMP) and packet[ICMP].type == 8:  # Echo request
        ip = packet[IP]
        dst = ip.dst
        if dst.endswith(".255") or dst.endswith(".0"):
            return {
                "category": "DoS",
                "attack": "Smurf Attack",
                "detail": f"ICMP echo to broadcast {dst}",
                "protocol": "ICMP"
            }
    return None


def ping_of_death(packet):
    if packet.haslayer(ICMP):
        ip = packet[IP]
        if (ip.flags & 1) or ip.frag != 0:  # MF bit or fragment offset > 0
            if len(packet) > 1500:
                return {
                    "category": "DoS",
                    "attack": "Ping of Death",
                    "detail": f"Fragmented ICMP, size={len(packet)}",
                    "protocol": "ICMP"
                }
    return None


def neptune_syn_flood(packet):
    """SYN flood detector – only counts packets with TCP SYN flag set."""
    if packet.haslayer(TCP) and packet[TCP].flags == 'S':
        base = _check_flood(packet)
        if base:
            # overwrite with specific attack info
            base["category"] = "DoS"
            base["attack"] = "TCP SYN Flood"
            base["detail"] = f"{base['count']} SYNs from {base['src']} in {base['window']}s"
            base["protocol"] = "TCP"
            # dst_port already set by _check_flood
            return base
    return None


def icmp_flood(packet):
    """ICMP flood: many ICMP Echo Request packets from same source."""
    if packet.haslayer(ICMP) and packet[ICMP].type == 8:
        base = _check_flood(packet)
        if base:
            base["category"] = "DoS"
            base["attack"] = "ICMP Flood"
            base["detail"] = f"{base['count']} ICMP echoes from {base['src']} in {base['window']}s"
            base["protocol"] = "ICMP"
            return base
    return None