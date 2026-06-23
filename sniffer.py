"""
sniffer.py - Network Sniffer for the IDS project
Captures live packets using Scapy, runs packet signatures first,
then feeds connections to the PacketAnalyzer and ML model.
Runs on all interfaces, filters for TCP/UDP/ICMP traffic only.

Run with sudo:
    sudo python3 sniffer.py

Requirements:
    pip install scapy
"""

import signal
import sys
import time
from scapy.all import sniff
from scapy.layers.inet import IP

from pipeline import process_features, trigger_alert
from packet_analyzer import PacketAnalyzer

# Import packet signature checks
from signatures import (
    land_attack,
    smurf_attack,
    ping_of_death,
    neptune_syn_flood,
    icmp_flood
)

# Config
INTERFACE   = "lo"                 # None = all interfaces , "lo" = loopback
BPF_FILTER  = "tcp or udp or icmp" # matches NSL-KDD traffic types
WINDOW_SEC  = 5                     # NSL-KDD standard sliding window is 2s
STALE_SEC   = 60                    # drop inactive TCP connections after 60s

# Create the analyzer instance
analyzer = PacketAnalyzer(window_seconds=WINDOW_SEC, stale_timeout=STALE_SEC)

# Simple deduplication: prevent the same attack from the same source
# being logged more than once every 5 seconds.
_last_alert_time = {}   # key = (category, attack, src_ip) -> timestamp
ALERT_COOLDOWN   = 5    # seconds


def _dedup_and_record(category, attack, src_ip):
    """Return True if the alert should be issued (cooldown passed)."""
    key = (category, attack, src_ip)
    now = time.time()
    if key in _last_alert_time and (now - _last_alert_time[key]) < ALERT_COOLDOWN:
        return False
    _last_alert_time[key] = now
    return True


# Packet Inspection function

def on_packet(packet):
    """
    Called by Scapy for every captured packet.
    1. Run packet‑level signatures.
    2. Feed to connection tracker / ML pipeline (if not already alerted).
    """

    # Get source / destination IPs early for alerting
    src_ip = dst_ip = "?"
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    # Phase 0: packet signatures check
    rules = [
        #land_attack, # keep it as comment if testing on the loopback interface "lo"
        smurf_attack,
        ping_of_death,
        neptune_syn_flood,
        icmp_flood,
    ]

    for rule in rules:
        result = rule(packet)
        if result:
            category   = result.get("category", "Unknown")
            attack     = result.get("attack", "Unknown")
            # Build a combined label
            label = f"{category} - {attack}"
            detail = result.get("detail", "")

            # Add port/proto if available to provide more details about the attack
            if "dst_port" in result and result["dst_port"] is not None:
                detail += f" | port={result['dst_port']}"
            if "protocol" in result:
                detail += f" | proto={result['protocol']}"

            if _dedup_and_record(category, attack, src_ip):
                trigger_alert(
                    label            = label,
                    src_ip           = src_ip,
                    dst_ip           = dst_ip,
                    features         = None,
                    detection_method ="SIGNATURE",
                    extra_detail     = detail
                )
            # do not return still feed to ML analyzer for correlation

    # Phase 2: processing the data for Machine Learning pipeline
    features = analyzer.process_packet(packet)
    if features is None:
        return   # TCP connection still open

    # Strip metadata to feed the model
    src_ip_f = features.pop("_src_ip")
    dst_ip_f = features.pop("_dst_ip")
    features.pop("_timestamp")

    # Phase 3: Run ML prediction (will alert if attack detected)
    process_features(features, src_ip=src_ip_f, dst_ip=dst_ip_f)


# shutdown if Ctrl+C pressed
def on_exit(sig, frame):
    print("\n\n[*] Shutting down sniffer. Done\n")
    sys.exit(0)


# Main
def main():
    signal.signal(signal.SIGINT, on_exit)

    iface_str = INTERFACE or "all interfaces"
    print("=" * 50)
    print("   Intrusion Detection System (Hybrid: Signatures + ML)")
    print("=" * 50)
    print(f"   Interface : {iface_str}")
    print(f"   Filter    : {BPF_FILTER}")
    print(f"   Window    : {WINDOW_SEC}s  |  Stale timeout: {STALE_SEC}s")
    print("=" * 50)
    print("   Capturing... (Ctrl+C to stop)\n")

    sniff(
        iface=INTERFACE,
        filter=BPF_FILTER,
        prn=on_packet,
        store=False,
    )


if __name__ == "__main__":
    main()
