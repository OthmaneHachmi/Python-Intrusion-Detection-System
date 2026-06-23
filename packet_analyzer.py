"""
packet_analyzer.py - Packet Analyzer for the IDS project
Extracts core NSL-KDD features from packets captured by sniffer.py.
Uses Scapy for clean packet parsing instead of manual struct unpacking.

Features computed:
    duration, protocol_type, service, flag, src_bytes, dst_bytes,
    logged_in, count, srv_count, serror_rate, srv_serror_rate,
    rerror_rate, srv_rerror_rate, same_srv_rate, diff_srv_rate

Usage:
    from packet_analyzer import PacketAnalyzer
    analyzer = PacketAnalyzer()
    features = analyzer.process_packet(packet)   # packet = Scapy packet object
    if features:
        print(features)
"""

import time
from collections import deque # used intead of lists to reduce calculations
from typing import Optional

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Packet


# Port Number to NSL-KDD service name
PORT_TO_SERVICE = {
    20:   "ftp_data",
    21:   "ftp",
    22:   "ssh",
    23:   "telnet",
    25:   "smtp",
    53:   "domain",
    79:   "finger",
    80:   "http",
    110:  "pop_3",
    111:  "sunrpc",
    113:  "auth",
    119:  "nntp",
    123:  "ntp_u",
    137:  "netbios_ns",
    138:  "netbios_dgm",
    139:  "netbios_ssn",
    143:  "imap4",
    161:  "snmp",
    179:  "bgp",
    389:  "ldap",
    443:  "http_443",
    445:  "microsoft_ds",
    512:  "exec",
    513:  "login",
    514:  "shell",
    515:  "printer",
    540:  "uucp",
    543:  "klogin",
    544:  "kshell",
    993:  "imap4",
    995:  "pop_3",
    8080: "http_8001",
}


# TCP flags to NSL-KDD flag label
def tcp_flags_to_kdd(flags: str) -> str:
    """
    Map a Scapy TCP flags string to make it suitable for the NSL-KDD connection flag label, to feed it to the model corrctly.
    S=SYN, A=ACK, F=FIN, R=RST
    """
    has_s = "S" in flags
    has_a = "A" in flags
    has_f = "F" in flags
    has_r = "R" in flags

    if has_r:
        return "REJ"
    if has_s and not has_a and not has_f:
        return "S0"   # SYN only - unanswered connection attempt
    if has_s and has_a and not has_f:
        return "S1"   # SYN-ACK - half open
    if has_f:
        return "SF"   # FIN seen - clean close
    return "OTH" # Other


# Connection state
class Connection:
    """Tracks the state of a single network connection."""

    def __init__(self, src_ip: str, dst_ip: str,
                 src_port: int, dst_port: int, protocol: str):
        self.src_ip    = src_ip
        self.dst_ip    = dst_ip
        self.src_port  = src_port
        self.dst_port  = dst_port
        self.protocol  = protocol

        self.start_time = time.time()
        self.end_time:  Optional[float] = None
        self.last_seen  = self.start_time  # updated each packet, used for timeout

        self.src_bytes  = 0
        self.dst_bytes  = 0
        self.logged_in  = 0
        self.flags_seen = set()  # accumulate Scapy flag strings across packets
        self.finished   = False

    @property
    def duration(self) -> float:
        end = self.end_time or time.time()
        return round(end - self.start_time, 3)

    @property
    def flag(self) -> str:
        """Derive a single NSL-KDD flag from all TCP flags seen over the connection."""
        combined = "".join(self.flags_seen)
        return tcp_flags_to_kdd(combined)

    def key(self) -> tuple:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)

    def reverse_key(self) -> tuple:
        return (self.dst_ip, self.src_ip, self.dst_port, self.src_port, self.protocol)


# Main analyzer
class PacketAnalyzer:
    """
    Processes Scapy packets and extracts core NSL-KDD features.

    Arguments:
        window_seconds:  Sliding window for traffic stats (default 2s, KDD standard).
        stale_timeout:   Seconds before an incomplete TCP connection is forced to close (default 60s).
    """

    def __init__(self, window_seconds: int = 2, stale_timeout: int = 60):
        self.window        = window_seconds
        self.stale_timeout = stale_timeout

        # Active TCP connections: connection_key to Connection
        self._active: dict[tuple, Connection] = {}

        # Sliding window log: deque  of (timestamp, dst_ip, service, kdd_flag)
        self._window_log: deque = deque()

        # Throttle stale cleanup to every 10 seconds
        self._last_cleanup = time.time()



    # processing the packet
    def process_packet(self, packet: Packet) -> Optional[dict]:
        """
        takes a Scapy packet object.
        Returns a feature dict when a connection completes, None otherwise.

        - TCP: completes on FIN or RST, or after 60s of inactivity
        - UDP/ICMP: completes immediately (stateless)
        """
        # filter to only IP
        if not packet.haslayer(IP):
            return None

        self._maybe_cleanup_stale()

        if packet.haslayer(TCP):
            return self._handle_tcp(packet)
        elif packet.haslayer(UDP):
            return self._handle_udp(packet)
        elif packet.haslayer(ICMP):
            return self._handle_icmp(packet)

        return None



    # Protocol handlers

    def _handle_tcp(self, packet: Packet) -> Optional[dict]:
        """Track TCP connection state across packets."""
        ip       = packet[IP]
        tcp      = packet[TCP]
        flags    = str(tcp.flags)
        src_ip   = ip.src
        dst_ip   = ip.dst
        src_port = tcp.sport
        dst_port = tcp.dport
        payload  = len(bytes(tcp.payload))

        key     = (src_ip, dst_ip, src_port, dst_port, "tcp")
        rev_key = (dst_ip, src_ip, dst_port, src_port, "tcp")

        # SYN only - new connection starting
        if "S" in flags and "A" not in flags:
            conn = Connection(src_ip, dst_ip, src_port, dst_port, "tcp")
            conn.flags_seen.add(flags)
            conn.src_bytes = payload
            self._active[key] = conn
            return None

        # RST - connection rejected or reset, close immediately
        if "R" in flags:
            conn = self._active.pop(key, None) or self._active.pop(rev_key, None)
            if not conn:
                conn = Connection(src_ip, dst_ip, src_port, dst_port, "tcp")
            conn.flags_seen.add(flags)
            conn.end_time = time.time()
            conn.finished = True
            return self._extract_features(conn)

        # FIN - clean close
        if "F" in flags:
            conn = self._active.pop(key, None) or self._active.pop(rev_key, None)
            if conn:
                conn.flags_seen.add(flags)
                conn.end_time = time.time()
                conn.finished = True
                return self._extract_features(conn)
            return None

        # Data / ACK - accumulate bytes on existing connection
        if key in self._active:
            self._active[key].flags_seen.add(flags)
            self._active[key].src_bytes += payload
            self._active[key].last_seen  = time.time()
            # Heuristic: mark logged_in for common auth ports
            if dst_port in (21, 22, 23, 110, 143, 513):
                self._active[key].logged_in = 1
        elif rev_key in self._active:
            self._active[rev_key].flags_seen.add(flags)
            self._active[rev_key].dst_bytes += payload
            self._active[rev_key].last_seen  = time.time()

        return None

    def _handle_udp(self, packet: Packet) -> dict:
        """UDP is stateless - we treat each packet as a complete connection."""
        ip  = packet[IP]
        udp = packet[UDP]
        conn           = Connection(ip.src, ip.dst, udp.sport, udp.dport, "udp")
        conn.src_bytes = len(bytes(udp.payload))
        conn.end_time  = time.time()
        conn.finished  = True
        return self._extract_features(conn)

    def _handle_icmp(self, packet: Packet) -> dict:
        """ICMP is stateless, treat each packet as a complete connection."""
        ip   = packet[IP]
        icmp = packet[ICMP]
        conn           = Connection(ip.src, ip.dst, 0, 0, "icmp")
        conn.src_bytes = len(bytes(icmp.payload))
        conn.end_time  = time.time()
        conn.finished  = True
        return self._extract_features(conn)

    # Stale connection cleanup

    def _maybe_cleanup_stale(self):
        """
        Run every 10 seconds.
        Force-completes any TCP connection idle for more than stale_timeout seconds.
        Stale connections are dropped silently - they are incomplete and unreliable.
        """
        now = time.time()
        if now - self._last_cleanup < 10:
            return
        self._last_cleanup = now

        stale = [
            k for k, conn in self._active.items()
            if now - conn.last_seen > self.stale_timeout
        ]
        for k in stale:
            self._active.pop(k)

    # Feature extraction

    def _extract_features(self, conn: Connection) -> dict:
        """Build the core NSL-KDD feature dict from a completed connection."""
        now      = time.time()
        service  = self._get_service(conn.dst_port, conn.protocol)
        kdd_flag = conn.flag

        # Log this connection into the sliding window
        self._window_log.append((now, conn.dst_ip, service, kdd_flag))
        self._purge_window(now)

        stats = self._compute_window_stats(conn.dst_ip, service)

        return {
            # Basic connection features
            "duration":          conn.duration,
            "protocol_type":     conn.protocol,
            "service":           service,
            "flag":              kdd_flag,
            "src_bytes":         conn.src_bytes,
            "dst_bytes":         conn.dst_bytes,
            "logged_in":         conn.logged_in,

            # 2-second window traffic statistics
            "count":             stats["count"],
            "srv_count":         stats["srv_count"],
            "serror_rate":       stats["serror_rate"],
            "srv_serror_rate":   stats["srv_serror_rate"],
            "rerror_rate":       stats["rerror_rate"],
            "srv_rerror_rate":   stats["srv_rerror_rate"],
            "same_srv_rate":     stats["same_srv_rate"],
            "diff_srv_rate":     stats["diff_srv_rate"],

            # strip these before feeding to the ML model (they don't exist in the datatbase)
            "_src_ip":           conn.src_ip,
            "_dst_ip":           conn.dst_ip,
            "_timestamp":        now,
        }

    # Sliding window statistics 

    def _purge_window(self, now: float):
        """Drop entries older than the window from the deque."""
        cutoff = now - self.window
        while self._window_log and self._window_log[0][0] < cutoff:
            self._window_log.popleft()

    def _compute_window_stats(self, dst_ip: str, service: str) -> dict:
        """
        Compute all window-based NSL-KDD traffic features.
        Mirrors the original KDD feature definitions exactly.
        """
        same_host = [e for e in self._window_log if e[1] == dst_ip]
        same_srv  = [e for e in self._window_log if e[2] == service]

        count     = len(same_host) or 1
        srv_count = len(same_srv)  or 1

        s_err_host = sum(1 for e in same_host if e[3] in ("S0", "S1", "S2", "S3"))
        r_err_host = sum(1 for e in same_host if e[3] == "REJ")
        s_err_srv  = sum(1 for e in same_srv  if e[3] in ("S0", "S1", "S2", "S3"))
        r_err_srv  = sum(1 for e in same_srv  if e[3] == "REJ")

        same_srv_in_host = sum(1 for e in same_host if e[2] == service)

        return {
            "count":           count,
            "srv_count":       srv_count,
            "serror_rate":     round(s_err_host / count,     4),
            "srv_serror_rate": round(s_err_srv  / srv_count, 4),
            "rerror_rate":     round(r_err_host / count,     4),
            "srv_rerror_rate": round(r_err_srv  / srv_count, 4),
            "same_srv_rate":   round(same_srv_in_host / count, 4),
            "diff_srv_rate":   round(1 - (same_srv_in_host / count), 4),
        }

    # map pors to service name to match the NSL-KDD database features

    def _get_service(self, port: int, protocol: str) -> str:
        """Map a destination port number to a KDD service name."""
        if protocol == "icmp":
            return "ecr_i" # to be recognized by the model, (icmp service is written in NSL-KDD db as "ecr_i")
        return PORT_TO_SERVICE.get(port, "other")
