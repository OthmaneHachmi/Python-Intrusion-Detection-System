"""
Parse ids_alerts.log lines into structured dicts for the Flask dashboard.
"""
from __future__ import annotations

import os
import re
from typing import Any

# Example:
# 2026-05-07 20:20:31 — 🚨 [SIGNATURE] ATTACK | Type=DoS - TCP SYN Flood | ...
_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) — .+? \[(?P<method>ML|SIGNATURE)\] ATTACK \| (?P<rest>.+)$"
)
_SRC_IP_RE = re.compile(r"^([\d.]+|[0-9a-fA-F:]+)")


def _split_type(raw: str) -> tuple[str, str]:
    raw = raw.strip()
    if " - " in raw:
        a, b = raw.split(" - ", 1)
        return a.strip(), b.strip()
    return raw, raw


def parse_alert_line(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line:
        return None
    m = _LINE_RE.match(line)
    if not m:
        return None

    record: dict[str, Any] = {
        "timestamp": m.group("ts"),
        "detection_method": m.group("method"),
    }
    rest = m.group("rest")
    for part in rest.split("|"):
        part = part.strip()
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip().lower()
        val = val.strip()

        if key == "type":
            cat, atk = _split_type(val)
            record["category"] = cat
            record["attack_type"] = atk
        elif key == "src":
            sm = _SRC_IP_RE.match(val)
            record["src_ip"] = sm.group(1) if sm else val.split()[0]
        elif key == "dst":
            record["dst_ip"] = val.split()[0]
        elif key in ("proto", "protocol"):
            record["protocol"] = val.lower()
        elif key == "port":
            try:
                record["dst_port"] = int(val)
            except ValueError:
                record["dst_port"] = val
        elif key == "detail":
            record["detail"] = val
        elif key == "service":
            record["service"] = val
        elif key == "flag":
            record["flag"] = val

    if "category" not in record:
        record["category"] = "Unknown"
    if "attack_type" not in record:
        record["attack_type"] = record["category"]
    if "src_ip" not in record:
        record["src_ip"] = "?"
    if "dst_ip" not in record:
        record["dst_ip"] = "?"

    return record


def load_alerts(log_path: str | None = None) -> list[dict[str, Any]]:
    """Read and parse all alerts from the log file (newest last)."""
    if log_path is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_path = os.path.join(root, "ids_alerts.log")

    if not os.path.isfile(log_path):
        return []

    alerts: list[dict[str, Any]] = []
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            rec = parse_alert_line(line)
            if rec:
                alerts.append(rec)
    return alerts
