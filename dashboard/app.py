"""
Simple Flask dashboard for IDS alert logs (ids_alerts.log).

Run from project root:
    pip install flask
    python -m dashboard.app

Then open http://127.0.0.1:5000

Optional: set DASHBOARD_REFRESH_SEC (default 5) to change how often the page reloads
to pick up new log lines, e.g. DASHBOARD_REFRESH_SEC=10 python -m dashboard.app
"""
from __future__ import annotations

import os
from collections import Counter
from flask import Flask, jsonify, render_template

from dashboard.alert_parser import load_alerts

_BASE = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_BASE)
_LOG_PATH = os.path.join(_PROJECT_ROOT, "ids_alerts.log")

# Polling interval in seconds for front-end JSON refresh.
def _refresh_seconds() -> int:
    raw = os.environ.get("DASHBOARD_REFRESH_SEC", "5")
    try:
        n = int(raw)
    except ValueError:
        return 5
    return max(2, min(n, 300))


app = Flask(
    __name__,
    template_folder=os.path.join(_BASE, "templates"),
)


def _build_stats(alerts: list[dict]) -> dict:
    if not alerts:
        return {
            "total": 0,
            "by_method": {},
            "by_category": {},
            "top_attack_types": [],
            "top_src_ips": [],
            "timeline_labels": [],
            "timeline_counts": [],
        }

    by_method = Counter(a["detection_method"] for a in alerts)
    by_category = Counter(a["category"] for a in alerts)
    by_attack = Counter(a["attack_type"] for a in alerts)
    by_src = Counter(a["src_ip"] for a in alerts)

    # Timeline: group by date (YYYY-MM-DD)
    by_day = Counter(a["timestamp"][:10] for a in alerts)
    days_sorted = sorted(by_day.keys())

    return {
        "total": len(alerts),
        "by_method": dict(by_method),
        "by_category": dict(by_category),
        "top_attack_types": by_attack.most_common(8),
        "top_src_ips": by_src.most_common(8),
        "timeline_labels": days_sorted,
        "timeline_counts": [by_day[d] for d in days_sorted],
    }


def _snapshot_payload() -> dict:
    alerts = load_alerts(_LOG_PATH)
    alerts_rev = list(reversed(alerts))
    stats = _build_stats(alerts)
    by_cat = stats["by_category"]
    top_atk = stats["top_attack_types"]
    top_src = stats["top_src_ips"]
    return {
        "alerts": alerts_rev[:200],
        "stats": stats,
        "alert_count_total": len(alerts),
        "chart_category_labels": list(by_cat.keys()),
        "chart_category_values": list(by_cat.values()),
        "chart_attack_labels": [x[0] for x in top_atk],
        "chart_attack_values": [x[1] for x in top_atk],
        "chart_src_labels": [x[0] for x in top_src],
        "chart_src_values": [x[1] for x in top_src],
    }


@app.route("/")
def index():
    payload = _snapshot_payload()
    return render_template(
        "dashboard.html",
        alerts=payload["alerts"],
        stats=payload["stats"],
        chart_category_labels=payload["chart_category_labels"],
        chart_category_values=payload["chart_category_values"],
        chart_attack_labels=payload["chart_attack_labels"],
        chart_attack_values=payload["chart_attack_values"],
        chart_src_labels=payload["chart_src_labels"],
        chart_src_values=payload["chart_src_values"],
        refresh_seconds=_refresh_seconds(),
    )


@app.route("/api/snapshot")
def snapshot():
    return jsonify(_snapshot_payload())


def main():
    app.run(host="127.0.0.1", port=5000, debug=False)


if __name__ == "__main__":
    main()
