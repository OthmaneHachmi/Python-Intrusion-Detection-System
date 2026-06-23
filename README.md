# Python IDS — Hybrid Intrusion Detection System

A real-time **Intrusion Detection System (IDS)** that combines **signature-based detection** with a **machine learning classifier** trained on the [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) dataset. Live network traffic is captured with Scapy, analyzed for known attack patterns, and classified by a Random Forest model. Detected threats are logged, geolocated, and visualized in a Flask web dashboard.

**Authors:** Othmane Hachmi · Hakim Nabil · Abdelilah Yassin · Alae El Azzouzi

---

## Features

| Component | Description |
|-----------|-------------|
| **Packet sniffer** | Captures TCP, UDP, and ICMP traffic on a chosen interface |
| **Signature engine** | Detects Land, Smurf, Ping of Death, TCP SYN flood, and ICMP flood |
| **ML classifier** | Random Forest model predicts attack categories (DoS, Probe, R2L, U2R, …) |
| **Feature extraction** | Maps live packets to NSL-KDD connection features |
| **Geolocation** | Resolves attacker source IPs via MaxMind GeoLite2 |
| **Web dashboard** | Charts and tables over `ids_alerts.log` with auto-refresh |

---

## Architecture

```mermaid
flowchart LR
    A[Network traffic] --> B[sniffer.py]
    B --> C[signatures.py]
    B --> D[packet_analyzer.py]
    C --> E[pipeline.py]
    D --> E
    E --> F[Random Forest model]
    E --> G[ids_alerts.log]
    G --> H[dashboard/app.py]
    E --> I[Geolocation]
```

1. **`sniffer.py`** captures packets and routes each one through the signature rules and the connection tracker.
2. **`signatures.py`** flags known packet-level attacks immediately.
3. **`packet_analyzer.py`** builds NSL-KDD features per connection (duration, protocol, flags, byte counts, error rates, …).
4. **`pipeline.py`** scales features, runs the ML model, geolocates the source IP, and writes alerts.
5. **`dashboard/`** reads the log file and serves statistics and charts at `http://127.0.0.1:5000`.

---

## Requirements

- **Python 3.10+** (tested on 3.12)
- **Linux** recommended (packet capture needs elevated privileges)
- **Root / sudo** for live sniffing
- **MaxMind GeoLite2 City** database (free account required — not included in this repo)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/IDS-python-project.git
cd IDS-python-project
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Download the GeoIP database

1. Create a free account at [MaxMind](https://www.maxmind.com/en/geolite2/signup).
2. Download **GeoLite2 City** (`.mmdb` format).
3. Place the file in the project root as `GeoLite2-City.mmdb`.

Geolocation is optional for core detection; without the database, alerts still work but location fields show *Unknown*.

### 4. Verify ML artifacts

The trained model files should already be present under `ML-Model/`:

- `model_rfc.pkl` — Random Forest classifier
- `scaler.pkl` — feature scaler
- `label_encoder.pkl` — attack label mapping
- `feature_columns.pkl` — column order used at training time

To retrain from scratch, open and run `ML-Model/traineml.ipynb` (uses `NSL_KDD_Train.csv` and `NSL_KDD_Test.csv`).

---

## Usage

Run the sniffer and dashboard in **separate terminals**.

### Start the IDS sniffer

```bash
source venv/bin/activate
sudo venv/bin/python sniffer.py
```

> **Note:** Scapy needs raw socket access. Use `sudo` (or run as root). On the loopback interface, `land_attack` is disabled by default to avoid false positives.

**Configuration** (top of `sniffer.py`):

| Variable | Default | Purpose |
|----------|---------|---------|
| `INTERFACE` | `"lo"` | Network interface (`None` = all interfaces) |
| `BPF_FILTER` | `"tcp or udp or icmp"` | Berkeley Packet Filter expression |
| `WINDOW_SEC` | `5` | Sliding window for connection statistics |
| `STALE_SEC` | `60` | Drop idle TCP connections after this many seconds |

### Start the web dashboard

```bash
source venv/bin/activate
python -m dashboard.app
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). The page polls for new alerts every 5 seconds (override with `DASHBOARD_REFRESH_SEC=10`).

---

## Signature detections

| Rule | Attack type |
|------|-------------|
| `land_attack` | DoS — same source and destination IP |
| `smurf_attack` | DoS — ICMP echo to broadcast address |
| `ping_of_death` | DoS — oversized fragmented ICMP |
| `neptune_syn_flood` | DoS — high-rate TCP SYN packets |
| `icmp_flood` | DoS — high-rate ICMP echo requests |

---

## Project structure

```
IDS-python-project/
├── sniffer.py              # Entry point — live packet capture
├── pipeline.py             # ML inference, alerting, logging
├── packet_analyzer.py      # NSL-KDD feature extraction
├── signatures.py           # Signature-based detection rules
├── geolocation.py          # MaxMind GeoIP lookup
├── requirements.txt
├── ids_alerts.log          # Generated at runtime (gitignored)
├── GeoLite2-City.mmdb      # Download separately (gitignored)
├── ML-Model/
│   ├── model_rfc.pkl
│   ├── scaler.pkl
│   ├── label_encoder.pkl
│   ├── feature_columns.pkl
│   ├── traineml.ipynb
│   ├── NSL_KDD_Train.csv
│   └── NSL_KDD_Test.csv
└── dashboard/
    ├── app.py              # Flask server
    ├── alert_parser.py     # Log line parser
    └── templates/
        └── dashboard.html
```

---

## Alert log format

Alerts are appended to `ids_alerts.log`:

```
2026-05-07 20:20:31 — 🚨 [SIGNATURE] ATTACK | Type=DoS - TCP SYN Flood | src=10.0.0.1 (City, Country) | dst=10.0.0.2 | detail=...
2026-05-07 20:21:05 — 🚨 [ML] ATTACK | Type=DoS | src=192.168.1.5 (...) | dst=192.168.1.1 | protocol=tcp | service=http | flag=S0
```

---

## Legal & ethical notice

This project is intended for **education and authorized security testing only**.

- Only capture traffic on networks you own or have **explicit permission** to monitor.
- Running a sniffer on shared or production networks without authorization may violate local laws and policies.
- Do not use this tool to attack systems you do not control.

---

## License

Academic / educational project. Add an explicit license (e.g. MIT) if you publish this repository publicly.

---

## Acknowledgments

- [NSL-KDD dataset](https://www.unb.ca/cic/datasets/nsl.html) — Canadian Institute for Cybersecurity, UNB
- [Scapy](https://scapy.net/) — packet manipulation
- [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) — IP geolocation
