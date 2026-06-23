"""
pipeline.py - IDS Pipeline
Receives features from sniffer.py, preprocesses them,
runs them through the Random Forest model, and triggers alerts.

Usage:
    from pipeline import process_features, trigger_alert
    process_features(features, src_ip="x.x.x.x", dst_ip="x.x.x.x")
    trigger_alert("Neptune", "10.0.0.1", "10.0.0.2", detection_method="SIGNATURE", extra_detail="SYN flood")
"""

import os
import joblib
import logging
import pandas as pd
from datetime import datetime
from geolocation import geolocaliser_ip

# Paths
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "ML-Model", "model_rfc.pkl")
SCALER_PATH= os.path.join(BASE_DIR, "ML-Model", "scaler.pkl")
LE_PATH    = os.path.join(BASE_DIR, "ML-Model", "label_encoder.pkl")
LOG_PATH   = os.path.join(BASE_DIR, "ids_alerts.log")

# Logging setup
logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

# All 41 NSL-KDD features (in exact training order)
ALL_FEATURES = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate"
]

# Features our analyzer actually captures
CAPTURED_FEATURES = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "logged_in",
    "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate"
]

# Attack labels
ATTACK_LABELS = {"DoS", "Probe", "R2L", "U2R", "Other"}

# Load model, scaler, label encoder once at import time
print("[*] Loading model, scaler and label encoder...")
try:
    model   = joblib.load(MODEL_PATH)
    scaler  = joblib.load(SCALER_PATH)
    le      = joblib.load(LE_PATH)
    print("[✓] Pipeline ready.")
except FileNotFoundError as e:
    raise SystemExit(f"[!] Could not load model files: {e}\n")


# The alert generation function (used by both ML and signature engine)

def trigger_alert(label: str, src_ip: str, dst_ip: str,
                  features: dict = None, detection_method: str = "ML",
                  extra_detail: str = ""):
    """
    Trigger an alert for a detected attack.
    Handles geolocation, terminal output, and log file writing.

    Args:
        label:             attack name (e.g. "Neptune", "DoS")
        src_ip:            source IP address
        dst_ip:            destination IP address
        features:          optional feature dict for context (ML-based alerts)
        detection_method:  "ML", "SIGNATURE"
        extra_detail:      additional human-readable info (for signatures)
    """
    # Geolocate source if an attack detected
    geo = geolocaliser_ip(src_ip) if src_ip else None
    if geo:
        location = f"{geo.get('City', 'Unknown')}, {geo.get('Country', 'Unknown')} " \
                   f"(lat={geo.get('lat')}, lon={geo.get('lon')})"
    else:
        location = "Unknown location"

    # Build alert message based on what we have
    if features:
        alert_msg = (
            f"🚨 [{detection_method}] ATTACK | Type={label} | "
            f"src={src_ip} ({location}) | "
            f"dst={dst_ip} | "
            f"protocol={features.get('protocol_type', '?')} | "
            f"service={features.get('service', '?')} | "
            f"flag={features.get('flag', '?')}"
        )
    else:
        alert_msg = (
            f"🚨 [{detection_method}] ATTACK | Type={label} | "
            f"src={src_ip} ({location}) | "
            f"dst={dst_ip} | "
            f"detail={extra_detail}"
        )

    # Print to terminal
    print("\n" + "!" * 50)
    print(alert_msg)
    print("!" * 50 + "\n")

    # Write to the log file
    logging.warning(alert_msg)


# Display helper
def _print_result(label: str, src_ip: str, dst_ip: str, features: dict):
    """Print prediction result to terminal."""
    status = "✅ NORMAL" if label == "normal" else f"🚨 {label}"
    print(f"  [{status}] {src_ip} → {dst_ip} | "
          f"proto={features.get('protocol_type','?')} | "
          f"service={features.get('service','?')} | "
          f"flag={features.get('flag','?')}")


# Main ML processing function
def process_features(features: dict, src_ip: str = "", dst_ip: str = "") -> str:
    """
    Takes a feature dict from packet_analyzer, runs it through the model,
    prints and logs the result, and triggers an alert if an attack is detected.

    Args:
        features : dict of NSL-KDD features (15 captured features)
        src_ip   : source IP address (for geolocation)
        dst_ip   : destination IP address (for logging)

    Returns:
        prediction label as string (e.g. "normal", "DoS", "Probe", etc.)
    """
    # Step 1: Build full feature row, fill missing with 0
    full_row = {feature: 0 for feature in ALL_FEATURES}
    for key, value in features.items():
        if key in full_row:
            full_row[key] = value

    # Step 2: Convert to DataFrame
    df = pd.DataFrame([full_row])

    # Step 3: One-hot encode categorical columns
    df = pd.get_dummies(df)

    # Step 4: Align columns with what the model was trained on
    COLUMNS_PATH = os.path.join(BASE_DIR, "ML-Model", "feature_columns.pkl")
    model_columns = joblib.load(COLUMNS_PATH)
    df = df.reindex(columns=model_columns, fill_value=0)

    # Step 5: Scale features
    df_scaled = scaler.transform(df)

    # Step 6: Predict
    prediction_num   = model.predict(df_scaled)[0]
    prediction_label = le.inverse_transform([prediction_num])[0]

    # Step 7: Print result to terminal (always show)
    _print_result(prediction_label, src_ip, dst_ip, features)

    # Step 8: If attack, trigger full alert (geolocation + log)
    if prediction_label in ATTACK_LABELS:
        trigger_alert(prediction_label, src_ip, dst_ip,
                      features=features, detection_method="ML")

    return prediction_label