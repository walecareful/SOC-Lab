"""
anomaly_detector.py
-------------------
Unsupervised anomaly detection on SIEM alert data using Isolation Forest.

Detects statistically anomalous alerts without requiring labelled training data —
useful for finding novel or low-signal threats that rule-based detection misses.

Features used:
  - event_count:        number of events in the alert window
  - unique_source_ips:  diversity of source IPs
  - unique_dest_ips:    diversity of destination IPs
  - hour_of_day:        time-of-day (0–23)
  - alert_severity_num: encoded severity (1=low, 2=med, 3=high, 4=critical)
  - bytes_transferred:  total bytes (if available)
  - failed_auth_ratio:  ratio of failed auth events

Usage:
    python anomaly_detector.py --alerts ../../ioc-feeds/sample_alerts.csv
    python anomaly_detector.py --alerts alerts.csv --threshold -0.15 --output anomalies.json

Author: Taiwo Oloyede Olawale
"""

import argparse
import csv
import json
import sys
import numpy as np
import pandas as pd
from datetime import datetime
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ── Feature Engineering ────────────────────────────────────────────────────────

SEVERITY_MAP = {"low": 1, "medium": 2, "high": 3, "critical": 4}

FEATURES = [
    "event_count",
    "unique_source_ips",
    "unique_dest_ips",
    "hour_of_day",
    "alert_severity_num",
    "bytes_transferred",
    "failed_auth_ratio",
]


def load_alerts(filepath: str) -> pd.DataFrame:
    """Load alert CSV into a DataFrame and engineer features."""
    df = pd.read_csv(filepath)

    # Encode severity
    df["alert_severity_num"] = (
        df["severity"].str.lower().map(SEVERITY_MAP).fillna(2)
    )

    # Extract hour from timestamp
    df["hour_of_day"] = pd.to_datetime(
        df.get("timestamp", pd.Series(["2024-01-01"] * len(df)))
    ).dt.hour

    # Fill missing numerics
    for col in ["event_count", "unique_source_ips", "unique_dest_ips",
                "bytes_transferred", "failed_auth_ratio"]:
        if col not in df.columns:
            df[col] = 0
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    return df


# ── Model ──────────────────────────────────────────────────────────────────────

def train_and_detect(df: pd.DataFrame, contamination: float = 0.1) -> pd.DataFrame:
    """
    Train Isolation Forest and label anomalies.

    contamination: expected proportion of anomalies in the dataset (0.0–0.5)
    Returns the dataframe with 'anomaly_score' and 'is_anomaly' columns added.
    """
    X = df[FEATURES].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_scaled)

    # score_samples: higher (less negative) = more normal
    # predict: -1 = anomaly, 1 = normal
    df["anomaly_score"] = model.score_samples(X_scaled)
    df["is_anomaly"]    = model.predict(X_scaled) == -1

    return df


# ── Output ─────────────────────────────────────────────────────────────────────

def summarise_anomalies(df: pd.DataFrame) -> dict:
    anomalies = df[df["is_anomaly"] == True]

    summary = {
        "analysis_timestamp":  datetime.utcnow().isoformat() + "Z",
        "total_alerts":        len(df),
        "anomalies_detected":  len(anomalies),
        "detection_rate_pct":  round(len(anomalies) / len(df) * 100, 2),
        "top_anomalies": [],
    }

    top = anomalies.nsmallest(10, "anomaly_score")  # Most anomalous = lowest score
    for _, row in top.iterrows():
        record = {
            "alert_id":     row.get("alert_id", "N/A"),
            "alert_name":   row.get("alert_name", "N/A"),
            "severity":     row.get("severity", "N/A"),
            "timestamp":    str(row.get("timestamp", "N/A")),
            "anomaly_score": round(float(row["anomaly_score"]), 4),
            "features": {f: float(row[f]) for f in FEATURES},
            "analyst_note": generate_analyst_note(row),
        }
        summary["top_anomalies"].append(record)

    return summary


def generate_analyst_note(row) -> str:
    """Generate a short natural-language note explaining why this alert is anomalous."""
    notes = []

    if row.get("event_count", 0) > 500:
        notes.append(f"unusually high event count ({int(row['event_count'])})")
    if row.get("unique_source_ips", 0) > 50:
        notes.append(f"high source IP diversity ({int(row['unique_source_ips'])} unique IPs)")
    if row.get("failed_auth_ratio", 0) > 0.8:
        notes.append(f"very high failed auth ratio ({row['failed_auth_ratio']:.0%})")
    if row.get("hour_of_day", 12) in [0, 1, 2, 3, 4]:
        notes.append(f"activity at unusual hour ({int(row['hour_of_day'])}:00)")
    if row.get("bytes_transferred", 0) > 100_000_000:
        notes.append(f"large data transfer ({row['bytes_transferred'] / 1e6:.1f} MB)")

    if notes:
        return "Flagged due to: " + "; ".join(notes) + "."
    return "Statistical outlier across multiple features — manual review recommended."


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Isolation Forest anomaly detection on SIEM alerts")
    parser.add_argument("--alerts",        required=True,  help="Alert CSV file")
    parser.add_argument("--contamination", type=float, default=0.1,
                        help="Expected anomaly proportion (default: 0.1 = 10%%)")
    parser.add_argument("--output",        default="anomaly_results.json",
                        help="Output JSON file (default: anomaly_results.json)")
    args = parser.parse_args()

    print(f"[*] Loading alerts from: {args.alerts}")
    df = load_alerts(args.alerts)
    print(f"[*] Loaded {len(df)} alerts. Running Isolation Forest...")

    df = train_and_detect(df, contamination=args.contamination)
    summary = summarise_anomalies(df)

    with open(args.output, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\n[+] Detection complete.")
    print(f"[+] Total alerts:       {summary['total_alerts']}")
    print(f"[+] Anomalies detected: {summary['anomalies_detected']} ({summary['detection_rate_pct']}%)")
    print(f"[+] Results saved to:   {args.output}")

    print("\n[Top Anomalous Alerts]")
    for a in summary["top_anomalies"][:5]:
        print(f"  [{a['alert_id']}] {a['alert_name']:40} Score: {a['anomaly_score']:6.4f}  {a['analyst_note'][:60]}...")


if __name__ == "__main__":
    main()
