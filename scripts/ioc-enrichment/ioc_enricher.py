"""
ioc_enricher.py
---------------
Multi-source IOC enrichment script for the SOCRadar CTI Lab.

Enriches IPs, domains, URLs, and file hashes across:
  - VirusTotal
  - AbuseIPDB
  - Shodan
  - OTX AlienVault

Usage:
    python ioc_enricher.py --input ../../ioc-feeds/sample_iocs.csv --output enriched_iocs.json

Author: Taiwo Oloyede Olawale
"""

import argparse
import csv
import json
import time
import sys
import yaml
import requests
from datetime import datetime
from pathlib import Path


# ── Config ────────────────────────────────────────────────────────────────────

def load_config(config_path: str = "../../configs/enrichment_config.yml") -> dict:
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


# ── IOC Type Detection ─────────────────────────────────────────────────────────

def detect_ioc_type(ioc: str) -> str:
    import re
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$", ioc):
        return "md5"
    if re.match(r"^[a-fA-F0-9]{64}$", ioc):
        return "sha256"
    if ioc.startswith("http://") or ioc.startswith("https://"):
        return "url"
    if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", ioc):
        return "domain"
    return "unknown"


# ── VirusTotal ─────────────────────────────────────────────────────────────────

def enrich_virustotal(ioc: str, ioc_type: str, api_key: str) -> dict:
    """Query VirusTotal for IP, domain, URL, or hash."""
    base = "https://www.virustotal.com/api/v3"
    headers = {"x-apikey": api_key}

    endpoint_map = {
        "ip":      f"{base}/ip_addresses/{ioc}",
        "domain":  f"{base}/domains/{ioc}",
        "md5":     f"{base}/files/{ioc}",
        "sha256":  f"{base}/files/{ioc}",
        "url":     f"{base}/urls/{ioc}",
    }

    url = endpoint_map.get(ioc_type)
    if not url:
        return {"error": "unsupported IOC type for VirusTotal"}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "malicious":   stats.get("malicious", 0),
                "suspicious":  stats.get("suspicious", 0),
                "harmless":    stats.get("harmless", 0),
                "undetected":  stats.get("undetected", 0),
                "reputation":  data.get("reputation", "N/A"),
                "tags":        data.get("tags", []),
            }
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as e:
        return {"error": str(e)}


# ── AbuseIPDB ──────────────────────────────────────────────────────────────────

def enrich_abuseipdb(ip: str, api_key: str) -> dict:
    """Query AbuseIPDB for an IP address."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": True}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            d = resp.json().get("data", {})
            return {
                "abuse_confidence_score": d.get("abuseConfidenceScore", 0),
                "total_reports":          d.get("totalReports", 0),
                "isp":                    d.get("isp", "N/A"),
                "country_code":           d.get("countryCode", "N/A"),
                "usage_type":             d.get("usageType", "N/A"),
                "is_tor":                 d.get("isTor", False),
            }
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as e:
        return {"error": str(e)}


# ── Shodan ─────────────────────────────────────────────────────────────────────

def enrich_shodan(ip: str, api_key: str) -> dict:
    """Query Shodan for open ports and services on an IP."""
    url = f"https://api.shodan.io/shodan/host/{ip}"
    params = {"key": api_key}

    try:
        resp = requests.get(url, params=params, timeout=10)
        if resp.status_code == 200:
            d = resp.json()
            return {
                "open_ports": d.get("ports", []),
                "org":        d.get("org", "N/A"),
                "os":         d.get("os", "N/A"),
                "country":    d.get("country_name", "N/A"),
                "vulns":      list(d.get("vulns", {}).keys()),
                "tags":       d.get("tags", []),
            }
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as e:
        return {"error": str(e)}


# ── OTX AlienVault ─────────────────────────────────────────────────────────────

def enrich_otx(ioc: str, ioc_type: str, api_key: str) -> dict:
    """Query OTX AlienVault for threat pulse associations."""
    base = "https://otx.alienvault.com/api/v1/indicators"
    type_map = {
        "ip":     f"{base}/IPv4/{ioc}/general",
        "domain": f"{base}/domain/{ioc}/general",
        "md5":    f"{base}/file/{ioc}/general",
        "sha256": f"{base}/file/{ioc}/general",
        "url":    f"{base}/url/{ioc}/general",
    }

    url = type_map.get(ioc_type)
    if not url:
        return {"error": "unsupported IOC type for OTX"}

    headers = {"X-OTX-API-KEY": api_key}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            d = resp.json()
            return {
                "pulse_count":   d.get("pulse_info", {}).get("count", 0),
                "threat_actors": [
                    p.get("author", {}).get("username", "")
                    for p in d.get("pulse_info", {}).get("pulses", [])[:5]
                ],
                "malware_families": list({
                    tag
                    for p in d.get("pulse_info", {}).get("pulses", [])
                    for tag in p.get("malware_families", [])
                })[:5],
                "industries": list({
                    ind
                    for p in d.get("pulse_info", {}).get("pulses", [])
                    for ind in p.get("industries", [])
                })[:5],
            }
        return {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as e:
        return {"error": str(e)}


# ── Threat Score Calculator ────────────────────────────────────────────────────

def calculate_threat_score(enriched: dict) -> int:
    """
    Simple scoring model (0–100).
    Higher = more likely malicious.
    """
    score = 0

    vt = enriched.get("virustotal", {})
    score += min(vt.get("malicious", 0) * 5, 40)
    score += min(vt.get("suspicious", 0) * 2, 10)

    abuse = enriched.get("abuseipdb", {})
    score += min(abuse.get("abuse_confidence_score", 0) // 2, 25)
    if abuse.get("is_tor"):
        score += 10

    otx = enriched.get("otx", {})
    score += min(otx.get("pulse_count", 0) * 2, 15)

    return min(score, 100)


def threat_level(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


# ── Main Enrichment Loop ───────────────────────────────────────────────────────

def enrich_ioc(ioc: str, config: dict) -> dict:
    ioc_type = detect_ioc_type(ioc)
    result = {
        "ioc":       ioc,
        "type":      ioc_type,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }

    # VirusTotal — all IOC types
    result["virustotal"] = enrich_virustotal(
        ioc, ioc_type, config["apis"]["virustotal"]
    )
    time.sleep(0.5)  # Respect rate limits

    # AbuseIPDB — IPs only
    if ioc_type == "ip":
        result["abuseipdb"] = enrich_abuseipdb(ioc, config["apis"]["abuseipdb"])
        time.sleep(0.5)
        result["shodan"] = enrich_shodan(ioc, config["apis"]["shodan"])
        time.sleep(0.5)

    # OTX — all types
    result["otx"] = enrich_otx(ioc, ioc_type, config["apis"]["otx"])
    time.sleep(0.5)

    score = calculate_threat_score(result)
    result["threat_score"] = score
    result["threat_level"] = threat_level(score)

    return result


def main():
    parser = argparse.ArgumentParser(description="Multi-source IOC Enrichment Tool")
    parser.add_argument("--input",  required=True, help="CSV file with IOCs (one per line, column: ioc)")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    parser.add_argument("--config", default="../../configs/enrichment_config.yml")
    args = parser.parse_args()

    config = load_config(args.config)

    iocs = []
    with open(args.input, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            iocs.append(row.get("ioc", "").strip())

    iocs = [i for i in iocs if i]
    print(f"[*] Enriching {len(iocs)} IOCs...")

    results = []
    for i, ioc in enumerate(iocs, 1):
        print(f"[{i}/{len(iocs)}] {ioc}", end=" ... ")
        enriched = enrich_ioc(ioc, config)
        results.append(enriched)
        print(f"{enriched['threat_level']} ({enriched['threat_score']})")

    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n[+] Enrichment complete. Results saved to: {args.output}")
    critical = sum(1 for r in results if r["threat_level"] == "CRITICAL")
    high     = sum(1 for r in results if r["threat_level"] == "HIGH")
    print(f"[+] Summary — CRITICAL: {critical} | HIGH: {high} | Total: {len(results)}")


if __name__ == "__main__":
    main()
