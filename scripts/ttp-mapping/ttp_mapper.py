"""
ttp_mapper.py
-------------
Maps enriched IOC data and threat intelligence text to MITRE ATT&CK techniques.

Approach:
  1. Keyword-based matching against ATT&CK technique descriptions
  2. Reads enriched IOC JSON produced by ioc_enricher.py
  3. Outputs a structured TTP report with confidence scores

Usage:
    python ttp_mapper.py --input ../../ioc-feeds/enriched_iocs.json --output ttp_report.json

Author: Taiwo Oloyede Olawale
"""

import json
import argparse
from datetime import datetime

# ── ATT&CK Keyword Map ─────────────────────────────────────────────────────────
# Simplified mapping: keywords in threat data → ATT&CK technique
# In production, use the full MITRE ATT&CK STIX bundle via mitreattack-python

ATTACK_KEYWORD_MAP = {
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "keywords": ["phishing", "spearphish", "malicious attachment", "macro", "lure document"],
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "keywords": ["valid account", "credential stuffing", "brute force", "stolen credentials", "account takeover"],
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command & Control",
        "keywords": ["c2", "command and control", "http beacon", "https beacon", "cobalt strike", "meterpreter"],
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": ["ransomware", "encrypt", "ransom", "lockbit", "blackcat", "conti", "ryuk"],
    },
    "T1490": {
        "name": "Inhibit System Recovery",
        "tactic": "Impact",
        "keywords": ["shadow copy", "vssadmin", "bcdedit", "wbadmin", "backup deletion"],
    },
    "T1489": {
        "name": "Service Stop",
        "tactic": "Impact",
        "keywords": ["service stop", "net stop", "taskkill", "disable service", "kill process"],
    },
    "T1056.001": {
        "name": "Input Capture: Keylogging",
        "tactic": "Credential Access",
        "keywords": ["keylogger", "keystroke", "input capture", "credential harvest"],
    },
    "T1598": {
        "name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "keywords": ["credential phishing", "fake login", "phishing page", "harvest credentials", "evilginx"],
    },
    "T1133": {
        "name": "External Remote Services",
        "tactic": "Persistence",
        "keywords": ["vpn", "rdp", "external remote", "citrix", "remote access", "teamviewer"],
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "keywords": ["mimikatz", "lsass", "credential dump", "sekurlsa", "procdump"],
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "keywords": ["powershell", "encoded command", "iex", "invoke-expression", "download cradle"],
    },
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "keywords": ["scheduled task", "schtasks", "task scheduler", "cron", "persistence"],
    },
    "T1055": {
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "keywords": ["process injection", "dll injection", "hollowing", "shellcode injection", "reflective"],
    },
}


# ── Matching Logic ─────────────────────────────────────────────────────────────

def extract_text_from_ioc(enriched_ioc: dict) -> str:
    """Flatten enriched IOC into a single text blob for keyword matching."""
    parts = []

    # OTX malware families and pulse info
    otx = enriched_ioc.get("otx", {})
    parts.extend(otx.get("malware_families", []))
    parts.extend(otx.get("threat_actors", []))

    # VT tags
    vt = enriched_ioc.get("virustotal", {})
    parts.extend(vt.get("tags", []))

    # Shodan tags
    shodan = enriched_ioc.get("shodan", {})
    parts.extend(shodan.get("tags", []))

    return " ".join(str(p).lower() for p in parts)


def map_to_attack(text: str, ioc: str = "") -> list:
    """Return matched ATT&CK techniques with confidence."""
    matches = []
    text_lower = text.lower()

    for technique_id, data in ATTACK_KEYWORD_MAP.items():
        matched_keywords = [kw for kw in data["keywords"] if kw in text_lower]
        if matched_keywords:
            confidence = min(len(matched_keywords) * 25, 100)
            matches.append({
                "technique_id":   technique_id,
                "technique_name": data["name"],
                "tactic":         data["tactic"],
                "matched_on":     matched_keywords,
                "confidence":     confidence,
                "url":            f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
            })

    return sorted(matches, key=lambda x: x["confidence"], reverse=True)


# ── Report Generation ──────────────────────────────────────────────────────────

def generate_ttp_report(enriched_iocs: list) -> dict:
    all_techniques = {}
    ioc_ttp_map = []

    for ioc_data in enriched_iocs:
        ioc = ioc_data.get("ioc", "")
        text = extract_text_from_ioc(ioc_data)
        matches = map_to_attack(text, ioc)

        ioc_ttp_map.append({
            "ioc":        ioc,
            "type":       ioc_data.get("type"),
            "threat_score": ioc_data.get("threat_score", 0),
            "techniques": matches,
        })

        for match in matches:
            tid = match["technique_id"]
            if tid not in all_techniques:
                all_techniques[tid] = {**match, "seen_in_iocs": []}
            all_techniques[tid]["seen_in_iocs"].append(ioc)

    return {
        "report_generated": datetime.utcnow().isoformat() + "Z",
        "total_iocs":       len(enriched_iocs),
        "unique_techniques": len(all_techniques),
        "technique_summary": list(all_techniques.values()),
        "ioc_ttp_mapping":  ioc_ttp_map,
    }


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Map enriched IOCs to MITRE ATT&CK techniques")
    parser.add_argument("--input",  required=True, help="Enriched IOC JSON (from ioc_enricher.py)")
    parser.add_argument("--output", required=True, help="Output TTP report JSON path")
    args = parser.parse_args()

    with open(args.input) as f:
        enriched_iocs = json.load(f)

    print(f"[*] Mapping {len(enriched_iocs)} enriched IOCs to ATT&CK techniques...")
    report = generate_ttp_report(enriched_iocs)

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)

    print(f"[+] TTP mapping complete.")
    print(f"[+] Unique ATT&CK techniques identified: {report['unique_techniques']}")
    print(f"[+] Report saved to: {args.output}")

    print("\n[Technique Summary]")
    for t in report["technique_summary"]:
        print(f"  {t['technique_id']:12} {t['technique_name']:50} Confidence: {t['confidence']}%")


if __name__ == "__main__":
    main()
