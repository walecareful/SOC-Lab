"""
alert_triage_ai.py
------------------
AI-assisted alert triage using an LLM (Anthropic Claude or OpenAI GPT).

Given a SIEM alert record, the LLM:
  1. Classifies it: True Positive / False Positive / Benign Positive
  2. Produces a concise narrative summary
  3. Recommends immediate analyst actions
  4. Maps to likely MITRE ATT&CK technique(s)

Usage:
    # Triage a single alert by ID
    python alert_triage_ai.py --alert-file alerts.json --alert-id ALT-2024-001

    # Triage all alerts in a file
    python alert_triage_ai.py --alert-file alerts.json --triage-all --output triage_results.json

Author: Taiwo Oloyede Olawale
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime
import requests


# ── Config ─────────────────────────────────────────────────────────────────────

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY    = os.environ.get("OPENAI_API_KEY", "")

# Set to "anthropic" or "openai"
LLM_PROVIDER = os.environ.get("LLM_PROVIDER", "anthropic")

SYSTEM_PROMPT = """You are a senior SOC analyst with expertise in threat detection, \
incident response, and MITRE ATT&CK framework mapping. \
You receive structured SIEM alert data and must produce a concise, \
actionable triage assessment. Always respond in valid JSON only — no preamble, \
no markdown, no explanation outside the JSON structure."""

TRIAGE_PROMPT_TEMPLATE = """Triage the following SIEM alert and respond with a JSON object \
containing exactly these fields:

{{
  "classification":    "True Positive" | "False Positive" | "Benign Positive",
  "confidence":        "Low" | "Medium" | "High",
  "severity_rating":   "Low" | "Medium" | "High" | "Critical",
  "summary":           "2-3 sentence narrative explaining what happened and why it was flagged",
  "mitre_techniques":  ["T1XXX", ...],
  "recommended_actions": ["action 1", "action 2", ...],
  "escalate":          true | false,
  "analyst_notes":     "any caveats, context, or uncertainty"
}}

Alert Data:
{alert_json}
"""


# ── LLM Calls ──────────────────────────────────────────────────────────────────

def call_anthropic(alert_data: dict) -> dict:
    prompt = TRIAGE_PROMPT_TEMPLATE.format(
        alert_json=json.dumps(alert_data, indent=2)
    )
    payload = {
        "model":      "claude-sonnet-4-20250514",
        "max_tokens": 1000,
        "system":     SYSTEM_PROMPT,
        "messages":   [{"role": "user", "content": prompt}],
    }
    headers = {
        "x-api-key":         ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
        "content-type":      "application/json",
    }
    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers=headers,
        json=payload,
        timeout=30,
    )
    resp.raise_for_status()
    text = resp.json()["content"][0]["text"]
    return json.loads(text)


def call_openai(alert_data: dict) -> dict:
    prompt = TRIAGE_PROMPT_TEMPLATE.format(
        alert_json=json.dumps(alert_data, indent=2)
    )
    payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "system",  "content": SYSTEM_PROMPT},
            {"role": "user",    "content": prompt},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 1000,
    }
    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type":  "application/json",
    }
    resp = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers=headers,
        json=payload,
        timeout=30,
    )
    resp.raise_for_status()
    text = resp.json()["choices"][0]["message"]["content"]
    return json.loads(text)


def triage_alert(alert_data: dict) -> dict:
    """Route to the configured LLM provider."""
    if LLM_PROVIDER == "anthropic":
        if not ANTHROPIC_API_KEY:
            raise ValueError("ANTHROPIC_API_KEY environment variable not set.")
        result = call_anthropic(alert_data)
    elif LLM_PROVIDER == "openai":
        if not OPENAI_API_KEY:
            raise ValueError("OPENAI_API_KEY environment variable not set.")
        result = call_openai(alert_data)
    else:
        raise ValueError(f"Unknown LLM_PROVIDER: {LLM_PROVIDER}")

    result["alert_id"]         = alert_data.get("alert_id", "N/A")
    result["triage_timestamp"] = datetime.utcnow().isoformat() + "Z"
    result["llm_provider"]     = LLM_PROVIDER
    return result


# ── Load Alerts ────────────────────────────────────────────────────────────────

def load_alerts(filepath: str) -> list:
    with open(filepath) as f:
        data = json.load(f)
    return data if isinstance(data, list) else [data]


# ── Pretty Print ───────────────────────────────────────────────────────────────

def print_triage_result(result: dict):
    cls    = result.get("classification", "N/A")
    conf   = result.get("confidence", "N/A")
    sev    = result.get("severity_rating", "N/A")
    esc    = "YES ⚠️" if result.get("escalate") else "No"
    ttp    = ", ".join(result.get("mitre_techniques", []))

    print(f"\n{'='*60}")
    print(f"  Alert ID:       {result.get('alert_id')}")
    print(f"  Classification: {cls}")
    print(f"  Confidence:     {conf}")
    print(f"  Severity:       {sev}")
    print(f"  Escalate:       {esc}")
    print(f"  MITRE TTPs:     {ttp or 'N/A'}")
    print(f"\n  Summary:")
    print(f"    {result.get('summary', '')}")
    print(f"\n  Recommended Actions:")
    for action in result.get("recommended_actions", []):
        print(f"    • {action}")
    print(f"\n  Analyst Notes:")
    print(f"    {result.get('analyst_notes', '')}")
    print(f"{'='*60}")


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="AI-Assisted SIEM Alert Triage")
    parser.add_argument("--alert-file",  required=True, help="JSON file containing alert(s)")
    parser.add_argument("--alert-id",    help="Triage a single alert by ID")
    parser.add_argument("--triage-all",  action="store_true", help="Triage all alerts in the file")
    parser.add_argument("--output",      default="triage_results.json")
    args = parser.parse_args()

    alerts = load_alerts(args.alert_file)

    if args.alert_id:
        alerts = [a for a in alerts if a.get("alert_id") == args.alert_id]
        if not alerts:
            print(f"[!] Alert ID '{args.alert_id}' not found.")
            sys.exit(1)

    if not args.triage_all and not args.alert_id:
        print("[!] Specify --alert-id or --triage-all")
        sys.exit(1)

    results = []
    print(f"[*] Triaging {len(alerts)} alert(s) with {LLM_PROVIDER.upper()}...")

    for i, alert in enumerate(alerts, 1):
        aid = alert.get("alert_id", f"alert-{i}")
        print(f"[{i}/{len(alerts)}] {aid}", end=" ... ", flush=True)
        try:
            result = triage_alert(alert)
            results.append(result)
            print(f"{result['classification']} ({result['confidence']})")
            if args.alert_id:
                print_triage_result(result)
        except Exception as e:
            print(f"ERROR: {e}")
            results.append({"alert_id": aid, "error": str(e)})
        time.sleep(0.5)

    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n[+] Triage complete. Results saved to: {args.output}")
    tp = sum(1 for r in results if r.get("classification") == "True Positive")
    fp = sum(1 for r in results if r.get("classification") == "False Positive")
    esc = sum(1 for r in results if r.get("escalate"))
    print(f"[+] True Positive: {tp} | False Positive: {fp} | Escalate: {esc}")


if __name__ == "__main__":
    main()
