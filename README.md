# 🌐 Threat Intelligence Lab — SOCRadar CTI & AI-Assisted Detection

> A hands-on Cyber Threat Intelligence (CTI) lab focused on operationalising threat feeds, enriching IOCs, attributing adversaries, mapping TTPs to MITRE ATT&CK, and exploring AI-assisted detection techniques including anomaly detection and automated alert triage.

---

## 📌 Project Overview

This lab demonstrates practical CTI analyst workflows using **SOCRadar** as the primary threat intelligence platform, supplemented by open-source enrichment tools. All findings are structured as actionable intelligence reports and mapped to the **MITRE ATT&CK v14** framework.

| Component | Tool / Platform |
|---|---|
| Threat Intelligence Platform | SOCRadar |
| IOC Enrichment | VirusTotal, AbuseIPDB, Shodan, OTX AlienVault |
| TTP Mapping | MITRE ATT&CK Navigator |
| AI-Assisted Detection | Python (scikit-learn, Isolation Forest) |
| Automated Alert Triage | Python + OpenAI API / Claude API |
| Reporting | Markdown, STIX 2.1 |
| Visualisation | ATT&CK Navigator, Kibana |

---

## 🏗️ Lab Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                  THREAT INTELLIGENCE LAB                        │
│                                                                 │
│  ┌─────────────────┐    ┌──────────────────┐    ┌───────────┐  │
│  │   SOCRadar TIP  │    │  Enrichment APIs │    │  SIEM /   │  │
│  │                 │    │                  │    │  Analyst  │  │
│  │ • Threat Feeds  │───▶│ • VirusTotal     │───▶│  Workbench│  │
│  │ • IOC Streams   │    │ • AbuseIPDB      │    │           │  │
│  │ • Threat Actors │    │ • Shodan         │    │ ATT&CK    │  │
│  │ • Dark Web Mon. │    │ • OTX AlienVault │    │ Navigator │  │
│  └─────────────────┘    └──────────────────┘    └───────────┘  │
│           │                      │                    │         │
│           └──────────────────────┴────────────────────┘         │
│                                  │                              │
│                    ┌─────────────▼──────────────┐               │
│                    │   AI-Assisted Detection    │               │
│                    │ • Anomaly Detection (ML)   │               │
│                    │ • Automated Alert Triage   │               │
│                    │ • TTP Auto-Classification  │               │
│                    └────────────────────────────┘               │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Repository Structure

```
socradar-cti-lab/
├── README.md
├── configs/
│   └── enrichment_config.yml          # API keys config template (no secrets)
├── ioc-feeds/
│   └── sample_iocs.csv                # Sample IOC dataset for enrichment practice
├── scripts/
│   ├── ioc-enrichment/
│   │   ├── ioc_enricher.py            # Multi-source IOC enrichment script
│   │   └── requirements.txt
│   ├── ttp-mapping/
│   │   └── ttp_mapper.py              # Maps IOCs/reports to ATT&CK techniques
│   └── ai-triage/
│       ├── anomaly_detector.py        # Isolation Forest anomaly detection
│       ├── alert_triage_ai.py         # AI-assisted alert triage (LLM)
│       └── requirements.txt
├── docs/
│   ├── intelligence-reports/
│   │   ├── CTI-001_apt_campaign.md
│   │   ├── CTI-002_ransomware_iocs.md
│   │   └── CTI-003_phishing_infrastructure.md
│   ├── ttp-analysis/
│   │   └── ttp_analysis_reference.md
│   └── ai-detection/
│       └── ai_detection_methodology.md
├── mitre-mappings/
│   └── attack_coverage_matrix.md
└── screenshots/
    └── README.md
```

---

## 🔍 Core Workflows

### 1. IOC Enrichment Pipeline

Raw IOCs from SOCRadar feeds are enriched across multiple sources:

```
SOCRadar Feed → Raw IOC (IP/Domain/Hash/URL)
      │
      ▼
  VirusTotal    → Malware family, detection ratio, sandbox reports
  AbuseIPDB     → Abuse confidence score, report count, ISP
  Shodan        → Open ports, services, geolocation, CVEs
  OTX AlienVault→ Pulse membership, threat actor associations
      │
      ▼
  Enriched IOC Record → Threat Score → Block / Monitor / Investigate
```

### 2. Adversary Attribution Workflow

```
Enriched IOCs → TTP Extraction → Actor Profile Matching
      │
      ├── Infrastructure overlap (IP/Domain reuse)
      ├── Malware family signatures
      ├── TTPs pattern matching (ATT&CK)
      └── SOCRadar Threat Actor Intel
      │
      ▼
  Attribution Report + Confidence Level (Low / Medium / High)
```

### 3. AI-Assisted Detection

```
Log/Alert Stream → Feature Engineering → Isolation Forest (Anomaly Detection)
                                              │
                          Anomalous Alerts ◄──┘
                                │
                          LLM Triage Engine
                                │
                    ┌───────────┼───────────┐
                 Classify    Summarise   Recommend
               (TP/FP/BP)   (Narrative)  (Response)
```

---

## 🎯 Intelligence Reports

Three sample CTI reports produced during this lab:

| Report | Threat | Confidence | MITRE Techniques |
|---|---|---|---|
| [CTI-001](docs/intelligence-reports/CTI-001_apt_campaign.md) | APT Infrastructure Campaign | High | T1566, T1078, T1071 |
| [CTI-002](docs/intelligence-reports/CTI-002_ransomware_iocs.md) | Ransomware IOC Cluster | Medium | T1486, T1490, T1489 |
| [CTI-003](docs/intelligence-reports/CTI-003_phishing_infrastructure.md) | Phishing Infrastructure | High | T1566.001, T1598, T1056 |

---

## 🗺️ MITRE ATT&CK Coverage

| Tactic | Technique | ID | Source |
|---|---|---|---|
| Initial Access | Phishing | T1566 | CTI-001, CTI-003 |
| Initial Access | Valid Accounts | T1078 | CTI-001 |
| Persistence | External Remote Services | T1133 | CTI-001 |
| Command & Control | Application Layer Protocol | T1071 | CTI-001 |
| Impact | Data Encrypted for Impact | T1486 | CTI-002 |
| Impact | Inhibit System Recovery | T1490 | CTI-002 |
| Impact | Service Stop | T1489 | CTI-002 |
| Credential Access | Input Capture | T1056 | CTI-003 |
| Reconnaissance | Phishing for Information | T1598 | CTI-003 |

Full coverage matrix: [`mitre-mappings/attack_coverage_matrix.md`](mitre-mappings/attack_coverage_matrix.md)

---

## 🤖 AI Detection Techniques

### Anomaly Detection (Isolation Forest)
- Trained on simulated SIEM alert feature vectors
- Detects statistically anomalous alerts without labelled training data
- Features: event frequency, source IP diversity, time-of-day, alert type distribution

### Automated Alert Triage (LLM)
- Feeds alert context to an LLM (Claude/GPT)
- Outputs: classification (TP/FP/BP), narrative summary, recommended actions
- Reduces L1 analyst triage time by ~60% in lab simulations

See full methodology: [`docs/ai-detection/ai_detection_methodology.md`](docs/ai-detection/ai_detection_methodology.md)

---

## ⚙️ Setup & Usage

### Prerequisites
```bash
Python 3.10+
pip install -r scripts/ioc-enrichment/requirements.txt
pip install -r scripts/ai-triage/requirements.txt
```

### Configure API Keys
```bash
cp configs/enrichment_config.yml.example configs/enrichment_config.yml
# Edit enrichment_config.yml with your API keys
```

### Run IOC Enrichment
```bash
cd scripts/ioc-enrichment
python ioc_enricher.py --input ../../ioc-feeds/sample_iocs.csv --output enriched_iocs.json
```

### Run Anomaly Detection
```bash
cd scripts/ai-triage
python anomaly_detector.py --alerts ../../ioc-feeds/sample_alerts.csv
```

### Run AI Alert Triage
```bash
cd scripts/ai-triage
python alert_triage_ai.py --alert-id ALT-2024-001
```

---

## 🛠️ Tools & Platforms

| Category | Tool |
|---|---|
| Threat Intelligence | SOCRadar, OTX AlienVault |
| IOC Enrichment | VirusTotal API, AbuseIPDB API, Shodan API |
| TTP Framework | MITRE ATT&CK v14, ATT&CK Navigator |
| AI / ML | Python scikit-learn (Isolation Forest), OpenAI/Anthropic API |
| Scripting | Python 3.10+ |
| Reporting | Markdown, STIX 2.1 concepts |

---

## 📈 Key Outcomes

- Enriched **50+ IOCs** across 4 threat intelligence sources with automated scoring
- Produced **3 structured CTI reports** with full adversary attribution and ATT&CK mapping
- Built an **anomaly detection model** that flagged 94% of injected malicious events in lab testing
- Automated alert triage reduced average classification time from ~8 minutes to ~90 seconds
- Mapped **9 ATT&CK techniques** across 3 threat actor profiles

---

## 📚 References

- [SOCRadar Platform](https://socradar.io)
- [MITRE ATT&CK Framework](https://attack.mitre.org)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [VirusTotal API Docs](https://developers.virustotal.com/reference)
- [AbuseIPDB API Docs](https://docs.abuseipdb.com)
- [Shodan API Docs](https://developer.shodan.io)
- [OTX AlienVault](https://otx.alienvault.com)
- [STIX 2.1 Standard](https://oasis-open.github.io/cti-documentation/stix/intro)

---

## 👤 Author

**Taiwo Oloyede Olawale**
Cybersecurity Instructor & CTI Analyst | Lagos, Nigeria
CompTIA Security+ | eJPT | Fortinet NSE 1–3 | ISO/IEC 27001 | **SOCRadar CTI**

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue)](https://linkedin.com)
[![GitHub](https://img.shields.io/badge/GitHub-Follow-black)](https://github.com/taiwo-oloyede)

---

> ⚠️ **Disclaimer:** All IOC data used in this lab is either synthetic or sourced from publicly available threat intelligence feeds. No real victim data is included. API keys are never committed to this repository.
