# Intelligence Report: CTI-003
## Phishing Infrastructure — Credential Harvesting Campaign

---

| Field | Details |
|---|---|
| **Report ID** | CTI-003 |
| **Date Produced** | 2024-11-25 |
| **Analyst** | Taiwo Oloyede Olawale |
| **Classification** | TLP:GREEN |
| **Confidence** | High |
| **Threat Actor** | Financially Motivated — Suspected Nigerian Cybercrime Group |

---

## Executive Summary

SOCRadar's brand protection and phishing feeds identified a cluster of domains and IPs hosting credential-harvesting pages impersonating Nigerian banking and government portals. IOC enrichment via VirusTotal confirmed active phishing kit deployment. The campaign appears to target Nigerian retail banking customers and government employees for credential theft and subsequent financial fraud.

---

## IOC Cluster

| IOC | Type | Threat Score | Target Impersonated |
|---|---|---|---|
| secure-login-gtbank.xyz | Domain | 93/100 | GTBank Nigeria |
| gov-portal-verify.net | Domain | 89/100 | Nigerian Gov Portal |
| 91.109.190.10 | IP | 82/100 | Shared phishing host |
| http://badactor.xyz/payload.exe | URL | 97/100 | Post-credential malware dropper |

---

## Phishing Kit Analysis

- EvilGinx2 reverse proxy deployed to bypass MFA on banking portals
- Pages hosted on bulletproof hosting provider (AS9009 — M247 Ltd)
- SSL certificates issued by Let's Encrypt — domains aged 3–7 days
- Redirect chains: victim → phishing domain → legitimate bank site
- Harvested credentials exfiltrated via Telegram Bot API

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Reconnaissance | Phishing for Information | T1598 | Credential harvesting pages |
| Initial Access | Phishing: Spearphishing Link | T1566.001 | SMS/email lure with phishing URL |
| Credential Access | Input Capture | T1056 | EvilGinx2 session token capture |
| Exfiltration | Exfiltration Over Web Service | T1567 | Telegram Bot API exfil |
| Impact | Financial Theft | T1657 | Bank credential monetisation |

---

## Recommended Actions

1. **Block** all phishing domains and hosting IP at DNS and perimeter
2. **Report** domains to registrar and Let's Encrypt for certificate revocation
3. **Notify** affected organisations (GTBank, government entities)
4. **Alert** users via security awareness communication — warn of SMS phishing
5. **Monitor** for credential use from unusual geolocations or devices
6. **Search** email gateways for URLs containing these domains in last 30 days

---

## Intelligence Gaps

- Full scope of victim credentials harvested is unknown
- Telegram exfil channel not yet identified or reported
- No law enforcement referral made at time of report
