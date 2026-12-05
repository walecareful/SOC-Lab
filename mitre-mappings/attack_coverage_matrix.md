# MITRE ATT&CK Coverage Matrix
## SOCRadar CTI Lab — Technique Coverage

> Framework Version: ATT&CK v14 | Last Updated: November 2024

---

## Coverage Summary

| Tactic | Techniques Identified | Source Reports |
|---|---|---|
| Reconnaissance | 1 | CTI-003 |
| Initial Access | 3 | CTI-001, CTI-003 |
| Execution | 2 | CTI-002 |
| Persistence | 1 | CTI-001 |
| Defense Evasion | 1 | CTI-001 |
| Credential Access | 2 | CTI-001, CTI-003 |
| Lateral Movement | 1 | CTI-002 |
| Command & Control | 1 | CTI-001 |
| Exfiltration | 1 | CTI-003 |
| Impact | 4 | CTI-002, CTI-003 |

**Total unique techniques mapped: 17**

---

## Full Technique Listing

### Reconnaissance
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Phishing for Information | T1598 | CTI-003 | High |

### Initial Access
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | CTI-001, CTI-003 | High |
| Valid Accounts | T1078 | CTI-001 | Medium |
| External Remote Services | T1133 | CTI-001 | Medium |

### Execution
| Technique | ID | Source | Confidence |
|---|---|---|---|
| PowerShell | T1059.001 | CTI-002 | High |
| Windows Management Instrumentation | T1047 | CTI-002 | Low |

### Persistence
| Technique | ID | Source | Confidence |
|---|---|---|---|
| External Remote Services | T1133 | CTI-001 | Medium |

### Defense Evasion
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Masquerading | T1036 | CTI-001 | High |

### Credential Access
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Input Capture: Keylogging | T1056.001 | CTI-003 | High |
| OS Credential Dumping | T1003 | CTI-002 | Medium |

### Lateral Movement
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Remote Services: SMB/Windows Admin Shares | T1021.002 | CTI-002 | Medium |

### Command & Control
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Application Layer Protocol: Web Protocols | T1071.001 | CTI-001 | High |

### Exfiltration
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Exfiltration Over Web Service | T1567 | CTI-003 | High |

### Impact
| Technique | ID | Source | Confidence |
|---|---|---|---|
| Data Encrypted for Impact | T1486 | CTI-002 | High |
| Inhibit System Recovery | T1490 | CTI-002 | High |
| Service Stop | T1489 | CTI-002 | High |
| Financial Theft | T1657 | CTI-003 | High |

---

## Threat Actor Profiles Observed

| Actor | Type | Campaigns | Key TTPs |
|---|---|---|---|
| Unattributed APT | Nation-State (suspected) | CTI-001 | T1566, T1071, T1036, T1078 |
| LockBit 3.0 Affiliate | RaaS / Financially Motivated | CTI-002 | T1486, T1490, T1489, T1059 |
| Financially Motivated TA | Cybercrime | CTI-003 | T1598, T1056, T1567, T1657 |

---

## ATT&CK Navigator

To visualise this coverage:
1. Go to [https://mitre-attack.github.io/attack-navigator/](https://mitre-attack.github.io/attack-navigator/)
2. Create new layer → Enterprise ATT&CK v14
3. Manually colour techniques or import `navigator_layer.json` (to be added)

**Colour coding used:**
- 🔴 Red — High confidence, actively observed
- 🟡 Yellow — Medium confidence
- 🟢 Green — Low confidence / inferred
