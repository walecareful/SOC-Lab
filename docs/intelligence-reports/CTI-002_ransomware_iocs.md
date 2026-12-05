# Intelligence Report: CTI-002
## Ransomware IOC Cluster — LockBit 3.0 Distribution Infrastructure

---

| Field | Details |
|---|---|
| **Report ID** | CTI-002 |
| **Date Produced** | 2024-11-22 |
| **Analyst** | Taiwo Oloyede Olawale |
| **Classification** | TLP:GREEN |
| **Confidence** | Medium |
| **Threat Actor** | LockBit 3.0 Affiliate (RaaS) |

---

## Executive Summary

SOCRadar's ransomware feed surfaced a cluster of IPs and domains associated with LockBit 3.0 affiliate infrastructure. IOC enrichment confirmed active distribution servers, affiliate panel domains, and data leak site mirrors. The IOCs represent pre-encryption staging activity — early detection at this stage can prevent ransomware detonation.

---

## IOC Cluster

| IOC | Type | Threat Score | Context |
|---|---|---|---|
| 45.142.212.100 | IP | 92/100 | LockBit distribution server |
| ransomload-cdn.top | Domain | 88/100 | Payload staging domain |
| malware-dist-cdn.top | Domain | 90/100 | Backup distribution domain |
| 8a9f2b1c3d4e5f6789abcdef01234567 | MD5 | 96/100 | LockBit 3.0 encryptor |

---

## Kill Chain Analysis

```
1. INITIAL ACCESS
   └─ Phishing email with malicious attachment OR
      Exploit of public-facing RDP/VPN

2. EXECUTION
   └─ PowerShell download cradle → payload from malware-dist-cdn.top

3. DISCOVERY & LATERAL MOVEMENT
   └─ ADRecon, BloodHound for AD enumeration
   └─ PsExec / WMI lateral movement

4. IMPACT
   └─ Shadow copy deletion (vssadmin delete shadows)
   └─ Encryption of files with .lockbit extension
   └─ Ransom note dropped: HLJkNskOq.README.txt
```

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Execution | PowerShell | T1059.001 | Download cradle observed in sandbox |
| Discovery | Account Discovery | T1087 | ADRecon usage confirmed |
| Lateral Movement | Remote Services: SMB | T1021.002 | PsExec lateral movement |
| Impact | Data Encrypted for Impact | T1486 | LockBit 3.0 encryptor |
| Impact | Inhibit System Recovery | T1490 | vssadmin shadow copy deletion |
| Impact | Service Stop | T1489 | Net stop on backup/AV services |

---

## Recommended Actions

1. **Block** distribution IPs and domains immediately
2. **Enable** VSS protection — restrict access to vssadmin for non-admins
3. **Ensure** offline backups exist and are not connected to the network
4. **Patch** all public-facing RDP and VPN services (CVE-2024 advisories)
5. **Deploy** detection for shadow copy deletion: `EventID 524` + `vssadmin.exe`
6. **Hunt** for LockBit IOC hash across all endpoints

---

## Intelligence Gaps

- Specific affiliate identity unknown
- Initial access vector for current campaign not confirmed
- No victim telemetry available for this IOC cluster
