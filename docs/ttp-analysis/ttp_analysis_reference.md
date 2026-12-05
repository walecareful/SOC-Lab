# TTP Analysis Reference
## SOCRadar CTI Lab — Adversary TTP Breakdown

---

## What is TTP Analysis?

**Tactics, Techniques, and Procedures (TTPs)** describe the *behaviour* of a threat actor — how they operate, not just the tools they use. Unlike IOCs (IPs, hashes, domains) which change frequently, TTPs are stable over time and provide high-fidelity intelligence for detection and hunting.

```
Pyramid of Pain (David Bianco):

         /\         ← TTPs (hardest for attacker to change)
        /  \
       / ATT\
      / &CK  \
     /────────\     ← Tools
    / Artifacts \
   /────────────\   ← Network/Host Artefacts
  /     IOCs     \  ← Domains, IPs, Hashes (easiest to change)
 /────────────────\
```

---

## TTP Extraction Methodology

### From SOCRadar Feeds

SOCRadar's threat actor profiles include MITRE ATT&CK technique tags directly. Workflow:

1. Open a SOCRadar Threat Actor profile
2. Navigate to "TTPs" tab → view mapped techniques
3. Export and cross-reference with your environment's detection coverage
4. Identify gaps → create or tune detection rules

### From IOC Enrichment

After enriching an IOC via `ioc_enricher.py`:

1. Review OTX pulse malware families (e.g., "Cobalt Strike", "LockBit")
2. Map malware family to known TTPs using `ttp_mapper.py`
3. Cross-reference VirusTotal sandbox reports for behaviour indicators
4. Check Shodan for characteristic open ports (e.g., 50050 = Cobalt Strike)

### From Incident Reports

When writing CTI reports:

1. Describe each stage of the kill chain
2. For each stage, identify the specific technique used
3. Map to the most specific ATT&CK sub-technique available
4. Note confidence level (High / Medium / Low) and evidence

---

## Adversary Attribution Framework

### Confidence Levels

| Level | Criteria |
|---|---|
| **High** | Multiple independent corroborating sources; unique TTPs or infrastructure reuse confirmed |
| **Medium** | Some corroborating evidence; overlapping IOCs or TTPs with known actor |
| **Low** | Single source; circumstantial similarity only |

### Attribution Indicators

| Indicator | Weight | Notes |
|---|---|---|
| Infrastructure reuse (IP/domain) | High | Same hosting ASN, SSL cert reuse |
| Malware code overlap | High | Shared unique code segments |
| TTP cluster match | High | Same technique + tool + timing combination |
| Victimology overlap | Medium | Same sector, region, or target type |
| Geolocation of infrastructure | Low | Easily spoofed via VPN/VPS |

### Avoiding Attribution Bias

- Never attribute solely on geolocation of infrastructure
- Consider false-flag operations — sophisticated actors mimic others
- Distinguish between "consistent with" and "confirmed as"
- Document all evidence and confidence levels in the report

---

## SOCRadar CTI Workflows Practised

### Workflow 1: IOC Investigation
1. Receive IOC alert from SOCRadar feed
2. Enrich via `ioc_enricher.py` (VT, AbuseIPDB, Shodan, OTX)
3. Calculate threat score → determine priority
4. Map to ATT&CK via `ttp_mapper.py`
5. Write summary in CTI report format

### Workflow 2: Threat Actor Profiling
1. Open SOCRadar Threat Actor module
2. Review associated campaigns, malware, and infrastructure
3. Extract TTPs from ATT&CK tab
4. Cross-reference with your existing detection coverage
5. Produce gap analysis → create new detection rules

### Workflow 3: Campaign Tracking
1. Monitor SOCRadar for new campaign alerts in relevant sectors
2. Extract and enrich associated IOCs
3. Build timeline of campaign activity
4. Assess relevance to your organisation's risk profile
5. Produce actionable intelligence report (CTI-XXX format)
