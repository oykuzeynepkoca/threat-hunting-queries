# 🔍 Threat Hunting Queries

A practical reference for threat hunters.

Covers critical Windows Event IDs, Splunk SPL queries, and MITRE ATT&CK mappings across the full attack lifecycle.

> **Note:** All queries use placeholder index names. Replace `index=your_index` with your actual Splunk index (e.g. `index=windows`, `index=sysmon`, `index=zeek`).

---

## 📁 Repository Structure

```
threat-hunting-queries/
├── README.md
├── windows-event-ids/
│   ├── initial-access.md
│   ├── execution-and-persistence.md
│   ├── credential-access.md
│   ├── lateral-movement.md
│   └── defense-evasion.md
├── splunk-queries/
│   ├── network-anomalies.md
│   ├── process-and-execution.md
│   ├── credential-and-privilege.md
│   ├── lateral-movement.md
│   └── exfiltration-and-c2.md
├── mitre-mapping/
│   └── technique-to-eventid.md
└── tools-and-techniques/
    └── attacker-tooling-reference.md
```

## 🗂️ Event ID Quick Reference

| Event ID | Source | Description |
|---:|---|---|
| 1 | Sysmon | Process Creation |
| 3 | Sysmon | Network Connection |
| 11 | Sysmon | File Created |
| 13 | Sysmon | Registry Value Set |
| 4624 | Security | Successful Logon |
| 4662 | Security | AD Object Access (DCSync) |
| 4672 | Security | Special Privileges Assigned |
| 4776 | Security | Credential Validation Attempt |
| 4104 | PowerShell | Script Block Logging |
| 7045 | System | New Service Installed |
| 1102 | Security | Audit Log Cleared |
| 104 | System | System Log Cleared |

---

## 📌 Coverage

| Tactic | Coverage |
|---|---|
| Initial Access | ✅ Web shell / file upload exploitation |
| Execution | ✅ PowerShell, WMI, scheduled tasks |
| Persistence | ✅ Scheduled tasks, registry, services |
| Privilege Escalation | ✅ Token impersonation, credential reuse |
| Defense Evasion | ✅ Log clearing, obfuscation, timestomping |
| Credential Access | ✅ Mimikatz, DCSync, browser credentials |
| Lateral Movement | ✅ SMB, WinRM, pass-the-hash |
| C2 | ✅ Beaconing, non-standard ports |
| Exfiltration | ✅ WebDAV, DNS |

---

## ⚠️ Disclaimer

Queries are written for **educational and defensive purposes**.

Always adapt to your environment's index names, field extractions, and data sources.
