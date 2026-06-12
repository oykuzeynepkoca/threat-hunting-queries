# Initial Access

> MITRE ATT&CK: [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)

---

## Relevant Event IDs

| Event ID | Source | Field of Interest |
|----------|--------|-------------------|
| Sysmon 1 | Process Create | `ParentImage`, `CommandLine`, `Image` |
| Sysmon 11 | File Created | `TargetFilename`, `Image` |
| Sysmon 3 | Network Connection | `DestinationIp`, `DestinationPort` |

---

## Queries

### 1. Suspicious Outbound Connections (Excluding Known-Good Traffic)

Start broad — baseline all outbound connections and filter out known-good vendors.

```spl
index=your_sysmon_index RuleName=NetworkCons
    AND NOT *akamai*
    AND NOT *microsoft*
    AND NOT *windowsupdate*
| stats count by SourceIp, DestinationIp, DestinationPort
| sort - count
```

---

### 2. Outbound Connections on Suspicious Ports

Drill into unusual high-numbered or non-standard ports used for tool staging or C2 callback.

```spl
index=your_sysmon_index RuleName=NetworkCons
    AND NOT *akamai*
    (DestinationPort=8000 OR DestinationPort=4444 OR DestinationPort=1234)
| stats count by SourceIp, DestinationIp, DestinationPort
```

---

### 3. Pivot on a Suspicious IP

Once a suspicious IP is identified, pivot across all indexes to see the full picture.

```spl
index=* *<SUSPICIOUS_IP>*
| table _time, ComputerName, Image, CommandLine, DestinationIp, DestinationPort
| sort _time
```

---

### 4. Web Application Shell Execution via IIS Worker Process

Look for commands spawned by `w3wp.exe` — a strong indicator of web shell activity.

```spl
index=your_sysmon_index EventCode=1
    ParentImage="*\\w3wp.exe"
| stats count by ComputerName, CommandLine, Image, ParentCommandLine
| sort _time
```

---

### 5. Malicious File Extensions Dropped to Disk

Hunt for suspicious file types written to disk — common initial staging artifacts.

```spl
index=your_sysmon_index EventCode=11
    (TargetFilename="*.exe" OR TargetFilename="*.vbs" OR TargetFilename="*.bat" OR TargetFilename="*.hta")
| stats count by TargetFilename, Image, ComputerName
| sort - count
```

---

### 6. Known Malicious File Hash Hunt

If you have threat intel hashes, search across all indexes directly.

```spl
index=* <INSERT_SHA256_HASH>
| table _time, ComputerName, Image, CommandLine, MD5, User
```

---

### 7. Aggregating Web Shell Command Execution

After identifying the entry point application, enumerate all commands it executed.

```spl
index=* *<WEB_APP_NAME>*
| stats count by CommandLine, Image
| sort - count
```

---

## 🔗 Related Sections

- [Execution & Persistence](execution-and-persistence.md) — what happens after initial access
- [Network Anomalies (Splunk)](../splunk-queries/network-anomalies.md)
