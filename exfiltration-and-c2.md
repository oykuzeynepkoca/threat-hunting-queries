# Exfiltration & C2

> Covers: WebDAV exfiltration, C2 beaconing, DNS-based C2, tool download detection.

---

## Queries

### 1. Tool Download via PowerShell (Staging Detection)

Attackers use `iwr` or `Invoke-WebRequest` to download implants from attacker infrastructure.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*iwr*" OR CommandLine="*Invoke-WebRequest*" OR CommandLine="*DownloadFile*")
    (CommandLine="*http://*" OR CommandLine="*https://*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 2. C2 Implant Network Activity

After identifying a suspicious process, track all its outbound connections.

```spl
index=your_sysmon_index
    EventCode=3
    Image="<SUSPICIOUS_BINARY_PATH>"
| table _time, ComputerName, User, SourceIp, DestinationIp, DestinationPort, Protocol
| sort _time
```

---

### 3. WebDAV Mount and Data Exfiltration

`net use` with a WebDAV share on port 80 or 443 is a common exfiltration pattern.

```spl
index=your_sysmon_index
    EventCode=1
    Image="*\\net.exe*"
    (CommandLine="*use*" AND (CommandLine="*@80*" OR CommandLine="*@443*" OR CommandLine="*DavWWWRoot*"))
| table _time, ComputerName, User, CommandLine
| sort _time
```

---

### 4. SMB Exfiltration to External IPs

Unexpected outbound SMB (port 445) to external addresses should always be investigated.

```spl
index=your_sysmon_index
    EventCode=3
    DestinationPort=445
    AND NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*")
| table _time, ComputerName, SourceIp, DestinationIp, Image
| sort _time
```

---

### 5. DNS-Based C2 Detection (High-Entropy / Low-Frequency Domains)

Unusual domain queries that appear only once or twice — especially with long or random-looking names.

```spl
index=your_zeek_index
    sourcetype="zeek_dns"
    query=*
    AND NOT query="*microsoft*"
    AND NOT query="*windows*"
    AND NOT query="*live.com*"
    AND NOT query="*azure*"
    AND NOT query="*splunk*"
| stats count by query
| where count <= 3
| eval query_len=len(query)
| where query_len > 20
| sort - query_len
```

---

### 6. Correlate C2 IP Across All Log Sources

Once a suspicious IP is confirmed, pull all related events across every index.

```spl
index=*
    ("<C2_IP_ADDRESS>")
| table _time, index, sourcetype, ComputerName, Image, CommandLine, SourceIp, DestinationIp
| sort _time
```

---

### 7. Data Collection Before Exfiltration — Archive/Compress Utilities

Attackers often compress data before staging for exfiltration.

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*\\7z.exe*" OR Image="*\\rar.exe*" OR Image="*\\zip.exe*" OR
     CommandLine="*compress*" OR CommandLine="*-tzip*" OR CommandLine="*-t7z*")
    AND NOT Image="*Program Files*"
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

## 🔗 Related Sections

- [Network Anomalies](network-anomalies.md)
- [Lateral Movement Queries](lateral-movement.md)
