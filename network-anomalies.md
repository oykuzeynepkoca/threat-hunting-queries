# Network Anomalies

> Covers: C2 beaconing detection, non-standard ports, DNS anomalies, WebDAV exfiltration.

---

## Queries

### 1. Top Destination Ports — Frequency Analysis

Baseline your environment's port usage. Ports with low frequency but consistent connections are C2 candidates.

```spl
index=your_zeek_index
| stats count by id.resp_p
| sort - count
```

---

### 2. Suspicious DNS Queries — Excluding Known-Good Domains

Filter out common legitimate domains to surface suspicious DNS activity like C2 or DGA.

```spl
index=your_zeek_index
    sourcetype="zeek_dns"
    query=*
    AND NOT query="*arpa*"
    AND NOT query="*microsoft*"
    AND NOT query="*windows*"
    AND NOT query="*live.com*"
    AND NOT query="*azure*"
    AND NOT query="*splunk*"
    AND NOT query="*akamai*"
| stats count by query
| sort - count
```

---

### 3. High-Frequency Beaconing Pattern Detection

Regular, periodic outbound connections to the same destination — a classic C2 beacon signature.

```spl
index=your_sysmon_index
    EventCode=3
    AND NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*")
| bucket _time span=1h
| stats count by _time, SourceIp, DestinationIp, DestinationPort
| where count > 5
| sort SourceIp, DestinationIp, _time
```

---

### 4. WebDAV Exfiltration Detection

`net use` mounting a remote WebDAV share is a strong exfiltration indicator.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*net use*" AND (CommandLine="*DavWWWRoot*" OR CommandLine="*@80*" OR CommandLine="*@443*"))
| table _time, ComputerName, User, CommandLine, Image
| sort _time
```

---

### 5. Anonymous Logon to External SMB/WebDAV

An anonymous logon (null session) to an external host is a strong indicator of attacker-controlled infrastructure.

```spl
index=your_windows_index
    EventCode=4648
    Account_Name="Anonymous"
    AND NOT (Target_Server_Name="*internal*")
| table _time, ComputerName, Account_Name, Account_Domain, Target_Server_Name, Network_Address
| sort _time
```

---

### 6. Connections to External IPs on HTTP/C2 Ports

Identify internal hosts reaching out to external IPs on ports commonly used for staging or C2.

```spl
index=your_sysmon_index
    EventCode=3
    (DestinationPort=80 OR DestinationPort=443 OR DestinationPort=8000 OR DestinationPort=8080 OR DestinationPort=4444)
    AND NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*")
| stats count by SourceIp, DestinationIp, DestinationPort, Image
| sort - count
```

---

### 7. WinRM Connections Between Internal Hosts (Unexpected)

WinRM between workstations (not server-to-server) is unusual in most environments.

```spl
index=your_sysmon_index
    EventCode=3
    (DestinationPort=5985 OR DestinationPort=5986)
| table _time, SourceHostname, SourceIp, DestinationHostname, DestinationIp, DestinationPort
| sort _time
```

---

## 🔗 Related Sections

- [Exfiltration & C2](exfiltration-and-c2.md)
- [Lateral Movement Queries](lateral-movement.md)
