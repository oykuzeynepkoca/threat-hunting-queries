# Lateral Movement

> Covers: SMB/WinRM pivoting, compromised account tracking, remote service execution.

---

## Queries

### 1. Track All Activity from a Compromised Account

After identifying a compromised account, follow it across all hosts.

```spl
index=your_sysmon_index
    User="<DOMAIN>\\<COMPROMISED_ACCOUNT>"
    AND NOT Image="*Defender*"
    AND NOT Image="*SplunkUniversalForwarder*"
| stats count by ComputerName, Image, CommandLine
| sort _time
```

---

### 2. Command Execution on a Newly Compromised Host

After lateral movement, inventory all commands run under the attacker's context.

```spl
index=your_sysmon_index
    EventCode=1
    ComputerName="<LATERALLY_COMPROMISED_HOST>"
    User="<DOMAIN>\\<COMPROMISED_ACCOUNT>"
    AND NOT Image="*MicrosoftEdgeUpdate*"
| stats count by Image, CommandLine
| sort _time
```

---

### 3. SMB File Operations on Remote Hosts (Zeek)

Track file reads/writes/opens from a specific source IP to identify staging or data access.

```spl
index=your_zeek_index
    sourcetype="zeek_smb_files"
    "id.orig_h"="<ATTACKER_IP>"
| table _time, id.orig_h, id.orig_p, id.resp_h, id.resp_p, name, action, path
| sort _time
```

---

### 4. SharpHound Network Destinations

After identifying SharpHound execution, trace what hosts it enumerated.

```spl
index=your_sysmon_index
    EventCode=3
    Image="*\\SharpHound.exe"
| table _time, SourceIp, DestinationIp, DestinationPort, ComputerName
| sort _time
```

---

### 5. Remote Service Execution via SMB

Attackers use `services.exe` on a remote target as a parent process for payloads.

```spl
index=your_sysmon_index
    EventCode=1
    ParentImage="*\\services.exe*"
    (Image="*\\cmd.exe*" OR Image="*\\powershell.exe*" OR Image="*\\rundll32.exe*")
| table _time, ComputerName, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 6. Successful Logons Originating from a Single Workstation

Rapid logons from one workstation to multiple hosts suggests lateral movement tooling.

```spl
index=your_windows_index
    EventCode=4624
    Logon_Type=3
    Workstation_Name="<ATTACKER_WORKSTATION>"
| stats dc(ComputerName) as hosts_accessed count by Account_Name, Workstation_Name
| sort - hosts_accessed
```

---

## 🔗 Related Sections

- [Lateral Movement (Event IDs)](../windows-event-ids/lateral-movement.md)
- [Exfiltration & C2 Queries](exfiltration-and-c2.md)
