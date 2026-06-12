# Lateral Movement

> MITRE ATT&CK:  
> [T1021.002 - SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)  
> [T1021.006 - Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/)  
> [T1550 - Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550/)

---

## Relevant Event IDs

| Event ID | Source | Description |
|----------|--------|-------------|
| 4624 | Security | Successful logon — Type 3 for SMB, Type 10 for RDP |
| Sysmon 3 | Network Connection | Outbound connections to SMB (445) or WinRM (5985/5986) |
| Sysmon 1 | Process Create | Remote execution artifacts (`wsmprovhost.exe`, `services.exe`) |
| Zeek smb_mapping | Network | Admin share access (`ADMIN$`, `IPC$`, `C$`) |

---

## Queries

### 1. Network Logons Following Credential Compromise

After a credential dump, track where those credentials were used.

```spl
index=your_windows_index
    EventCode=4624
    Logon_Type=3
    Account_Name="<COMPROMISED_ACCOUNT>"
    AND NOT Account_Name="*$"
| table _time, Account_Name, Account_Domain, Workstation_Name, Source_Network_Address, ComputerName
| sort _time
```

---

### 2. Explicit Credential Usage (Pass-the-Hash Indicator)

Logon type 9 with a specific account from an attacker-controlled host.

```spl
index=your_windows_index
    EventCode=4624
    Logon_Type=9
| table _time, Account_Name, Workstation_Name, Source_Network_Address, ComputerName
| sort _time
```

---

### 3. WinRM Lateral Movement Detection

WinRM uses ports 5985 (HTTP) and 5986 (HTTPS). Unexpected usage between workstations is suspicious.

```spl
index=your_sysmon_index
    EventCode=3
    (DestinationPort=5985 OR DestinationPort=5986)
| table _time, SourceHostname, SourceIp, DestinationHostname, DestinationIp, DestinationPort, Image
| sort _time
```

---

### 4. Remote Command Execution via WinRM (wsmprovhost.exe)

`wsmprovhost.exe` hosts WMI providers for WinRM sessions. Child processes are suspicious.

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*\\wsmprovhost.exe" OR ParentImage="*\\wsmprovhost.exe")
| table _time, ComputerName, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 5. Admin Share Access via Zeek SMB Logs

Look for connections to `ADMIN$`, `C$`, `IPC$` from a specific source host.

```spl
index=your_zeek_index
    sourcetype="zeek_smb_mapping"
    (path="*ADMIN$*" OR path="*C$*" OR path="*IPC$*")
| table id.orig_h, id.orig_p, id.resp_h, id.resp_p, path, share_type
| sort id.orig_h
```

---

### 6. Process Execution on Remote Host After Lateral Movement

After identifying the target host, look for all process creation events.

```spl
index=your_sysmon_index
    EventCode=1
    ComputerName="<LATERALLY_COMPROMISED_HOST>"
| table _time, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 7. Command Execution Under Compromised User Account

Narrow down attacker actions by pivoting on the compromised account.

```spl
index=your_sysmon_index
    User="<DOMAIN>\\<COMPROMISED_USER>"
    ComputerName="<TARGET_HOST>"
    (Image="*\\powershell.exe" OR Image="*\\cmd.exe")
    AND NOT Image="*Defender*"
    AND NOT Image="*SplunkUniversalForwarder*"
| stats count by Image, CommandLine
| sort _time
```

---

### 8. SharpHound / BloodHound Enumeration Detection

SharpHound generates high volumes of SMB and LDAP queries during AD enumeration.

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*\\SharpHound.exe" OR CommandLine="*SharpHound*" OR CommandLine="*-CollectionMethod*")
| table _time, ComputerName, User, Image, CommandLine
```

---

## 🔗 Related Sections

- [Lateral Movement Queries (Splunk)](../splunk-queries/lateral-movement.md)
- [Credential Access](credential-access.md)
