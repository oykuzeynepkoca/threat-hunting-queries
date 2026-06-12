# Credential Access

> MITRE ATT&CK:  
> [T1003 - OS Credential Dumping](https://attack.mitre.org/techniques/T1003/)  
> [T1110 - Brute Force / Password Spraying](https://attack.mitre.org/techniques/T1110/)  
> [T1003.006 - DCSync](https://attack.mitre.org/techniques/T1003/006/)

---

## Relevant Event IDs

| Event ID | Source | Description |
|----------|--------|-------------|
| 4624 | Security | Successful logon — use Logon Type to distinguish context |
| 4662 | Security | AD object operation — key indicator for DCSync |
| 4672 | Security | Special privileges assigned to new logon |
| 4776 | Security | Credential validation attempt (NTLM) |
| Sysmon 1 | Process Create | Credential tool execution (Mimikatz, kerbrute) |

---

## Logon Type Reference

| Type | Description | Hunting Use |
|------|-------------|-------------|
| 2 | Interactive | Local console logon |
| 3 | Network | SMB, lateral movement |
| 4 | Batch | Scheduled tasks |
| 5 | Service | Service account logons |
| 9 | NewCredentials | `runas /netonly`, pass-the-hash |
| 10 | RemoteInteractive | RDP |

---

## Queries

### 1. Successful Network Logons via NTLM (Pass-the-Hash / Password Spray)

Network logons authenticated via NtLmSsp on critical hosts warrant attention.

```spl
index=your_windows_index
    EventCode=4624
    Logon_Type=3
    Logon_Process=NtLmSsp
    ComputerName="<TARGET_HOST>"
| table _time, Account_Name, Workstation_Name, Source_Network_Address, Logon_Type
| sort _time
```

---

### 2. DCSync Detection via Event ID 4662

DCSync abuses AD replication rights. Look for `Control Access` on specific AD object GUIDs.

```spl
index=your_windows_index
    sourcetype="WinEventLog:Security"
    EventCode=4662
    Object_Type="{19195a5b-6da0-11d0-afd3-00c04fd930c9}"
| table _time, ComputerName, Account_Name, Account_Domain, Object_Server, Accesses
| sort _time
```

> **Tip:** The GUID `{19195a5b-6da0-11d0-afd3-00c04fd930c9}` corresponds to the `Domain-DNS` object class — replication control access on this object is the DCSync signature.

---

### 3. Special Privileges Assigned After Suspicious Logon

SeDebugPrivilege or SeSecurityPrivilege after an unusual logon is a strong signal.

```spl
index=your_windows_index
    EventCode=4672
    ComputerName="<TARGET_HOST>"
    (Privileges="*SeDebugPrivilege*" OR Privileges="*SeSecurityPrivilege*" OR Privileges="*SeBackupPrivilege*")
| table _time, Account_Name, Account_Domain, Privileges, ComputerName
```

---

### 4. NTLM Credential Validation Attempts

Catch brute force or credential spraying activity against the domain.

```spl
index=your_windows_index
    EventCode=4776
| stats count by Logon_Account, Source_Workstation
| sort - count
```

---

### 5. Credential Keyword Search in Command Lines

Hunting for tools that search for plaintext credentials on disk.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*password*" OR CommandLine="*pass*" OR CommandLine="*pwd*" OR
     CommandLine="*credential*" OR CommandLine="*login*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 6. Mimikatz-Style Execution Patterns

Mimikatz and its variants leave recognizable command-line artifacts.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*sekurlsa::logonpasswords*" OR
     CommandLine="*lsadump::dcsync*" OR
     CommandLine="*privilege::debug*" OR
     CommandLine="*sekurlsa::*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 7. Browser Credential File Access (Chrome)

Attackers frequently target Chrome's `Login Data` SQLite file.

```spl
index=your_sysmon_index
    EventCode=11
    TargetFilename="*\\Google\\Chrome\\User Data\\Default\\Login Data*"
| table _time, ComputerName, User, Image, TargetFilename
```

---

## 🔗 Related Sections

- [Lateral Movement](lateral-movement.md)
- [Credential & Privilege Queries (Splunk)](../splunk-queries/credential-and-privilege.md)
