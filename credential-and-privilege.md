# Credential & Privilege Escalation

> Covers: NTLM abuse, DCSync, token impersonation, credential search on disk.

---

## Queries

### 1. Explicit Credential Use (runas / Pass-the-Hash Indicator)

Logon type 9 with mismatched workstation names suggests credential theft or `runas /netonly`.

```spl
index=your_windows_index
    EventCode=4648
| table _time, ComputerName, Account_Name, Account_Domain, Target_Server_Name, Network_Address
| sort _time
```

---

### 2. NTLM Authentication to a Specific Server

Useful for tracing exactly which accounts authenticated to a target after credential dumping.

```spl
index=your_windows_index
    EventCode=4624
    Logon_Type=3
    Logon_Process=NtLmSsp
    ComputerName="<TARGET_HOST>"
| stats count by Account_Name, Workstation_Name, Source_Network_Address
| sort - count
```

---

### 3. Special Privileges Assigned — SeDebugPrivilege

SeDebugPrivilege is required by tools like Mimikatz. Its assignment to a non-administrative user is suspicious.

```spl
index=your_windows_index
    EventCode=4672
    Privileges="*SeDebugPrivilege*"
    AND NOT Account_Name="*$"
| table _time, ComputerName, Account_Name, Account_Domain, Privileges
| sort _time
```

---

### 4. DCSync via AD Object Access

DCSync leaves a 4662 event with `Control Access` on replication GUIDs.

```spl
index=your_windows_index
    sourcetype="WinEventLog:Security"
    EventCode=4662
    Accesses="*Control Access*"
    (Properties="{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}" OR
     Properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}" OR
     Properties="{89e95b76-444d-4c62-991a-0facbeda640c}")
| table _time, ComputerName, Account_Name, Account_Domain, Accesses, Properties
| sort _time
```

> **GUIDs reference:**  
> `1131f6aa` — DS-Replication-Get-Changes  
> `1131f6ad` — DS-Replication-Get-Changes-All  
> `89e95b76` — DS-Replication-Get-Changes-In-Filtered-Set

---

### 5. Credential Keyword Hunting in Command Lines

Credential hunting tools often search for keywords like "pass", "pwd", "auth".

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*findstr*" AND
     (CommandLine="*pass*" OR CommandLine="*pwd*" OR CommandLine="*password*"))
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 6. Unusual Process Creation as SYSTEM

Processes unexpectedly created under the `NT AUTHORITY\SYSTEM` security context may indicate privilege escalation, token abuse, malicious service execution, or legitimate administrative activity.


```spl
index=your_sysmon_index
    EventCode=1
    User="NT AUTHORITY\\SYSTEM"
    NOT (
        ParentImage="*\\services.exe" OR
        ParentImage="*\\wininit.exe" OR
        ParentImage="*\\smss.exe"
    )
    (
        Image="*\\cmd.exe" OR
        Image="*\\powershell.exe" OR
        Image="*\\pwsh.exe" OR
        Image="*\\wscript.exe" OR
        Image="*\\cscript.exe" OR
        Image="*\\mshta.exe" OR
        Image="*\\rundll32.exe" OR
        Image="*\\regsvr32.exe" OR
        Image="*\\Users\\*" OR
        Image="*\\Temp\\*" OR
        Image="*\\ProgramData\\*"
    )
| table _time, ComputerName, User, Image, CommandLine, ParentImage,
        ParentCommandLine, ProcessGuid, ParentProcessGuid
| sort 0 _time
```


---

### 7. NTLM Credential Validation — Tracking Failed Attempts

Failed credential validation (error code 0xC000006A = wrong password, 0xC0000064 = username not found).

```spl
index=your_windows_index
    EventCode=4776
    Error_Code!=0x0
| stats count by Logon_Account, Error_Code, Source_Workstation
| sort - count
```

---

## 🔗 Related Sections

- [Credential Access (Event IDs)](../windows-event-ids/credential-access.md)
- [Lateral Movement Queries](lateral-movement.md)
