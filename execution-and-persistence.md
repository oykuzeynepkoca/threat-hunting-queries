# Execution & Persistence

> MITRE ATT&CK:  
> [T1059 - Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)  
> [T1053 - Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/)  
> [T1543 - Create or Modify System Process](https://attack.mitre.org/techniques/T1543/)

---

## Relevant Event IDs

| Event ID | Source | Description |
|----------|--------|-------------|
| Sysmon 1 | Process Create | Full command line, parent process, user context |
| Sysmon 11 | File Create | Scheduled task object files written to disk |
| Sysmon 13 | Registry Value Set | Service or run key persistence |
| 7045 | System | New service installed |
| 4104 | PowerShell Operational | Script block logging — catches encoded/obfuscated PS |

---

## Queries

### 1. Process Execution Under SYSTEM from Suspicious Directories

Tools deployed to unusual paths (e.g., `C:\Windows\Tasks\`) running as SYSTEM are high-signal.

```spl
index=your_sysmon_index
    ComputerName="<TARGET_HOST>"
    User="NT AUTHORITY\\SYSTEM"
    CommandLine=*
    AND NOT *<KNOWN_LEGITIMATE_PROCESS>*
    CurrentDirectory="C:\\Windows\\Tasks\\"
| stats count by CommandLine, CurrentDirectory, Image
```

---

### 2. Scheduled Task Object File Creation

Persistence via scheduled tasks leaves a file artifact in `C:\Windows\System32\Tasks\`.

```spl
index=your_sysmon_index
    EventCode=11
    TargetFilename="C:\\Windows\\System32\\Tasks\\*"
    AND NOT Image="*MicrosoftEdgeUpdate*"
    AND NOT Image="*MpCmdRun.exe*"
| stats count by Image, TargetFilename, ComputerName, User
```

---

### 3. Script Interpreter Spawning Child Processes

Catches VBScript/JScript/PowerShell used as a persistence or execution mechanism.

```spl
index=your_sysmon_index
    EventCode=1
    ParentImage="*script.exe"
| table _time, ComputerName, User, Image, CommandLine, ParentCommandLine
| sort _time
```

---

### 4. New Service Installation

```spl
index=your_windows_index
    EventCode=7045
| table _time, ComputerName, ServiceName, ServiceFileName, ServiceType, ServiceStartType, ServiceAccount
| sort _time
```

---

### 5. Registry-Based Persistence

Detect registry writes to common autorun locations.

```spl
index=your_sysmon_index
    EventCode=13
    ComputerName="<TARGET_HOST>"
    (TargetObject="*\\CurrentControlSet\\Services\\*" OR
     TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run*")
| table _time, TargetObject, Image, Details, ComputerName
| sort _time
```

---

### 6. PowerShell Encoded Command Execution

Base64-encoded PowerShell is a reliable indicator of obfuscation/evasion.

```spl
index=your_sysmon_index
    Image="*\\powershell.exe"
    (CommandLine="*-EncodedCommand*" OR CommandLine="*-enc*" OR CommandLine="*-e *")
| table _time, ComputerName, User, CommandLine
| sort _time
```

---

### 7. Script Block Logging — Suspicious PowerShell Content

Catches decoded script content even when command line is obfuscated.

```spl
index=your_powershell_index
    EventCode=4104
    ComputerName="<TARGET_HOST>"
| search ScriptBlockText="*VirtualAlloc*" OR ScriptBlockText="*IEX*" OR ScriptBlockText="*DownloadString*"
| table _time, ComputerName, User, ScriptBlockText
```

---

### 8. File Creation Activity — Excluding Known Legitimate Processes

Useful for identifying attacker-dropped tools after initial access.

```spl
index=your_sysmon_index
    EventCode=11
    ComputerName="<TARGET_HOST>"
    TaskCategory="File created (rule: FileCreate)"
    AND NOT (Image="*MicrosoftEdgeUpdate*" OR Image="*MpCmdRun.exe*")
| stats count by Image, TargetFilename
| sort - count
```

---

## 🔗 Related Sections

- [Credential Access](credential-access.md)
- [Defense Evasion](defense-evasion.md)
- [Process & Execution Queries (Splunk)](../splunk-queries/process-and-execution.md)
