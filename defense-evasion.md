# Defense Evasion

> MITRE ATT&CK:  
> [T1070.001 - Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)  
> [T1036 - Masquerading](https://attack.mitre.org/techniques/T1036/)  
> [T1027 - Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)  
> [T1055 - Process Injection](https://attack.mitre.org/techniques/T1055/)  
> [T1099 - Timestomping](https://attack.mitre.org/techniques/T1070/006/)

---

## Relevant Event IDs

| Event ID | Source | Description |
|----------|--------|-------------|
| 1102 | Security | Security audit log cleared |
| 104 | System | System event log cleared |
| Sysmon 1 | Process Create | Suspicious parent-child relationships, masquerading |
| Sysmon 11 | File Create | Files with mismatched timestamps |
| Sysmon 13 | Registry Value Set | Autorun/service key manipulation |
| 4104 | PowerShell | Obfuscated/encoded scripts |

---

## Queries

### 1. Event Log Clearing Detection

Two critical event IDs — 1102 (Security log) and 104 (System log) — are generated when logs are cleared.

```spl
index=your_windows_index
    (EventCode=1102 OR EventCode=104)
| table _time, ComputerName, User, EventCode, Message
| sort _time
```

---

### 2. Suspicious Parent-Child Process Relationships

Unexpected parent processes (e.g., `explorer.exe` spawning `svchost.exe`) indicate masquerading or injection.

```spl
index=your_sysmon_index
    EventCode=1
    Image="*\\svchost.exe"
    NOT ParentImage="*\\services.exe"
    NOT ParentImage="*\\MsMpEng.exe"
| table _time, ComputerName, Image, ParentImage, CommandLine, User
| sort _time
```

---

### 3. Executables Running from Non-Standard Paths

Legitimate Windows binaries running from unusual paths like `\Temp\`, `\Downloads\`, `\Desktop\`, `\Tasks\`.

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*\\Temp\\*" OR Image="*\\Downloads\\*" OR Image="*\\Desktop\\*" OR Image="*\\Tasks\\*" OR Image="*\\Public\\*")
    AND NOT Image="*\\WindowsApps\\*"
| table _time, ComputerName, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 4. PowerShell Obfuscation Detection

Catches `-EncodedCommand`, pipeline obfuscation, and `IEX` usage.

```spl
index=your_sysmon_index
    Image="*\\powershell.exe"
    (CommandLine="*-EncodedCommand*" OR CommandLine="*-enc*" OR CommandLine="*| I*" OR CommandLine="*IEX*")
| table _time, ComputerName, User, CommandLine
| sort _time
```

---

### 5. Script Block Logging — Memory-Only Payload Indicators

Catches VirtualAlloc/shellcode staging patterns in PowerShell script blocks.

```spl
index=your_powershell_index
    EventCode=4104
    (ScriptBlockText="*VirtualAlloc*" OR ScriptBlockText="*WriteProcessMemory*" OR
     ScriptBlockText="*CreateRemoteThread*" OR ScriptBlockText="*GetDelegateForFunctionPointer*")
| table _time, ComputerName, User, ScriptBlockText
| sort _time
```

---

### 6. Process Injection via Suspicious Windows API Calls

Catches Meterpreter-style injection by looking for known API sequences in PowerShell script blocks.

```spl
index=your_powershell_index
    EventCode=4104
    (ScriptBlockText="*VirtualAllocEx*" OR ScriptBlockText="*OpenProcess*" OR
     ScriptBlockText="*NtCreateThreadEx*" OR ScriptBlockText="*QueueUserAPC*")
| table _time, ComputerName, User, ScriptBlockText
```

---

### 7. DLL Loading from Unexpected Locations (Sysmon Event 7)

> Requires Sysmon Event ID 7 (Image Loaded) to be enabled in your Sysmon config.

```spl
index=your_sysmon_index
    EventCode=7
    (ImageLoaded="*\\Temp\\*" OR ImageLoaded="*\\Downloads\\*" OR ImageLoaded="*\\Desktop\\*")
    AND NOT (Signed=true)
| table _time, ComputerName, Image, ImageLoaded, Signed, SignatureStatus
| sort _time
```

---

### 8. Timestomping Detection (MACE Attribute Manipulation)

Look for file creation timestamps that are significantly earlier than the log timestamp — a sign of timestomping.

```spl
index=your_sysmon_index
    EventCode=11
| eval log_epoch=strptime(_time, "%Y-%m-%dT%H:%M:%S")
| eval create_epoch=strptime(CreationUtcTime, "%Y-%m-%d %H:%M:%S.%3N")
| eval diff_days=round((log_epoch - create_epoch) / 86400, 0)
| where diff_days > 365
| table _time, ComputerName, Image, TargetFilename, CreationUtcTime, diff_days
| sort - diff_days
```

---

## 🔗 Related Sections

- [Execution & Persistence](execution-and-persistence.md)
- [Process & Execution Queries (Splunk)](../splunk-queries/process-and-execution.md)
