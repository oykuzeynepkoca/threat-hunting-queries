# Process & Execution

> Covers: Suspicious process chains, LOLBins, tool staging, AD enumeration tooling.

---

## Queries

### 1. Aggregate All Commands Run on a Host

Get a full picture of what ran on a compromised machine — essential for timeline reconstruction.

```spl
index=your_sysmon_index
    EventCode=1
    ComputerName="<TARGET_HOST>"
    AND NOT Image="*MicrosoftEdgeUpdate*"
| table _time, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 2. Download Cradles (Tool Staging via PowerShell)

Attackers use `iwr`, `Invoke-WebRequest`, `DownloadFile`, and `DownloadString` for tool staging.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*iwr*" OR CommandLine="*Invoke-WebRequest*" OR
     CommandLine="*DownloadFile*" OR CommandLine="*DownloadString*" OR
     CommandLine="*curl*" OR CommandLine="*wget*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 3. Reconnaissance Tool Patterns

Common post-exploitation recon commands run in quick succession.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*whoami*" OR CommandLine="*hostname*" OR CommandLine="*ipconfig*" OR
     CommandLine="*net user*" OR CommandLine="*net localgroup*" OR
     CommandLine="*systeminfo*" OR CommandLine="*nltest*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 4. Password Spraying via kerbrute / Spray Tools

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*kerbrute*" OR CommandLine="*passwordspray*" OR CommandLine="*password-spray*")
| table _time, ComputerName, User, CommandLine
| sort _time
```

---

### 5. DCSync Tool Execution

Tools like `mimikatz`, `impacket-secretsdump`, and custom sync utilities performing DCSync leave command-line artifacts.

```spl
index=your_sysmon_index
    EventCode=1
    (CommandLine="*lsadump::dcsync*" OR CommandLine="*dcsync*" OR CommandLine="*/user:*krbtgt*")
| table _time, ComputerName, User, Image, CommandLine
| sort _time
```

---

### 6. Living-off-the-Land Binary (LOLBin) Abuse

Common LOLBins used maliciously — flag unexpected invocations.

```spl
index=your_sysmon_index
    EventCode=1
    (Image="*\\certutil.exe*" OR Image="*\\mshta.exe*" OR Image="*\\wmic.exe*" OR
     Image="*\\regsvr32.exe*" OR Image="*\\rundll32.exe*" OR Image="*\\cscript.exe*")
    AND NOT (ParentImage="*\\msiexec.exe*" OR ParentImage="*\\svchost.exe*")
| table _time, ComputerName, User, Image, CommandLine, ParentImage
| sort _time
```

---

### 7. rundll32.exe with Suspicious Arguments

`rundll32.exe` with blank or minimal command lines is frequently used for injection.

```spl
index=your_sysmon_index
    EventCode=1
    Image="*\\rundll32.exe"
    (CommandLine="C:\\Windows\\system32\\rundll32.exe" OR CommandLine="rundll32.exe")
| table _time, ComputerName, User, CommandLine, ParentImage, ParentCommandLine
| sort _time
```

---

### 8. MSSQL xp_cmdshell Execution

`xp_cmdshell` spawns `cmd.exe` as a child of `sqlservr.exe` — strong indicator of SQL-based execution.

```spl
index=your_sysmon_index
    EventCode=1
    ParentImage="*\\sqlservr.exe*"
    Image="*\\cmd.exe*"
| table _time, ComputerName, User, Image, CommandLine, ParentImage
| sort _time
```

---

## 🔗 Related Sections

- [Network Anomalies](network-anomalies.md)
- [Credential & Privilege Queries](credential-and-privilege.md)
