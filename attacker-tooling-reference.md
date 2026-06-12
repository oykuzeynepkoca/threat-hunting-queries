# Attacker Tooling Reference

Common offensive tools encountered in threat hunting engagements — with detection notes and associated artifacts.

---

## Credential Dumping

### Mimikatz
- **Common command patterns:** `sekurlsa::logonpasswords`, `lsadump::dcsync`, `privilege::debug`
- **Artifacts:** Process named `mimi.exe` or similar; SeDebugPrivilege assignment (Event 4672)
- **Detection query file:** [credential-and-privilege.md](../splunk-queries/credential-and-privilege.md)

### DCSync (via Mimikatz or custom tools)
- **Event ID:** 4662 — `Control Access` on AD replication GUIDs
- **Key indicator:** Non-DC account performing replication operations against a domain controller
- **Common tool names observed:** `sync.exe`, `mimikatz.exe`, `impacket`

---

## Active Directory Enumeration

### SharpHound / BloodHound
- **Behavior:** High-frequency LDAP and SMB queries to multiple hosts in short succession
- **Common paths:** `C:\Users\Public\SharpHound.exe`, any temp/download directory
- **Detection:** Sysmon Event 1 + Event 3 (multiple rapid connections to domain hosts)
- **Common output files:** `*_BloodHound.zip`, `*_computers.json`, `*_users.json`

---

## Remote Access / C2

### Generic C2 Implant Indicators
- **Behavior:** Establishes persistent outbound connection (beacon) to external IP
- **Common staging paths:** `C:\Windows\Tasks\`, `C:\Users\Public\`, `C:\Windows\Temp\`
- **Key Sysmon events:** Event 1 (process creation), Event 3 (network connection)
- **Detection pattern:** Process in unusual directory making periodic outbound connections

---

## Password Spraying

### kerbrute
- **Command pattern:** `kerbrute.exe passwordspray -d <domain> <userlist> <password>`
- **Artifacts:** Sysmon Event 1 with kerbrute in Image or CommandLine
- **Correlated events:** Multiple 4771 (Kerberos pre-auth failure) or 4625 events in short window

---

## Lateral Movement Tools

### PsExec / Service-Based Execution
- **Behavior:** Installs a temporary service (`PSEXESVC`) on the remote host
- **Detection:** Event 7045 (new service) on the target host, typically `C:\Windows\PSEXESVC.exe`

### WMI / wmiprvse.exe
- **Behavior:** `wmiprvse.exe` spawns commands on a remote host after WMI lateral movement
- **Detection:** Sysmon Event 1 with `ParentImage` = `wmiprvse.exe` and unusual `CommandLine`

---

## Exfiltration

### WebDAV via net.exe
- **Command pattern:** `net use * \\<IP>\DavWWWRoot@80 /user:anonymous`
- **Detection:** Sysmon Event 1 (`net.exe` with WebDAV path) + Event 4648 (anonymous explicit credentials)

---

## Privilege Escalation

### RottenPotato / JuicyPotato variants
- **Behavior:** Abuses NTLM relay to impersonate SYSTEM-level token
- **Artifacts:** User context transition from low-privilege to `NT AUTHORITY\SYSTEM`; often disguises itself with legitimate-looking binary names
- **Detection:** Sysmon Event 1 where `User=NT AUTHORITY\SYSTEM` and parent is an unexpected process

---

## Memory Forensics Reference (Volatility)

| Command | Purpose | What to look for |
|---------|---------|------------------|
| `pslist` | List all processes | Unexpected parent PIDs (e.g., `svchost` with `explorer.exe` as parent) |
| `pstree` | Process hierarchy | Orphaned or injected processes |
| `malfind` | Find injected code | `PAGE_EXECUTE_READWRITE` regions in legitimate processes |
| `dlllist` | List loaded DLLs | DLLs loaded from non-standard paths |
| `ldrmodules` | Find hidden DLLs | Modules present in memory but absent from `dlllist` |
| `handles` | List open handles | File handles to sensitive paths, registry keys |
