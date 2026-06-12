# threat-hunting-queries
Threat hunting queries
 Threat Hunt!ng Quer!es
A pract!cal reference for threat hunters.
Covers cr!t!cal W!ndows Event IDs, Splunk SPL quer!es, and MITRE ATT&CK mapp!ngs
across the full attack l!fecycle.
Note: All quer!es use placeholder !ndex names. Replace index=your_index w!th your
actual Splunk !ndex (e.g. index=windows , index=sysmon , index=zeek ).
 Repos!tory Structure
threat-hunting-queries/
├── README.md
├── windows-event-ids/
│   
├── initial-access.md
│   
│   
│   
│   
├── execution-and-persistence.md
├── credential-access.md
├── lateral-movement.md
└── defense-evasion.md
├── splunk-queries/
│   
├── network-anomalies.md
│   
│   
│   
│   
├── process-and-execution.md
├── credential-and-privilege.md
├── lateral-movement.md
└── exfiltration-and-c2.md
├── mitre-mapping/
│   
└── technique-to-eventid.md
└── tools-and-techniques/
└── attacker-tooling-reference.md
 
 Event ID Qu!ck Reference
Event ID Source Descr!pt!on
1 Sysmon Process Creat!on
3 Sysmon Network Connect!on
11 Sysmon F!le Created
13 Sysmon Reg!stry Value Set
4624 Secur!ty Successful Logon
4662 Secur!ty AD Object Access (DCSync)
4672 Secur!ty Spec!al Pr!v!leges Ass!gned
4776 Secur!ty Credent!al Val!dat!on Attempt
4104 PowerShell Scr!pt Block Logg!ng
7045 System New Serv!ce Installed
1102 Secur!ty Aud!t Log Cleared
104 System System Log Cleared
 Coverage
Tact!c Coverage
In!t!al Access Web shell / f!le upload explo!tat!on
Execut!on PowerShell, WMI, scheduled tasks
Pers!stence Scheduled tasks, reg!stry, serv!ces
Pr!v!lege Escalat!on Token !mpersonat!on, credent!al reuse
Defense Evas!on Log clear!ng, obfuscat!on, t!mestomp!ng
Credent!al Access M!m!katz, DCSync, browser credent!als
Lateral Movement SMB, W!nRM, pass-the-hash
C2 Beacon!ng, non-standard ports
Exf!ltrat!on WebDAV, DNS
 D!scla!mer
Quer!es are wr!tten for educat!onal and defens!ve purposes.
Always adapt to your env!ronment’s !ndex names, f!eld extract!ons, and data sources.
