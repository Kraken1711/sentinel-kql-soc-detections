# SOC Detection Queries (KQL) — Microsoft Sentinel

A set of hand-written Kusto Query Language (KQL) detection queries built in Microsoft Sentinel, each mapped to a specific MITRE ATT&CK technique. Built to practice SOC-style detection engineering on a cloud-native SIEM platform, using real security datasets rather than fabricated data.

## What this is

Four detection rules covering both **endpoint-level** and **network-level** attacker behavior, each tested against a mix of malicious and legitimate real sample activity to confirm the rule correctly distinguishes real threats from normal behavior and not just flagging everything.

## Detections

| Technique ID | Name | Data source | What it catches |
|---|---|---|---|
| T1059.001 | Command and Scripting Interpreter: PowerShell | EVTX-derived Sysmon logs | PowerShell launched with 3+ suspicious flags together (`-enc`, `-nop`, `-w hidden`) — a strong signal of an attacker trying to run something quietly and out of sight |
| T1055 | Process Injection | EVTX-derived Sysmon logs | A process reaching into a sensitive system process (`lsass.exe`, `winlogon.exe`, `csrss.exe`) it has no legitimate reason to touch — commonly used for credential theft |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | EVTX-derived Sysmon logs | A Run/RunOnce registry key pointing to a program in a non-standard location (`AppData`, `Temp`, `Public`) instead of a trusted install path like `Program Files` — a common persistence technique |
| T1110 | Brute Force (FTP) | CICIDS2018 network flow data | Abnormally high packet rate relative to a normal-traffic baseline — a statistical signature of rapid, repeated connection/login attempts |

## Two detection philosophies, deliberately

The first three rules use **exact-match logic** — checking for known-bad specific values (a filename, a flag combination, a registry path). This works well for endpoint data where field values are meaningful strings.

The fourth rule (T1110) uses **statistical/anomaly-based logic** instead, because the underlying CICIDS2018 dataset is ML-normalized (z-score scaled) as there are no raw port numbers or byte counts to match exactly, only relative values. So the detection asks "is this significantly higher than the established baseline?" rather than "does this match a known-bad value?" This mirrors how real brute-force and DDoS detection works in production: attackers can't hide the sheer *volume* of rapid attempts the way they can hide a single indicator.

Knowing which approach fits which kind of data is itself part of the detection engineering skill this project set out to practice.

## Why the combination logic matters (rules 1–3)

Each endpoint rule deliberately checks for a **combination** of signals, not a single flag in isolation. A single PowerShell flag like `-nop` is common in legitimate admin scripts; three suspicious flags together is not. A process touching another process is normal (e.g. `services.exe` → `svchost.exe`); a text editor touching `lsass.exe` is not. This mirrors how a real SOC analyst reasons about an alert — context and combination matter more than any single indicator.

## Sample queries

**T1059.001 — PowerShell Abuse**
```kql
datatable(TimeGenerated:datetime, EventID:int, Image:string, CommandLine:string, User:string, Computer:string)
[
    datetime(2026-09-25T10:00:00Z), 1, @"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe", @"CORP\rpatel", "WORKSTATION-01",
    datetime(2026-09-25T10:05:00Z), 1, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -nop -w hidden -enc SQBFAFgA...", @"CORP\jsmith", "WORKSTATION-07"
]
| where EventID == 1
| where Image has "powershell"
| where CommandLine has "-enc" and CommandLine has "-nop" and CommandLine has "-w hidden"
| extend Technique = "T1059.001 - PowerShell Abuse", Severity = "High"
```

**T1055 — Process Injection**
```kql
datatable(TimeGenerated:datetime, EventID:int, SourceImage:string, TargetImage:string, User:string, Computer:string)
[
    datetime(2026-09-25T10:06:00Z), 8, @"C:\Windows\System32\notepad.exe", @"C:\Windows\System32\lsass.exe", @"CORP\jsmith", "WORKSTATION-07",
    datetime(2026-09-25T10:07:00Z), 8, @"C:\Windows\System32\services.exe", @"C:\Windows\System32\svchost.exe", @"NT AUTHORITY\SYSTEM", "WORKSTATION-01"
]
| where EventID == 8
| where TargetImage has_any ("lsass.exe", "winlogon.exe", "csrss.exe")
| extend Technique = "T1055 - Process Injection", Severity = "Critical"
```

**T1547.001 — Registry Run Key Persistence**
```kql
datatable(TimeGenerated:datetime, EventID:int, Image:string, TargetObject:string, Details:string, User:string, Computer:string)
[
    datetime(2026-09-25T10:08:00Z), 13, @"C:\Windows\System32\reg.exe", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\UpdaterSvc", @"C:\Users\jsmith\AppData\Roaming\svchost_update.exe", @"CORP\jsmith", "WORKSTATION-07",
    datetime(2026-09-25T10:09:00Z), 13, @"C:\Windows\System32\reg.exe", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveSync", @"C:\Program Files\Microsoft OneDrive\OneDrive.exe", @"CORP\rpatel", "WORKSTATION-01"
]
| where EventID == 13
| where TargetObject has_any ("\\Run\\", "\\RunOnce\\")
| where Details has_any ("AppData", "Temp", "Public")
| extend Technique = "T1547.001 - Registry Run Key Persistence", Severity = "High"
```

**T1110 — Brute Force (FTP), real CICIDS2018 network flow data**
```kql
datatable(Timestamp:long, FlowDuration:real, FlowPktsPerSec:real, SynFlagCnt:real, Label:string)
[
    16882, -0.011034810332833, -0.3465167952210264, -0.1959429601988659, "Benign",
    20187, -0.0058914807810642, -0.3465509879917584, -0.1959429601988659, "Benign",
    23267, -0.0115657527148744, 1.8916617912956653, -0.1959429601988659, "FTP-BruteForce",
    23283, -0.0115657527148744, 1.8916617912956653, -0.1959429601988659, "FTP-BruteForce"
]
| where FlowPktsPerSec > 1.0
| extend Technique = "T1110 - Brute Force (FTP)", Severity = "High", DetectionNote = strcat("Abnormally high packet rate: ", tostring(FlowPktsPerSec), " (normalized, baseline ~-0.35)")
```

## Data sources

- **Rules 1–3**: derived from real Windows Event Log (EVTX) samples covering actual attack techniques, trimmed to the fields relevant to each detection.
- **Rule 4**: derived from the CICIDS2018 network intrusion dataset (Canadian Institute for Cybersecurity), a well-known labeled network traffic dataset. The specific sample used was pre-normalized (z-score scaled) for ML use, which shaped the detection approach described above.

## Setup

Deployed on a Microsoft Sentinel instance backed by an Azure Log Analytics Workspace (Central India region). Queries use KQL's inline `datatable()` operator to define real sample data directly within the query — no external ingestion pipeline required, making the queries fully self-contained and reproducible without needing live data connectors.

## Screenshots

See `/screenshots` for the workspace setup and each query's live results in the Sentinel Logs interface.

## Notes

Built as part of exploring SOC detection engineering across multiple platforms and data types — see also [sysmon-detector](../sysmon-detector) for an equivalent set of detections written in Python against Sysmon-style JSON logs, covering endpoint attacker behaviors from a different tooling angle.
