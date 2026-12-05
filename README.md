# Splunk Detections mapped to MITRE ATT&CK

[![CI](https://github.com/stephenbcollins-2025/splunk-detections-mitre/actions/workflows/ci.yml/badge.svg)](https://github.com/stephenbcollins-2025/splunk-detections-mitre/actions/workflows/ci.yml)

**Ten Splunk detections for the attack chain that ends in ransomware, written as detection-as-code.** Each rule is a reviewed YAML file with its ATT&CK mapping, data source, tuning notes, a response runbook and a way to test it. CI validates every rule and regenerates the coverage map.

## Coverage

| ID | Detection | ATT&CK | Severity |
|---|---|---|---|
| DET-001 | Brute force against Windows accounts | T1110.001 Credential Access | medium |
| DET-002 | Successful logon after brute force | T1078 Initial Access | high |
| DET-003 | RDP fan-out from one internal host | T1021.001 Lateral Movement | high |
| DET-004 | Encoded or obfuscated PowerShell | T1059.001 Execution | high |
| DET-005 | LSASS memory access (credential dumping) | T1003.001 Credential Access | critical |
| DET-006 | New local account added to Administrators | T1136.001 Persistence | high |
| DET-007 | Shadow copy deletion / recovery disabled | T1490 Impact | critical |
| DET-008 | Mass file modification (encryption) | T1486 Impact | critical |
| DET-009 | Suspicious scheduled task created | T1053.005 Persistence | medium |
| DET-010 | Security event log cleared | T1070.001 Defense Evasion | high |

The detections cover 7 ATT&CK tactics in the order an intrusion usually unfolds: password guessing, a valid logon, encoded PowerShell, credential dumping, persistence, lateral movement over RDP, log clearing, backup deletion, and finally encryption. The full table, generated from the rules, is in [docs/coverage.md](docs/coverage.md). To see the matrix as a heat map, load [docs/attack_layer.json](docs/attack_layer.json) into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).

## Anatomy of a rule

```yaml
id: DET-005
name: LSASS memory access (credential dumping)
technique: T1003.001
tactic: credential-access
severity: critical
data_source: Sysmon (EventCode 10, ProcessAccess)
search: |
  index=sysmon sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventCode=10 TargetImage="*\\lsass.exe"
    GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff")
    NOT SourceImage IN ("*\\MsMpEng.exe", "*\\csrss.exe", "*\\wininit.exe", "*\\svchost.exe")
  | stats count values(GrantedAccess) AS access BY host, SourceImage, SourceUser
false_positives: [EDR / AV agents and some backup tools: allow-list by signed path]
response:
  - Isolate the host immediately
  - Assume every credential cached on that host is compromised; reset them
  - Hunt for reuse of those accounts (DET-002, DET-003)
test: Atomic Red Team T1003.001 (comsvcs.dll MiniDump) in a lab VM
```

Every rule has to document its false positives and its response steps. A detection with no runbook just creates noise for the SOC.

## Detection-as-code pipeline

`scripts/build.py` validates every rule on every push:
- required fields are present
- the `DET-NNN` ID is unique
- the ATT&CK technique ID is well-formed and the tactic is valid
- severity uses the allowed values
- every search **starts from an explicit `index=`** (no expensive all-index searches)
- no search uses `| delete`

It also regenerates the coverage table and the Navigator layer, and a test fails if they're out of date.

```bash
pip install pyyaml pytest
python scripts/build.py      # validate + regenerate docs/
pytest -q
```

## Data sources assumed

| Source | Used by |
|---|---|
| Windows Security log (4624, 4625, 4698, 4720, 4732, 1102) | DET-001, 002, 003, 006, 009, 010 |
| Sysmon (EventCode 1 process create, 10 process access, 11 file create) | DET-004, 005, 007, 008 |

Field names follow the Splunk Add-on for Microsoft Windows and Sysmon. Adjust `index=` and `sourcetype=` to match your environment, and replace the hard-coded thresholds with lookups once you have a baseline.

## Stack
`Splunk SPL` · `Sysmon` · `Windows Event Logs` · `MITRE ATT&CK` · `ATT&CK Navigator` · `Atomic Red Team` · `Python` · `YAML` · `GitHub Actions`

---
Stephen Collins · [LinkedIn](https://linkedin.com/in/stephen-b-collins) · MIT License
