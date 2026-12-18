# Replay results: public attack data

The 10 Sigma rules in `sigma/` were replayed with `scripts/replay_evtx.py` against 278 EVTX files (37,364 events) from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), a public set of Windows logs recorded while real attack tools ran (commit `4ceed2f`). The Splunk searches in `detections/` express the same logic. Regenerate with `python scripts/replay_evtx.py <path to EVTX-ATTACK-SAMPLES> --out docs/replay_results.md`.

| Rule | Technique | Fired | Files it fired on |
| --- | --- | --- | --- |
| DET-001 | T1110.001 | no | no matching activity in the set |
| DET-002 | T1078 | no | no matching activity in the set |
| DET-003 | T1021.001 | no | no matching activity in the set |
| DET-004 | T1059.001 | yes | `AutomatedTestingTools/panache_sysmon_vs_EDRTestingScript.evtx` (1 matching event)<br>`Credential Access/discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx` (1 matching event)<br>`Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx` (2 matching events) |
| DET-005 | T1003.001 | yes | `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` (1 matching event)<br>`Credential Access/babyshark_mimikatz_powershell.evtx` (2 matching events)<br>`Credential Access/ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx` (2 matching events)<br>`Credential Access/sysmon_10_11_lsass_memdump.evtx` (2 matching events)<br>and 8 more |
| DET-006 | T1136.001 | no | no matching activity in the set |
| DET-007 | T1490 | yes | `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` (8 matching events) |
| DET-008 | T1486 | no | no matching activity in the set |
| DET-009 | T1053.005 | yes | `Execution/temp_scheduled_task_4698_4699.evtx` (1 matching event)<br>`Lateral Movement/LM_ScheduledTask_ATSVC_target_host.evtx` (1 matching event)<br>`Privilege Escalation/PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.evtx` (1 matching event) |
| DET-010 | T1070.001 | yes | `Command and Control/DE_RDP_Tunnel_5156.evtx` (1 matching event)<br>`Credential Access/ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx` (1 matching event)<br>`Credential Access/CA_chrome_firefox_opera_4663.evtx` (1 matching event)<br>`Credential Access/Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.evtx` (1 matching event)<br>and 22 more |

5 of 10 rules fired on at least one recorded attack.
