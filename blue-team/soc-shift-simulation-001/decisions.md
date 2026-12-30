# SIM-001 — Analyst decisions and evidence summary

**Synthetic tabletop exercise.** The records below summarize the provided scenario facts rather than purporting to be actual exported logs. Times are local exercise time unless specified otherwise.

## ALT-002 — Windows Security Log Cleared

- WIN-PROD-01, 10.20.10.25, high-criticality production server; 08:40–08:50 UTC−03:00 on Dec 29.
- 08:43:12: 4624, RemoteInteractive (type 10), CORP\\adm.suporte from internal ADM-WS-04 / 10.20.5.44; 4672 special privileges; session LogonId 0x7A3F2.
- 08:44:51: explorer.exe PID 2456 → powershell.exe PID 4820; 08:45:13: wevtutil.exe PID 4916 (process creation records). Command context indicated Security-log clearing.
- 08:45:14: Security event 1102, subject CORP\\adm.suporte, SubjectLogonId 0x7A3F2; 08:45:15 process ended. Centralized pre-clear telemetry remained available.
- No approved maintenance in the window; account owner had not confirmed authorization. Internal source address alone does not prove legitimacy.

**Disposition:** TP for Security-log clearing, suspicious intent unconfirmed; High, escalated/open. Recommend timely handoff to SOC N2 and IAM, appropriate account restriction under playbook, preserve centralized records and scope the origin workstation and account activity. Tier 1 can perform authorized read-only pivots without waiting for a full forensic investigation or delaying escalation.

## ALT-003 — PowerShell Spawned CMD

- FIN-DIR-01, 10.20.30.18, high-criticality finance executive workstation.
- 08:31:22 local interactive logon (4624 type 2), CORP\\diretor.financeiro, 0x9B42.
- 08:47:12 Sysmon 1: explorer.exe (3120) → powershell.exe (5804) → cmd.exe (6240) → whoami.exe (6328); elevated integrity. Command queried effective execution identity. Rule 92004 level 4.
- Asset/user recognized; no suspicious external connection or other suspicious command observed in provided window.
- IT-2026-1842 approved support verification 08:40–08:50; executive confirmed executing the command under support guidance.

**Disposition:** TP — benign authorized activity; reduce severity to Low, close. The corroborated ticket, identity, process context and time window support closure rather than an assumption that internal activity is safe.

## ALT-001 — Multiple SSH Authentication Failures

- LIN-PROD-02, 10.20.10.32, high-criticality application server; external documentation IP 198.51.100.77 represents an unknown source in scenario, not a real malicious IOC.
- 47 failures in roughly two minutes (root 20, admin 18, deploy 9). At 08:42:31, password accepted for deploy (sshd PID 2842, source port 51120), followed by session opened, UID 1002. Different PIDs and source ports show distinct connections; source, target, identity and time support correlation, not proof of a single technique by themselves.
- Service account usually uses SSH keys; password use unusual, source not approved for deployment, owner denied authorization and no deploy was scheduled.
- Process audit: 08:42:39 whoami, 08:42:44 id, 08:42:51 sudo attempt denied; session closed at 08:43:06.
- No verified privilege elevation or exfiltration. The denied sudo attempt and closed session do not establish that the account or host is safe. A name such as deploy is not proof of administrative privilege.

**Disposition:** TP — malicious unauthorized account access; High, escalated/open. Credential compromise and account scope need investigation. Request owner-coordinated restriction, credential rotation and session review; restrict the source only when authorized and business impact assessed. Preserve records and assess access, persistence and other targets. ATT&CK context: T1110 possible brute force (subtype not established), T1078 Valid Accounts, T1033 System Owner/User Discovery, T1021.004 SSH behavior; no verified successful privilege escalation.

## ALT-004 — Account Discovery

- HR-WS-07, 10.20.40.17, medium-criticality workstation.
- Sysmon 1, 08:49:07 local: net1.exe (7140), parent net.exe (7104), SYSTEM; current directory C:\\Program Files (x86)\\ossec-agent\\.
- Corroborated ancestor wazuh-agent.exe PID 6800. SCA log: policy cis_win10_enterprise.yml began at 08:49:05, scan ended 08:49:29. Policy contains net user guest to inspect local guest account configuration.
- Rule 92039 level 3; observed account-discovery behavior. The authorized SCA activity explains the match.

**Disposition:** TP — benign authorized activity; Low; close without escalation. Correlate process ancestry, scan timing and policy, rather than inferring benign intent from a directory alone. No compromise indicators associated with the examined event were identified.
