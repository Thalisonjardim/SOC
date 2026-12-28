# SIEM-001 — Wazuh: Windows Sysmon and Linux SSH Alert Correlation

**Date:** 28 December 2026  
**Scope:** Personal, authorized, isolated host-only virtual lab. No production systems or real attacks were involved.

## Objective

Integrate Windows and Linux endpoint telemetry into a Wazuh SIEM, validate end-to-end alert generation, correlate alerts with original endpoint records, and perform SOC Tier 1 triage based on evidence and context.

## Environment and tools

| Component | Lab address | Role |
|---|---|---|
| Ubuntu physical host | 192.168.56.1 | VirtualBox host and SSH jump host |
| Debian VM | 192.168.56.101 | SSH service, journald, Wazuh agent 4.13.0 (001, debian-lab) |
| Windows 10 Enterprise Evaluation VM | 192.168.56.15 | Sysmon 15.11 (schema 4.90), PowerShell, Wazuh agent 4.13.0 (002, windows-lab) |
| Wazuh VM | 192.168.56.102 | Wazuh 4.13.0: Manager, Indexer, Dashboard, Filebeat |
| Mac | Not disclosed | SSH client and dashboard access through a local tunnel |

Observed listening TCP ports: 1514 (agent communication), 1515 (enrollment), and 443 (dashboard). Connectivity was tested from the endpoints; server services were active. The dashboard was accessed via a local SSH tunnel. No public exposure was required.

**Collection path:** endpoint logs → Wazuh agent → Manager (decoding and rules) → Filebeat → Indexer → Dashboard. Agent enrollment or a running service alone does not prove ingestion; the endpoint-to-alert correlation below validates the tested events.

## Methodology

1. Verify Manager, Indexer, Dashboard and Filebeat status, private network connectivity and endpoint service status.
2. Enroll Debian and Windows agents. Verify Windows agent connection to TCP 1514.
3. Compare original Debian SSH journal records to corresponding Wazuh alerts in Threat Hunting.
4. Add the Sysmon Operational channel to the existing Windows agent configuration, restart the service, and verify the log collector reports that it is analyzing the channel.
5. Execute a harmless marker from PowerShell, then compare the resulting Windows Event ID 1 and Wazuh rule 92004 using the exact ProcessGuid, timestamp, command line and process ancestry.
6. Classify the two test activities separately from automated rule severity; document limitations and escalation criteria.

See [queries.md](queries.md) for commands and filters.

## Finding A — Linux SSH authentication (SOC Tier 1 training case)

All times in UTC on 2026-12-28; dashboard display used UTC−03:00. The source IP was 192.168.56.1; the same lab account was involved in both independent connections (account name redacted).

| Time (UTC) | Source | Observation |
|---|---|---|
| 14:22:17 | sshd PID 3531, source port 49890 | Accepted password; PAM session opened |
| 14:22:31 | sshd PID 3544 | PAM authentication failure |
| 14:22:33 | sshd PID 3544, source port 48734 | Failed password, matching Wazuh rule 5760 |
| 14:22:35 | sshd PID 3544 | Connection closed before authentication |

**Alert:** agent 001, rule 5760, level 5, decoder sshd, location journald, source port 48734, original message at 14:22:33 UTC, displayed alert timestamp 11:22:35.229 local. The earlier PAM failure also generated alert 5503 (level 5). The records support one failed password attempt, not two independent attempts; do not count alerts as attempts. The successful authentication preceded the failure and occurred in a separate connection.

The lab operator confirmed that the activities were self-generated and authorized. **Disposition:** true positive for the observed authentication failure, benign authorized activity; low contextual severity, no confirmed brute force or unauthorized access. The rule's MITRE mappings T1110.001 (Password Guessing) and T1021.004 (SSH) are context for detection, not proof of adversary activity. Close the training case after documenting evidence.

Evidence: [original journal](evidence/01-debian-ssh-journal.webp), [expanded 5760 alert](evidence/02-wazuh-ssh-alert-5760.webp).

## Finding B — Windows PowerShell spawning CMD (SOC Tier 1 training case)

The agent logged that it was analyzing 'Microsoft-Windows-Sysmon/Operational' and connected to the Manager at 15:32:49 local. The marker `cmd.exe /c "echo SOC-WAZUH-SYSMON-TEST"` was then run in PowerShell.

| Field | Endpoint | SIEM |
|---|---|---|
| Event type | Sysmon Event ID 1 (process creation) | data.win.system.eventID = 1 |
| Process | C:\Windows\System32\cmd.exe | Same |
| PID | 4584 | 4584 |
| ProcessGuid | Matching GUID (visible fragment 5502-000000001b00) | Exact match before redaction |
| Parent process | powershell.exe (PID 436) | Same |
| Command line | Marker using echo | Same |
| Integrity level | High | High |
| Event UTC timestamp | 18:35:33.721 | 18:35:33.721 |
| Alert timestamp | — | 18:35:34.167 UTC (15:35:34.167 local) |

The timestamp difference was 446 ms; this is a difference between recorded event and alert timestamps, not a measured full pipeline or dashboard display latency.

**Alert:** agent 002, Windows event channel decoder, rule 92004, level 4, PowerShell process spawned Windows command shell instance. MITRE ATT&CK T1059.003 (Windows Command Shell).

**Disposition:** true positive for the observed process creation pattern, benign authorized activity; low contextual severity. The marker only echoes text, matching the authorized test. Elevated integrity, a PowerShell parent and a MITRE mapping do not establish compromise.

Evidence: [Windows alerts](evidence/03-wazuh-windows-alerts.webp), [original Sysmon event](evidence/04-windows-sysmon-event-1.webp), [expanded 92004 alert](evidence/05-wazuh-sysmon-alert-92004.webp).

## Triage and escalation

For an unexplained account discovery alert (e.g., rule 92039), inspect commandLine, user, process ancestry, timestamp, asset criticality, baseline and authorized work. Correlate network events if relevant; not all execution has network activity. Escalate per playbook if evidence suggests unauthorized activity, privileged account compromise, persistence, lateral movement, or risk beyond Tier 1 scope. Unrecognized activity is suspicious, not automatically malicious. Other startup-related alerts (92031, 92039, 92066) were observed near the Wazuh SCA/inventory scan; their causal origin and classification were not established.

## Limitations

- Two endpoints were demonstrated through specific alerts; this is not a claim of complete event coverage or current agent health at all times.
- Exact MSI publisher signature and package checksum verification outputs were not retained.
- No brute force, malware, or real incident was executed; no automatic response or production containment was tested.
- Images retain private lab IPs and aliases. Host/user names, session IDs, alert document IDs and identifying portions of GUIDs were irreversibly masked where visible; metadata stripped. Original full GUID comparison was performed before masking. See [SHA256SUMS.txt](evidence/SHA256SUMS.txt) for hashes of the published artifacts, not of the original screenshots.
- AI assisted with learning, troubleshooting, query construction, review, and documentation. The lab operator executed and verified the commands and supplied the original evidence. Unconfirmed hypotheses are labeled.

## References

- [Wazuh 4.13 architecture](https://documentation.wazuh.com/4.13/getting-started/architecture.html)
- [Wazuh localfile configuration](https://documentation.wazuh.com/4.13/user-manual/reference/ossec-conf/localfile.html)
- [Microsoft Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
