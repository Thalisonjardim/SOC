# TRIAGE-001 — Account Discovery: Wazuh SCA Alert Investigation

**Case:** SOC-2026-004 (training ticket)  
**Event date:** 28 December 2026  
**Investigation completed:** 29 December 2026  
**Scope:** Authorized, isolated personal lab; no production incident.

## Objective

Investigate an existing Wazuh alert without initiating a new detection test, trace the originating process, validate a benign explanation against endpoint and policy data, and document a Tier 1 disposition. This builds on [SIEM-001](../siem-001/README.md).

## SOC ticket — SOC-2026-004

| Field | Finding |
|---|---|
| Title | Account discovery associated with Wazuh SCA |
| Affected asset | windows-lab, Windows 10 Enterprise Evaluation VM; agent 002; 192.168.56.15 (private lab address) |
| Source | Sysmon Operational, Event ID 1; Wazuh rule 92039 |
| Automated rule level | 3 |
| Contextual severity | Low |
| MITRE mapping | T1087 — Account Discovery |
| Classification | True Positive — Benign Activity (behavior detected correctly) |
| Status / disposition | Closed in training record; no escalation or containment warranted by this alert's evidence |

### Evidence and analysis

The alert records net1.exe (PID 3664) under NT AUTHORITY\SYSTEM, parent net.exe (PID 3532) with command line net user guest. The working directory references the Wazuh agent. The original Sysmon Event ID 1 for the exact parent ProcessGuid identifies wazuh-agent.exe (PID 2652) as the parent of net.exe. This yielded the observed chain:

```text
wazuh-agent.exe (2652)
  └─ net.exe (3532)   net user guest
       └─ net1.exe (3664)
```

Windows agent logs show that SCA loaded cis_win10_enterprise.yml and evaluated it from 15:59:05 to 15:59:29 local. The policy contains a check using net user guest (line 208 in the captured excerpt); additional text supplied by the lab operator showed the same command at lines 168–169. The command queries account information, not a change to the account. Process ancestry, timing within the endpoint's SCA evaluation window and policy content support an authorized SCA explanation.

### Timeline

The endpoint used UTC−03:00 local display. Preserve the timestamp discrepancy rather than silently reordering events.

| Source | Timestamp | Observation |
|---|---|---|
| Windows agent log | 15:59:05 local | SCA evaluation starts |
| Sysmon parent event | 18:59:07.855 UTC | net.exe created |
| Sysmon child event in alert | 18:59:07.886 UTC | net1.exe created |
| Windows agent log | 15:59:29 local | SCA evaluation completes (24 s) |
| Wazuh alert timestamp | 15:56:46.597 displayed local | Rule 92039 |

Assuming the recorded dashboard offset is UTC−03:00, the Wazuh alert timestamp precedes the endpoint child event by 141.289 seconds. The clock/time-zone cause was not established; this is not a measured ingestion latency. Validate time synchronization separately before relying on cross-host timeline ordering.

### Actions and decision

- Correlated by full ProcessGuid/ParentProcessGuid in original data, not PID alone.
- Queried endpoint event, SCA log and local CIS policy using read-only searches.
- Classified the activity as a correctly detected, contextually authorized account query, with no evidence of compromise in the investigated alert.
- Closed the training ticket with low contextual severity. No host isolation, rule suppression or automated response was performed.
- Recorded clock discrepancy as a follow-up. No claim is made about all other alerts from the same rule.

## Evidence

1. [Wazuh alert 92039](evidence/01-alert-92039.webp)
2. [Parent Sysmon event](evidence/02-parent-process.webp)
3. [SCA module log](evidence/03-sca-log.webp)
4. [CIS command policy excerpt](evidence/04-cis-policy.webp)

[Screenshot SHA-256 manifest](evidence/SHA256SUMS.txt). Screenshots were cropped/masked to remove personal identifiers and unnecessary session/document identifiers; private lab IP, system account, process IDs, matching GUID fragments and timestamps are retained. Full original GUID correlation was performed before redaction.

## Limitations and learning

- The evidence strongly supports SCA attribution; it does not establish which individual SCA check produced this exact invocation, whether either check passed, or independently validate the agent binary signature.
- Rule firedtimes (16) is not a count of confirmed attacks. A MITRE mapping, privileged execution, or a rule label alone is not proof of malicious activity.
- A real SOC would follow its approved playbook, asset context, and escalation policy. The ticket is a training record, not a production ticket.
- AI assisted with query construction, review and documentation; the student performed the investigation and supplied primary evidence.

See [queries.md](queries.md) for reproducible searches.
