# DET-001 | Wazuh Custom Detection — Controlled PowerShell to CMD Execution

**Date:** December 29, 2026 | **Environment:** authorized SecMindLab virtual lab | **Result:** positive and negative test cases passed

## Objective

Extend native Wazuh rule 92004 with a narrowly scoped custom rule (100100) that recognizes a controlled command-line marker when PowerShell launches CMD. Validate the full path from local Sysmon telemetry to the SIEM alert and retain a negative control.

This is a functional detection-engineering exercise, not a production-ready malicious PowerShell detector.

## Environment and methodology

- Windows 10 Enterprise Evaluation VM, Sysmon Event ID 1 (Process Create).
- Wazuh 4.13.0; Windows agent `windows-lab` (002), active at the manager check.
- Native rule 92004 located in `/var/ossec/ruleset/rules/0800-sysmon_id_1.xml`. The candidate ID 100100 was not found in the checked built-in/local rule directories before configuration.
- Local rule design in [secmindlab_det001.xml](secmindlab_det001.xml): inherit rule 92004 using `if_sid`, match `win.eventdata.commandLine` on the marker `SOC-WAZUH-DET-001`, level 4.
- Configuration validation: `wazuh-analysisd -t` returned exit code 0. The subsequent live custom alert confirms a loaded rule matched. The included XML reproduces the lab design rather than an independently verified on-disk export.
- Generate two benign CMD executions from PowerShell, changing the marker only. Query the SIEM and compare each alert with its original Sysmon record.

See [commands and queries](queries.md).

## Test results

Times below are from the original event's UTC time and the displayed Wazuh timestamp converted from UTC−03:00.

| Test | Marker | Sysmon UTC | CMD PID | Parent PID | Wazuh UTC | Observed rule | Result |
|---|---|---|---:|---:|---|---:|---|
| Positive | SOC-WAZUH-DET-001 | 12:05:35.850 | 4204 | 2232 | 12:05:36.847 | 100100 | Pass — custom alert |
| Negative | SOC-WAZUH-NEG-001 | 12:06:18.654 | 1624 | 2232 | 12:06:19.692 | 92004 | Pass — native alert |

Both events were Sysmon Event ID 1, with the same PowerShell parent instance and distinct CMD process GUIDs. Each original event's ProcessGuid and ParentProcessGuid matched its respective Wazuh alert, together with command line, process and parent PIDs. The corresponding Sysmon event record IDs in the SIEM are 6228 and 6239. The positive event was a true positive for the custom marker; the negative event was a true negative for that rule, while remaining visible under the broader built-in rule. Both executions were authorized and benign.

The observed timestamp differences were 997 ms and 1,038 ms respectively. These are differences between recorded event and alert timestamps, not a measurement of end-to-end dashboard latency or clock synchronization.

## Evidence

1. [Alert comparison](evidence/01-alert-comparison.webp) — positive and negative results; an older native alert is also present and excluded from the test comparison.
2. [Positive Sysmon event](evidence/02-positive-sysmon.webp).
3. [Positive Wazuh custom alert](evidence/03-positive-alert.webp).
4. [Negative Sysmon event](evidence/04-negative-sysmon.webp).
5. [Negative Wazuh native alert](evidence/05-negative-alert.webp).

Screenshots are selected excerpts with opaque redactions and cropped fields for privacy. Partial GUIDs and relevant PIDs remain for visual correlation; original records were compared before redaction. The screenshots are not full raw logs. [SHA-256 manifest](evidence/SHA256SUMS.txt) provides integrity checks for these published copies.

## Findings and limitations

- The built-in rule continued to identify the negative-control behavior, while the custom rule selected the intended marker.
- Sysmon Event ID identifies the event type; `data.win.eventdata.processId` identifies the created process, not `data.win.system.processID` (provider metadata). Rule ID identifies the Wazuh rule.
- Native rule 92004 maps to MITRE ATT&CK T1059.003 (Windows Command Shell). This mapping is a behavioral context, not evidence of malicious execution. No custom MITRE mapping was observed.
- The two samples demonstrate functional matching, not statistical sensitivity, specificity, production detection quality or coverage of malicious command variants. Additional representative test cases, configuration review, baseline and controlled deployment would be necessary before production use.
- Debian was disconnected during the manager check; this Windows-only exercise does not establish current Linux agent health.

## Lessons learned

Rule inheritance, field-level matching, positive and negative controls, source-to-SIEM correlation, and the distinction between detection correctness and maliciousness form the basis of safe rule tuning.

The learner executed the configuration validation, generated authorized test events and inspected primary evidence. AI assisted with query and rule formulation, technical explanation and documentation.

Related case studies: [SIEM-001](../siem-001/README.md) · [TRIAGE-001](../soc-triage-001/README.md)
