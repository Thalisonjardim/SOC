# TRIAGE-001 — Investigation queries

Authorized lab use only. These queries read existing telemetry and configuration.

## Wazuh Threat Hunting (DQL)

```text
agent.name: "windows-lab" AND rule.id: 92039
```

Select the applicable time window, expand the alert, and inspect agent, rule, Event ID, commandLine, currentDirectory, timestamp, processGuid and parentProcessGuid.

## Parent process in local Sysmon log (Windows PowerShell)

```powershell
$guid = Read-Host 'Full ParentProcessGuid from the child event, including braces'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=1] and EventData[Data[@Name='ProcessGuid']='$guid']]" |
    Format-List TimeCreated,Id,Message
```

The parent GUID in the child event is the ProcessGuid to query in the parent event. Inspect the parent event's own ParentImage, ParentProcessId and ParentProcessGuid to reconstruct ancestry. XPath field names are case-sensitive; double quotes allow PowerShell variable interpolation.

## Wazuh agent log

```powershell
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern '^2026/12/28 (15:5[89]|16:00):.*sca:'
```

Adjust the local date and time window to the event being investigated. The regex anchors the date to the start of each line and matches SCA entries.

## Policy validation

```powershell
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ruleset\sca\cis_win10_enterprise.yml' -Pattern 'net user guest' -SimpleMatch -Context 5,5
```

The literal search displays surrounding policy conditions. A policy rule is evidence of configured behavior, not a recorded pass/fail result.

## Clock follow-up (optional, not performed for this case)

Collect current UTC timestamps on both hosts, ideally at nearly the same moment, and inspect configured time synchronization. Current synchronization does not prove the historical offset.

```powershell
(Get-Date).ToUniversalTime().ToString('o')
w32tm /query /status
```
```bash
date -u -Iseconds
timedatectl status
```
