# DET-001 — Commands and investigation queries

## Manager pre-checks (read-only)

```bash
sudo /var/ossec/bin/agent_control -l
sudo grep -R -nE 'id="(92004|100100)"' /var/ossec/ruleset/rules /var/ossec/etc/rules
sudo /var/ossec/bin/wazuh-analysisd -t
echo "Exit code: $?"
```

Observed: agent 002 active, rule 92004 present, candidate 100100 not found before configuration, configuration test exit code 0.

## Controlled Windows test cases

From PowerShell, generate two inert command executions:

```powershell
cmd.exe /c "echo SOC-WAZUH-DET-001"
cmd.exe /c "echo SOC-WAZUH-NEG-001"
```

## Local Sysmon inspection

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddHours(-2)
} | Where-Object {
    $_.Message -match 'SOC-WAZUH-(DET|NEG)-001'
} | Sort-Object TimeCreated | Format-List TimeCreated, Id, Message
```

Adjust the time range to include the experiment.

## Wazuh Threat Hunting — Events (DQL)

```text
agent.name: "windows-lab" AND (rule.id: 100100 OR rule.id: 92004)
```

Select the experiment time window. Expand the two resulting test alerts and compare `data.win.eventdata.commandLine`, `processGuid`, `parentProcessGuid`, `processId`, `parentProcessId`, `utcTime`, `data.win.system.eventID`, `rule.id` and `rule.level`.

Expected: 100100 for DET, 92004 for NEG. An alert on the latter is not a false positive for the custom rule.
