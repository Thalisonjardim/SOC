# SIEM-001 — Reproducible checks and queries

Run these only in a lab or with authorization. Dates, IPs, account names and GUIDs are lab-specific. No credentials are stored here.

## Wazuh server (Linux)

```bash
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo ss -lntp | grep -E ':(1514|1515|443)\b'
sudo /var/ossec/bin/wazuh-control info
```

Optional follow-up for live agent state (not collected at the end of this exercise):
```bash
sudo /var/ossec/bin/agent_control -l
```

## Debian endpoint

```bash
ip -br addr
nc -vz -w 3 192.168.56.102 1514
nc -vz -w 3 192.168.56.102 1515
systemctl status wazuh-agent --no-pager
journalctl -u ssh \
  --since "2026-12-28 14:20:00 UTC" \
  --until "2026-12-28 14:25:00 UTC" \
  --utc -o short-iso --no-pager
```

The journal query selects the original test interval; compare full_log and decoded fields in the SIEM, not alert counts alone.

## Windows endpoint (PowerShell)

```powershell
Get-Service Sysmon64,WazuhSvc
Test-NetConnection 192.168.56.102 -Port 1514
Test-NetConnection 192.168.56.102 -Port 1515
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
Test-Path $conf
Select-String -Path $conf -Pattern 'Microsoft-Windows-Sysmon/Operational' -SimpleMatch -Context 2,3
```

Before editing an existing agent configuration, make a backup. Add the following block once within the existing ossec_config element; do not overwrite the configuration.

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 60 |
    Select-String 'Sysmon|Connected|ERROR'
cmd.exe /c "echo SOC-WAZUH-SYSMON-TEST"
```

Find the exact ProcessGuid of the test marker in the local record:
```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'
    Id=1
} -MaxEvents 100 | Where-Object {
    $_.Message -like '*SOC-WAZUH-SYSMON-TEST*'
} | Format-List TimeCreated,Id,Message
```

Exact field correlation (paste the full GUID from the local event or SIEM, including braces):
```powershell
$guid = Read-Host 'Full ProcessGuid'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[EventID=1] and EventData[Data[@Name='ProcessGuid']='$guid']]" |
    Format-List TimeCreated,Id,Message
```

## Wazuh Threat Hunting > Events (DQL)

Set the time picker to the relevant test interval. Verify the display time zone.

```text
agent.name: "debian-lab" AND rule.id: 5760
agent.name: "debian-lab" AND (rule.id: 5503 OR rule.id: 5760 OR rule.id: 5715 OR rule.id: 5501)
agent.name: "windows-lab" AND data.win.system.channel: "Microsoft-Windows-Sysmon/Operational"
agent.name: "windows-lab" AND rule.id: 92004
```

Inspect rule.id, rule.level, decoder.name, location, full_log on Linux, and data.win.eventdata.processGuid, processId, parentImage, commandLine and data.win.system.eventID on Windows. Rule IDs are detection rules, not source event IDs or process identifiers.
