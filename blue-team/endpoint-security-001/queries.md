# EPS-001 | Reproduction and investigation notes

Only use the configuration change and diagnostic connection in an authorized, isolated lab. The commands below reflect the techniques practiced; the exact GUID, time window and user-profile path must be changed to match your own environment. Existing configurations should be backed up and changes authorized.

## Inspect native audit and sensor status

```powershell
auditpol /get /subcategory:"Process Creation"
Get-Service Sysmon64
sc.exe query SysmonDrv
Get-WinEvent -ListLog '*Sysmon*' | Format-List LogName,RecordCount,IsEnabled
& "$env:windir\Sysmon64.exe" -c
& "$env:windir\Sysmon64.exe" -s | Select-Object -First 15
```

- `-c` alone displays the active configuration; `-c <file>` applies configuration.
- `-s` displays the schema; `&` invokes the executable path; `$env:windir` is the Windows directory environment variable.
- Native auditing and Sysmon event collection are independent sources. A running sensor is not proof that a specific data source is enabled.

## Apply lab-only example and test

Copy the reconstructed XML example to the indicated path if reproducing in a new authorized lab, then validate before and after. The supplied example is not the original file byte-for-byte and its hash may differ.

```powershell
& "$env:windir\Sysmon64.exe" -c "$env:USERPROFILE\EPS-001-sysmon-network.xml"
& "$env:windir\Sysmon64.exe" -c
$inicio = Get-Date
Test-NetConnection 192.168.56.1 -Port 22
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 3
    StartTime = $inicio
} -MaxEvents 10 | Format-List TimeCreated,Id,Message
```

The test reports TCP connectivity, not authentication. Other background network events can occur within the same time window. Inspect source, destination, direction and process fields to identify the relevant event.

## Process correlation using exact fields

```powershell
$guid = Read-Host 'Enter the exact ProcessGuid, including braces'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[(EventID=1 or EventID=3)] and EventData[Data[@Name='ProcessGuid']='$guid']]" |
    Sort-Object TimeCreated |
    Format-List TimeCreated,Id,Message

Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath "*[System[(EventID=1 or EventID=5)] and EventData[Data[@Name='ProcessGuid']='$guid']]" |
    Sort-Object TimeCreated |
    Format-List TimeCreated,Id,Message
```

- `FilterXPath` matches the named XML field, excluding events that only mention the GUID as ParentProcessGuid.
- `Sort-Object TimeCreated` sorts chronologically; consult the event's UtcTime for cross-source correlation.
- The first query retrieves process creation and network events; the second retrieves process creation and termination. The corresponding event may not exist if it was not collected, retention expired, or the process is still running.

## Configuration changes

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 16
} -MaxEvents 5 | Format-List TimeCreated,Id,Message
```

Compare configuration path/hash and UTC time to the known authorized change. Correlate with the process-creation event and repeat a controlled functional test.
