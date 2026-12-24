# Runs once, as Administrator, inside the analysis guest. Expects Sysmon64.exe, sysmon.xml,
# blackice_agent.py and a `python` folder beside it (lab.sh puts them on a CD).
param([Parameter(Mandatory)] [string] $Token)
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force C:\blackice | Out-Null
Copy-Item "$PSScriptRoot\*" C:\blackice\ -Recurse -Force
& C:\blackice\Sysmon64.exe -accepteula -i C:\blackice\sysmon.xml

$logging = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $logging -Force | Out-Null
Set-ItemProperty -Path $logging -Name EnableScriptBlockLogging -Value 1
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null

# Defender would remove samples before they could be observed. This guest is disposable
# and has no route off the host.
Set-MpPreference -DisableRealtimeMonitoring $true

# Windows' own telemetry would show up next to the sample's requests.
Stop-Service DiagTrack -Force
Set-Service DiagTrack -StartupType Disabled

$action = New-ScheduledTaskAction -Execute C:\blackice\python\python.exe `
    -Argument "C:\blackice\blackice_agent.py serve --token $Token"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName BlackIceAgent -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
New-NetFirewallRule -DisplayName "BLACKICE agent" -Direction Inbound -LocalPort 8777 -Protocol TCP -Action Allow | Out-Null
Start-ScheduledTask -TaskName BlackIceAgent
