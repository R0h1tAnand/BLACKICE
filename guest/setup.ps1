# Run once, as Administrator, inside the analysis guest, then take the clean snapshot.
# Needs Python 3.12+ and Sysmon64.exe (from Microsoft Sysinternals) already present.
param(
    [Parameter(Mandatory)] [string] $Token,
    [string] $Sysmon = "$PSScriptRoot\Sysmon64.exe"
)
$ErrorActionPreference = "Stop"

& $Sysmon -accepteula -i "$PSScriptRoot\sysmon.xml"

$logging = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $logging -Force | Out-Null
Set-ItemProperty -Path $logging -Name EnableScriptBlockLogging -Value 1
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null

New-Item -ItemType Directory -Force C:\blackice | Out-Null
Copy-Item "$PSScriptRoot\blackice_agent.py" C:\blackice\
$python = (Get-Command python).Source
$action = New-ScheduledTaskAction -Execute $python -Argument "C:\blackice\blackice_agent.py serve --token $Token"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName BlackIceAgent -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
New-NetFirewallRule -DisplayName "BLACKICE agent" -Direction Inbound -LocalPort 8777 -Protocol TCP -Action Allow | Out-Null
Write-Host "Ready. Start the task or sign in again, then take the snapshot while the VM is running."
