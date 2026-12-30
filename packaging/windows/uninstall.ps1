<#
.SYNOPSIS
Remove ISEKAI Companion's tunnel helper, and all that install.ps1 and it have
set up on this machine, its configuration included.

.DESCRIPTION
Run as an administrator. What Companion itself keeps for each user stays:
%APPDATA%\ISEKAI link, and wherever the key and the sign-in were made.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$service = 'IsekaiCompanionHelper'
$dir = Join-Path $env:ProgramFiles 'ISEKAI Companion'
$exe = Join-Path $dir 'companion-helper.exe'

$running = Get-CimInstance Win32_Service -Filter "Name='$service'"
if ($running) {
    # Which closes the tunnel, if there is one, and is before its process ends.
    Stop-Service $service
    Wait-Process -Id $running.ProcessId -Timeout 30 -ErrorAction SilentlyContinue
    sc.exe delete $service | Out-Null
    if ($LASTEXITCODE) { throw 'the service was not deleted' }
}
if (Test-Path $exe) {
    # Its driver stays if another program uses that, such as a VPN.
    & $exe --clean-up
    if ($LASTEXITCODE) { Write-Warning "the driver was not removed" }
}
Remove-NetFirewallRule -Name $service -ErrorAction SilentlyContinue
$log = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ISEKAI Companion'
if (Test-Path $log) { Remove-Item -Recurse $log }
if (Test-Path $dir) { Remove-Item -Recurse $dir }
