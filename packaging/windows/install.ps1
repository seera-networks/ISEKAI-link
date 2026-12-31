<#
.SYNOPSIS
Install ISEKAI Companion's tunnel helper, as a service.

.DESCRIPTION
Run as an administrator. Installing again replaces the helper and keeps its
configuration. uninstall.ps1 undoes all of it.

.PARAMETER From
Where companion-helper.exe and wintun.dll are.

.PARAMETER User
Who may have a tunnel. This and the next are for a first install. After that,
"C:\Program Files\ISEKAI Companion\helper.toml" says so.

.PARAMETER HostName
Real host names that a tunnel may answer for, to every user of this machine.
Those under isekai.internal need no mention.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $From,
    [string[]] $User,
    [string[]] $HostName
)
$ErrorActionPreference = 'Stop'

$service = 'IsekaiCompanionHelper'
# **Where only administrators can write**, as all that is in it runs as SYSTEM.
$dir = Join-Path $env:ProgramFiles 'ISEKAI Companion'
$exe = Join-Path $dir 'companion-helper.exe'
$config = Join-Path $dir 'helper.toml'

foreach ($file in 'companion-helper.exe', 'wintun.dll') {
    if (-not (Test-Path (Join-Path $From $file))) { throw "there is no $file in $From" }
}

$running = Get-CimInstance Win32_Service -Filter "Name='$service'"
if ($running) {
    Stop-Service $service
    # Which is before its process ends, and lets go of the files.
    Wait-Process -Id $running.ProcessId -Timeout 30 -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item (Join-Path $From 'companion-helper.exe'), (Join-Path $From 'wintun.dll') $dir
# The C runtime, for a machine that has none. scripts/bundle-apps.ps1 puts it there.
$runtime = Join-Path $From 'vcruntime140.dll'
if (Test-Path $runtime) { Copy-Item $runtime $dir }
& $exe --version
if ($LASTEXITCODE) { throw "$exe does not run. Does this machine have vcruntime140.dll?" }

if (-not (Test-Path $config)) {
    $text = (& $exe --example-config) -join "`n"
    # In single quotes a backslash is one, and there can be no single quote.
    $quote = {
        if ($_ -notlike "*'*") { "'$_'" }
        else { '"' + $_.Replace('\', '\\').Replace('"', '\"') + '"' }
    }
    $users = ($User | ForEach-Object $quote) -join ', '
    $names = -join ($HostName | ForEach-Object $quote | ForEach-Object { "`n  $_," })
    if ($User) { $text = $text.Replace("`nusers = []", "`nusers = [$users]") }
    if ($HostName) { $text = $text.Replace("`nnames = [", "`nnames = [$names") }
    # Not Set-Content: what that calls UTF-8 depends on the PowerShell.
    [IO.File]::WriteAllText($config, "$text`n")
} elseif ($User -or $HostName) {
    Write-Warning ("-User and -HostName were not used: $config is there already. " +
        "Change it, and then: Restart-Service $service")
}

# What the service says is in the Application log. Windows needs a file that has
# the text of its event, and that of EventCreate.exe is whatever was logged.
$log = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\ISEKAI Companion'
New-Item -Force $log | Out-Null
New-ItemProperty -Force $log EventMessageFile -PropertyType ExpandString `
    -Value '%SystemRoot%\System32\EventCreate.exe' | Out-Null
New-ItemProperty -Force $log TypesSupported -PropertyType DWord -Value 7 | Out-Null

# **For an application to hear that a UDP port is refused**, instead of waiting:
# Windows Firewall drops what says so. Nothing but that, and only from the range
# that tunnels are in.
Remove-NetFirewallRule -Name $service -ErrorAction SilentlyContinue
New-NetFirewallRule -Name $service -DisplayName 'ISEKAI Companion (port unreachable)' `
    -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 3:3 `
    -RemoteAddress 198.18.0.0/15 | Out-Null

if (-not (Get-Service $service -ErrorAction SilentlyContinue)) {
    New-Service $service -DisplayName 'ISEKAI Companion helper' -StartupType Automatic `
        -Description "Opens ISEKAI Companion's tunnel for the users named in $config" `
        -BinaryPathName "`"$exe`" --service" | Out-Null
    # Should it crash, to remove the names it has left, and to be asked again.
    sc.exe failure $service reset= 3600 actions= restart/1000/restart/10000/restart/60000 | Out-Null
    if ($LASTEXITCODE) { throw 'the service was not told to start again after a crash' }
}
Start-Service $service
Get-Service $service
