<#
.SYNOPSIS
Make the installer of ISEKAI Companion for Windows, an MSI.

.DESCRIPTION
From a directory that has all of it, as scripts/bundle-apps.ps1 and
scripts/fetch-wintun.ps1 make one. What is installed, and how, is in
packaging/windows/companion.wxs.

Needs a .NET SDK, and fetches the WiX Toolset with it. **WiX 5 and not a later
one**: from 6 on its builds come with a fee for those who earn money with them.

.EXAMPLE
scripts/build-msi.ps1 rust/target/dist/companion rust/target/dist/isekai-companion.msi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $From,
    [Parameter(Mandatory = $true)][string] $Out
)
$ErrorActionPreference = 'Stop'

$wix = '5.0.2'
$root = Split-Path -Parent $PSScriptRoot
$From = (Resolve-Path $From).Path
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
foreach ($file in 'companion-helper.exe', 'isekai-companion.exe', 'portal-client.exe',
    'msquic.dll', 'vcruntime140.dll', 'wintun.dll', 'wintun-LICENSE.txt') {
    if (-not (Test-Path (Join-Path $From $file))) { throw "there is no $file in $From" }
}
if ("$(& (Join-Path $From 'companion-helper.exe') --version)" -notmatch '(\d+\.\d+\.\d+)') {
    throw "companion-helper.exe does not say which version it is"
}
$version = $Matches[1]

# WiX and its extensions, kept for the next time, and apart from any other WiX.
$tools = Join-Path $root "rust/target/wix-$wix"
$exe = Join-Path $tools 'wix.exe'
if (-not (Test-Path $exe)) {
    # What is there without it is part of one, and dotnet does not install over
    # that: CI's cache of rust/target keeps its directories and not its files.
    if (Test-Path $tools) { Remove-Item -Recurse -Force $tools }
    New-Item -ItemType Directory -Force $tools | Out-Null
    dotnet tool install wix --version $wix --tool-path $tools
    if ($LASTEXITCODE) { throw 'WiX was not installed' }
}
# Extensions are looked for in the directory it is started in.
Push-Location $tools
try {
    $extensions = 'UI', 'Util', 'Firewall' | ForEach-Object { "WixToolset.$_.wixext" }
    foreach ($extension in $extensions) {
        if (Test-Path ".wix/extensions/$extension/$wix") { continue }
        & $exe extension add "$extension/$wix"
        if ($LASTEXITCODE) { throw "$extension was not installed" }
    }
    & $exe build (Join-Path $root 'packaging/windows/companion.wxs') -arch x64 `
        -ext $extensions[0] -ext $extensions[1] -ext $extensions[2] `
        -d "Version=$version" -d "From=$From" -pdbtype none -o $Out
    if ($LASTEXITCODE) { throw 'the MSI was not made' }
} finally {
    Pop-Location
}
Get-Item $Out | Format-Table Name, Length
