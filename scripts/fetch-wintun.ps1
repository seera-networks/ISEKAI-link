<#
.SYNOPSIS
Fetch wintun.dll, the driver ISEKAI Companion's tunnel runs on.

.DESCRIPTION
It is not in this repository, and its licence lets it come with a program that
uses it: https://www.wintun.net. What is fetched has to be the very file named
here, as it is to run as SYSTEM.

.EXAMPLE
scripts/fetch-wintun.ps1 rust/target/release
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $OutDir,
    [ValidateSet('amd64', 'arm64')][string] $Arch = 'amd64'
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell draws its progress for longer than the download takes.
$ProgressPreference = 'SilentlyContinue'

$name = 'wintun-0.14.1'
$sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'

$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
New-Item -ItemType Directory $temp | Out-Null
try {
    $zip = Join-Path $temp "$name.zip"
    Invoke-WebRequest -UseBasicParsing "https://www.wintun.net/builds/$name.zip" -OutFile $zip
    $is = (Get-FileHash -Algorithm SHA256 $zip).Hash
    if ($is -ne $sha256) { throw "$name.zip is not the one expected: its SHA-256 is $is" }
    Expand-Archive $zip $temp
    New-Item -ItemType Directory -Force $OutDir | Out-Null
    Copy-Item "$temp/wintun/bin/$Arch/wintun.dll" $OutDir
    Copy-Item "$temp/wintun/LICENSE.txt" (Join-Path $OutDir 'wintun-LICENSE.txt')
} finally {
    Remove-Item -Recurse $temp
}
