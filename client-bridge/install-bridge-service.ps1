#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "C:\ProgramData\GPM-FPlus-Bridge",
    [string]$RemoteApiUrl = "https://win-gpm.tail979fc8.ts.net",
    [string]$RemoteCdpHost = "100.83.164.91"
)

$ErrorActionPreference = "Stop"
$PyExe = (Get-Command python).Source
New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir "logs") | Out-Null

Copy-Item (Join-Path $PSScriptRoot "gpm_fplus_bridge.py") (Join-Path $InstallDir "gpm_fplus_bridge.py") -Force
$xml = Get-Content (Join-Path $PSScriptRoot "GPMFPlusBridge.xml") -Raw
$xml = $xml.Replace("PYTHON_EXE_PLACEHOLDER", $PyExe)
Set-Content -Path (Join-Path $InstallDir "GPMFPlusBridge.xml") -Value $xml -Encoding UTF8

$ExePath = Join-Path $InstallDir "GPMFPlusBridge.exe"
if (-not (Test-Path $ExePath)) {
    throw "Missing WinSW binary at $ExePath"
}

$existing = Get-Service -Name "GPMFPlusBridge" -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -eq "Running") { & $ExePath stop | Out-Null }
    & $ExePath uninstall | Out-Null
    Start-Sleep -Seconds 1
}

& $ExePath install
& $ExePath start
Get-Service GPMFPlusBridge | Format-Table -AutoSize Name, Status, StartType
