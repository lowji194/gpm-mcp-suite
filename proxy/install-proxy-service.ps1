#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "D:\Drive\gpm-close-proxy",
    [string]$WinSwPath = "$PSScriptRoot\GPMLoginCDPCloseProxy.exe"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir "logs") | Out-Null

Copy-Item (Join-Path $PSScriptRoot "gpm_close_proxy.py") (Join-Path $InstallDir "gpm_close_proxy.py") -Force
Copy-Item (Join-Path $PSScriptRoot "GPMLoginCDPCloseProxy.xml") (Join-Path $InstallDir "GPMLoginCDPCloseProxy.xml") -Force

$TargetExe = Join-Path $InstallDir "GPMLoginCDPCloseProxy.exe"
if (-not (Test-Path $TargetExe)) {
    if (Test-Path $WinSwPath) {
        Copy-Item $WinSwPath $TargetExe -Force
    } else {
        throw "WinSW binary not found. Place WinSW-x64.exe as $TargetExe before running install."
    }
}

& $TargetExe install
& $TargetExe start
Get-Service GPMLoginCDPCloseProxy | Format-Table -AutoSize Name, Status, StartType
