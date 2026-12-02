#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$Root = "C:\ProgramData\GPM-OAuth-MCP-Gateway"
$WinSW = Join-Path $Root "winsw.exe"
$LogDir = Join-Path $Root "data\service-logs"
$TaskName = "WIN-GPM-OAuth-MCP-Gateway"
$ServiceName = "WIN-GPM-OAuth-MCP-Gateway"

if (!(Test-Path $WinSW)) { throw "winsw.exe not found at $WinSW" }
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# Stop old Scheduled Task if running
try {
    schtasks /End /TN $TaskName 2>$null | Out-Null
} catch {}
Start-Sleep -Seconds 1

# Stop any stray uvicorn on 9496 from the old task
Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object {
    $_.CommandLine -match "uvicorn\s+app:app" -and $_.CommandLine -match "9496"
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 1

# Install or reinstall Windows Service
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        & $WinSW stop | Out-Null
        Start-Sleep -Seconds 2
    }
    & $WinSW uninstall | Out-Null
    Start-Sleep -Seconds 1
}

& $WinSW install
& $WinSW start
Start-Sleep -Seconds 3

$svc = Get-Service -Name $ServiceName
if ($svc.Status -ne "Running") {
    throw "Service $ServiceName failed to reach Running state (current: $($svc.Status))"
}

$health = Invoke-RestMethod -TimeoutSec 5 "http://127.0.0.1:9496/healthz"
if ($health.status -ne "ready") {
    throw "Gateway healthz did not return ready"
}

# Remove old Scheduled Task now that the Windows Service is running and healthy
try {
    schtasks /Delete /TN $TaskName /F 2>$null | Out-Null
} catch {}

Write-Host "OK: Windows Service '$ServiceName' is $($svc.Status) and Gateway is $($health.status)." -ForegroundColor Green
