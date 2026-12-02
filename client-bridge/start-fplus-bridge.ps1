$ErrorActionPreference = "Stop"
$BridgeScript = Join-Path $PSScriptRoot "gpm_fplus_bridge.py"
$PyCmd = (Get-Command python).Source

$existing = Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like "*gpm_fplus_bridge.py*" }
if ($existing) {
    $existing | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
}

$cmd = "`"$PyCmd`" `"$BridgeScript`""
Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd } | Out-Null
Start-Sleep -Seconds 1
$up = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 9498 -State Listen -ErrorAction SilentlyContinue
if (-not $up) { throw "gpm_fplus_bridge failed to listen on 127.0.0.1:9498" }
Write-Host "GPM FPlus 2-Machine Bridge listening on http://127.0.0.1:9498 -> https://win-gpm.tail979fc8.ts.net"
