#requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$Health = Invoke-RestMethod "http://127.0.0.1:9496/healthz" -TimeoutSec 5
if ($Health.status -ne "ready") {
    $Health | ConvertTo-Json -Depth 4
    throw "Gateway is not ready. Configure .env and fixed password first."
}
Write-Host "Exposing only the OAuth MCP Gateway on public HTTPS port 8443." -ForegroundColor Yellow
Write-Host "GPM Login port 9495 is NOT exposed."
tailscale funnel --bg --https=8443 http://127.0.0.1:9496
tailscale funnel status
