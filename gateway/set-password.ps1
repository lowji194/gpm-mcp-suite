$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (!(Test-Path $Python)) { throw "Gateway is not installed. Run install.ps1 first." }
$env:GPM_GATEWAY_ENV = Join-Path $Root ".env"
& $Python (Join-Path $Root "set_password.py")
if ($LASTEXITCODE -ne 0) { throw "Password setup failed." }
