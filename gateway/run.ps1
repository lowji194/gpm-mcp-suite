$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (!(Test-Path $Python)) { throw "Python virtual environment not found. Run install.ps1 first." }
& $Python -m uvicorn app:app --host 127.0.0.1 --port 9496 --log-level info
