$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root ".env"

if ((Test-Path -LiteralPath $envPath) -and (Get-Item -LiteralPath $envPath).Length -gt 0) {
    Write-Host ".env already populated - not overwritten"
    exit 0
}

function New-Secret([int]$bytes = 32) {
    $buf = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
    return -join ($buf | ForEach-Object { $_.ToString("x2") })
}

$adminPass = New-Secret 12
$content = @"
ADMIN_USER=admin
ADMIN_PASS=$adminPass
JWT_SECRET=$(New-Secret 32)
MCP_API_KEY=$(New-Secret 24)
AGENT_TEMPLATE=/data/templates/strikehound-agent.exe
DEV_CORS=0
BIND_ADDR=127.0.0.1
LISTENER_BIND=0.0.0.0
"@

[IO.File]::WriteAllText($envPath, $content, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "wrote $envPath"
Write-Host ""
Write-Host "panel     http://127.0.0.1:8082"
Write-Host "operator  admin / $adminPass"
Write-Host "listeners 8443-8452 (tls) / 4445-4454 (tcp) on all interfaces"
Write-Host ""
Write-Host "next: docker compose up --build -d"
