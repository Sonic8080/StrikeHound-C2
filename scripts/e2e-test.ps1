# End-to-end smoke test against a running compose stack.
#   pwsh scripts/e2e-test.ps1            (or powershell -ExecutionPolicy Bypass -File ...)
# Creates a TLS listener, builds a payload for 127.0.0.1, saves the artifact and
# prints the session table. Exits non-zero on the first failed step.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"
$base = "http://127.0.0.1:8080"

function Read-Env([string]$path) {
    # No -match here: under some PowerShell 5.1 locales the case-insensitive
    # regex cannot match an ASCII "I" against [A-Za-z], so ADMIN_USER parsed
    # as missing.
    $map = @{}
    foreach ($line in Get-Content -LiteralPath $path) {
        $trim = $line.Trim()
        if ($trim.Length -eq 0 -or $trim[0] -eq '#') { continue }
        $eq = $trim.IndexOf('=')
        if ($eq -lt 1) { continue }
        $key = $trim.Substring(0, $eq).Trim()
        $ok = $key.Length -gt 0
        foreach ($ch in $key.ToCharArray()) {
            if (-not ([char]::IsLetterOrDigit($ch) -or $ch -eq '_')) { $ok = $false; break }
        }
        if ($ok) { $map[$key] = $trim.Substring($eq + 1).Trim() }
    }
    return $map
}

function Wait-Health([int]$seconds = 90) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-RestMethod -Uri "$base/api/health" -TimeoutSec 3
            if ($r.ok) { return $r }
        } catch {
            Start-Sleep -Seconds 2
        }
    }
    throw "core did not become healthy within $seconds s"
}

if (-not (Test-Path $envFile)) { throw ".env missing - run scripts/bootstrap.ps1 first" }
$cfg = Read-Env $envFile
$user = $cfg["ADMIN_USER"]
$pass = $cfg["ADMIN_PASS"]

Write-Host "[1/6] health"
$health = Wait-Health
Write-Host "      service=$($health.service) version=$($health.version)"

Write-Host "[2/6] login as $user"
$login = Invoke-RestMethod -Method Post -Uri "$base/api/auth/login" `
    -ContentType "application/json" `
    -Body (@{ username = $user; password = $pass } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.token)" }

Write-Host "[3/6] ensure tls listener on 8443"
$listeners = (Invoke-RestMethod -Uri "$base/api/listeners" -Headers $headers).listeners
$tls = $listeners | Where-Object { $_.kind -eq "tls" -and $_.bind_port -eq 8443 } | Select-Object -First 1
if (-not $tls) {
    $body = @{
        name          = "tls-8443"
        kind          = "tls"
        bind_host     = "0.0.0.0"
        bind_port     = 8443
        callback_host = "127.0.0.1"
        autostart     = $true
    } | ConvertTo-Json
    $created = Invoke-RestMethod -Method Post -Uri "$base/api/listeners" -Headers $headers `
        -ContentType "application/json" -Body $body
    if ($created.warning) { throw "listener bind failed: $($created.warning)" }
    $tls = $created.listener
} elseif (-not $tls.running) {
    $tls = (Invoke-RestMethod -Method Post -Uri "$base/api/listeners/$($tls.id)/start" -Headers $headers).listener
}
Write-Host "      $($tls.name) $($tls.bind_host):$($tls.bind_port) status=$($tls.status)"

Write-Host "[4/6] ensure tcp listener on 4445"
$tcp = $listeners | Where-Object { $_.kind -eq "tcp" -and $_.bind_port -eq 4445 } | Select-Object -First 1
if (-not $tcp) {
    $body = @{
        name      = "tcp-4445"
        kind      = "tcp"
        bind_host = "0.0.0.0"
        bind_port = 4445
        autostart = $true
    } | ConvertTo-Json
    $created = Invoke-RestMethod -Method Post -Uri "$base/api/listeners" -Headers $headers `
        -ContentType "application/json" -Body $body
    if ($created.warning) { throw "listener bind failed: $($created.warning)" }
    $tcp = $created.listener
} elseif (-not $tcp.running) {
    $tcp = (Invoke-RestMethod -Method Post -Uri "$base/api/listeners/$($tcp.id)/start" -Headers $headers).listener
}
Write-Host "      $($tcp.name) $($tcp.bind_host):$($tcp.bind_port) status=$($tcp.status)"

Write-Host "[5/6] build payload"
$build = @{
    name      = "lab-smoke"
    endpoints = @(
        @{ kind = "https"; host = "127.0.0.1"; port = 8443; path = "/api/v2/beacon"; tls = $true },
        @{ kind = "wss";   host = "127.0.0.1"; port = 8443; path = "/ws";            tls = $true },
        @{ kind = "tcp";   host = "127.0.0.1"; port = 4445; path = "";               tls = $false }
    )
    sleep      = 3
    jitter     = 10
    kill_date  = 0
    tls_verify = $false
} | ConvertTo-Json -Depth 6
$built = Invoke-RestMethod -Method Post -Uri "$base/api/payloads" -Headers $headers `
    -ContentType "application/json" -Body $build
$p = $built.payload
Write-Host "      tag=$($p.tag) size=$($p.size) sha256=$($p.sha256.Substring(0,16))..."

$outDir = Join-Path $root "data\builds"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$exe = Join-Path $outDir "$($p.name)-$($p.tag).exe"
Invoke-WebRequest -Uri "$base$($p.download)" -Headers $headers -OutFile $exe -UseBasicParsing
Write-Host "      saved $exe ($((Get-Item $exe).Length) bytes)"

Write-Host "[6/6] sessions"
$sessions = (Invoke-RestMethod -Uri "$base/api/sessions" -Headers $headers).sessions
if (-not $sessions -or $sessions.Count -eq 0) {
    Write-Host "      no sessions yet"
} else {
    $sessions | Format-Table sid, hostname, username, integrity, transport, pid, online -AutoSize | Out-String | Write-Host
}

Write-Host ""
Write-Host "next: run $exe on the target, then:"
Write-Host "  Invoke-RestMethod -Uri $base/api/sessions -Headers @{Authorization='Bearer <token>'}"
Write-Host ""
Write-Host "panel  http://127.0.0.1:8082  ($user)"
