$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "agent\dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

docker build -f (Join-Path $root "agent\Dockerfile.build") -t strikehound-agent-build (Join-Path $root "agent")
if ($LASTEXITCODE -ne 0) { throw "agent build failed" }

$cid = docker create strikehound-agent-build
try {
    docker cp "${cid}:/out/strikehound-agent.exe" (Join-Path $dist "strikehound-agent.exe")
    if ($LASTEXITCODE -ne 0) { throw "docker cp failed" }
} finally {
    docker rm $cid | Out-Null
}

Write-Host "built $dist\strikehound-agent.exe"