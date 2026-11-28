param(
    [switch]$Install,
    [switch]$BuildOnly,
    [ValidateRange(1, 65535)][int]$Port
)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$previousPort = $env:GUARD_HTTP_PORT
Push-Location -LiteralPath $taskRoot
try {
    if ($PSBoundParameters.ContainsKey('Port')) { $env:GUARD_HTTP_PORT = [string]$Port }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Install Docker Desktop with Compose first'
    }
    docker compose version
    if ($LASTEXITCODE -ne 0) { throw 'Docker Compose 2.24+ is required' }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Start Docker Desktop and select Linux containers' }
    docker compose config --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Invalid Compose configuration' }
    if ($BuildOnly) {
        docker compose build console
        if ($LASTEXITCODE -ne 0) { throw 'Docker image build failed' }
    } else {
        # -Install remains accepted for compatibility; builds always run in Docker.
        docker compose up --build --detach --wait --wait-timeout 300
        if ($LASTEXITCODE -ne 0) { throw 'Docker startup failed; inspect docker compose logs --tail=100' }
        Write-Host 'IPv6 Guard is ready. Published address:'
        docker compose port console 8000
        if ($LASTEXITCODE -ne 0) { throw 'Could not determine the published port' }
    }
} finally {
    $env:GUARD_HTTP_PORT = $previousPort
    Pop-Location
}
