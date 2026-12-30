$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "logs") | Out-Null

Write-Output "=== Starting SecureVault Local Stack ==="

# 1. Start local PostgreSQL 18 on 127.0.0.1:5432
& "C:\Program Files\PostgreSQL\18\bin\pg_isready.exe" -h 127.0.0.1 -p 5432 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    $stalePid = Join-Path $RootDir "postgres_data\postmaster.pid"
    if (Test-Path $stalePid) {
        Remove-Item -Force $stalePid -ErrorAction SilentlyContinue
    }
    Start-Process -FilePath "C:\Program Files\PostgreSQL\18\bin\postgres.exe" `
        -ArgumentList "-D", "postgres_data", "-p", "5432" `
        -WorkingDirectory $RootDir `
        -RedirectStandardOutput "$RootDir\logs\postgres_out.log" `
        -RedirectStandardError "$RootDir\logs\postgres_err.log" `
        -WindowStyle Hidden

    $pgReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        & "C:\Program Files\PostgreSQL\18\bin\pg_isready.exe" -h 127.0.0.1 -p 5432 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $pgReady) { throw "PostgreSQL 18 failed to start on 127.0.0.1:5432" }
    Write-Output "[OK] PostgreSQL 18 started on 127.0.0.1:5432"
} else {
    Write-Output "[OK] PostgreSQL 18 already running on 127.0.0.1:5432"
}

# 2. Ensure Alembic migrations are up to date
Push-Location "$RootDir\backend"
& "$RootDir\backend\.venv\Scripts\alembic.exe" upgrade head
if ($LASTEXITCODE -ne 0) { throw "Alembic upgrade head failed" }
Pop-Location
Write-Output "[OK] Alembic migrations up to date"

# 3. Start Redis in WSL Ubuntu on port 6379
$redisPing = & wsl -d Ubuntu -- redis-cli ping 2>&1
if ("$redisPing".Trim() -ne "PONG") {
    Start-Process -FilePath "wsl.exe" `
        -ArgumentList "-d", "Ubuntu", "-u", "root", "--", "bash", "-c", "service redis-server stop >/dev/null 2>&1 || true; exec redis-server --bind 0.0.0.0 --protected-mode no --port 6379 --daemonize no" `
        -WindowStyle Hidden
    Start-Sleep -Seconds 2
}
$redisPing = & wsl -d Ubuntu -- redis-cli ping 2>&1
if ("$redisPing".Trim() -eq "PONG") {
    Write-Output "[OK] Redis broker running on localhost:6379 (WSL Ubuntu)"
} else {
    Write-Warning "Redis failed to start in WSL Ubuntu."
}

# 4. Start FastAPI backend if not already listening on 8000
$apiRunning = $false
try {
    $r = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2
    if ($r.status -eq "ok") { $apiRunning = $true }
} catch {}

if (-not $apiRunning) {
    Start-Process -FilePath "$RootDir\backend\.venv\Scripts\python.exe" `
        -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
        -WorkingDirectory "$RootDir\backend" `
        -RedirectStandardOutput "$RootDir\logs\api_out.log" `
        -RedirectStandardError "$RootDir\logs\api_err.log" `
        -WindowStyle Hidden
    Write-Output "[OK] FastAPI backend starting on http://127.0.0.1:8000"
} else {
    Write-Output "[OK] FastAPI backend already running on http://127.0.0.1:8000"
}

# 5. Start Vite frontend if not already listening on 5173
$webRunning = $false
try {
    $resp = Invoke-WebRequest -Uri "http://localhost:5173/" -UseBasicParsing -TimeoutSec 2
    if ($resp.StatusCode -eq 200) { $webRunning = $true }
} catch {}

if (-not $webRunning) {
    Start-Process -FilePath "npm.cmd" `
        -ArgumentList "run", "dev", "--", "--port", "5173" `
        -WorkingDirectory "$RootDir\frontend" `
        -RedirectStandardOutput "$RootDir\logs\web_out.log" `
        -RedirectStandardError "$RootDir\logs\web_err.log" `
        -WindowStyle Hidden
    Write-Output "[OK] Vite frontend starting on http://localhost:5173"
} else {
    Write-Output "[OK] Vite frontend already running on http://localhost:5173"
}

Write-Output "=== SecureVault Local Stack Ready: http://localhost:5173/status ==="
