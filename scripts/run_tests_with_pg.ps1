$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Output "=== SecureVault Full Test Runner (Live PostgreSQL 18 + Migrations + Pytest + Frontend Build) ==="
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "logs") | Out-Null

$pgProc = $null
& pg_isready -h 127.0.0.1 -p 5432 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    $stalePid = Join-Path $RootDir "postgres_data\postmaster.pid"
    if (Test-Path $stalePid) { Remove-Item -Force $stalePid -ErrorAction SilentlyContinue }

    $pgProc = Start-Process -FilePath "postgres.exe" `
        -ArgumentList "-D", "postgres_data", "-p", "5432" `
        -WorkingDirectory $RootDir `
        -RedirectStandardOutput "$RootDir\logs\postgres_test_out.log" `
        -RedirectStandardError "$RootDir\logs\postgres_test_err.log" `
        -PassThru -WindowStyle Hidden

    $pgReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        & pg_isready -h 127.0.0.1 -p 5432 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $pgReady) { throw "PostgreSQL 18 failed to start" }
    Write-Output "[OK] PostgreSQL 18 started on 127.0.0.1:5432"
}

try {
    Push-Location "$RootDir\backend"
    & "$RootDir\backend\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Alembic upgrade head failed" }
    Write-Output "[OK] Alembic migrations applied to head."

    & "$RootDir\backend\.venv\Scripts\pytest.exe"
    if ($LASTEXITCODE -ne 0) { throw "Backend pytest failed" }
    Pop-Location

    Push-Location "$RootDir\frontend"
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw "Frontend typecheck failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
    Pop-Location

    Write-Output "=== ALL BACKEND & FRONTEND CHECKS PASSED ==="
}
finally {
    if ($pgProc) {
        & pg_ctl -D "$RootDir\postgres_data" stop -m fast 2>&1 | Out-Null
        if (-not $pgProc.HasExited) { Stop-Process -Id $pgProc.Id -Force -ErrorAction SilentlyContinue }
        Write-Output "[CLEANUP] Stopped PostgreSQL 18."
    }
}
