$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Output "=== SecureVault Phase 1 End-to-End Verification ==="

# 1. Ensure local .env exists with cryptographically generated secrets
if (-not (Test-Path ".env")) {
    $jwtSecret = & "$RootDir\backend\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_hex(32))"
    $mfaKey = & "$RootDir\backend\.venv\Scripts\python.exe" -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
    $envContent = Get-Content ".env.example" -Raw
    $envContent = $envContent -replace "CHANGE_ME_GENERATE_64_CHAR_HEX_SECRET", $jwtSecret
    $envContent = $envContent -replace "CHANGE_ME_GENERATE_32_BYTE_BASE64_KEY", $mfaKey
    $envContent = $envContent -replace "CHANGE_ME_STRONG_DB_PASSWORD", "securevault_dev_change_me"
    Set-Content -Path ".env" -Value $envContent -Encoding UTF8
    Write-Output "[OK] Generated local .env with random cryptographic secrets."
}

# 2. Start local PostgreSQL 18 directly via Start-Process (avoids pg_ctl stdout pipe hang on Windows)
New-Item -ItemType Directory -Force -Path (Join-Path $RootDir "logs") | Out-Null
$pgProc = $null
$apiProc = $null
$webProc = $null

$pgCheck = & pg_isready -h 127.0.0.1 -p 5432 2>&1
if ($LASTEXITCODE -ne 0) {
    $stalePid = Join-Path $RootDir "postgres_data\postmaster.pid"
    if (Test-Path $stalePid) {
        Remove-Item -Force $stalePid -ErrorAction SilentlyContinue
    }
    $pgProc = Start-Process -FilePath "postgres.exe" `
        -ArgumentList "-D", "postgres_data", "-p", "5432" `
        -WorkingDirectory $RootDir `
        -RedirectStandardOutput "$RootDir\logs\postgres_out.log" `
        -RedirectStandardError "$RootDir\logs\postgres_err.log" `
        -PassThru -WindowStyle Hidden

    $pgReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        & pg_isready -h 127.0.0.1 -p 5432 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $pgReady) { throw "PostgreSQL 18 did not become ready on 127.0.0.1:5432" }
    Write-Output "[OK] Started local PostgreSQL 18 server on 127.0.0.1:5432."
} else {
    Write-Output "[OK] Reusing running PostgreSQL server on 127.0.0.1:5432."
}

try {
    # 3. Bootstrap securevault_app role and securevault database
    $env:PGPASSWORD = "securevault_dev_change_me"
    $roleExists = (& psql -h 127.0.0.1 -p 5432 -U postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname='securevault_app';")
    if (("$roleExists").Trim() -ne "1") {
        & psql -h 127.0.0.1 -p 5432 -U postgres -c "CREATE ROLE securevault_app WITH LOGIN PASSWORD 'securevault_dev_change_me';" | Out-Null
        Write-Output "[OK] Created PostgreSQL role securevault_app."
    }
    $dbExists = (& psql -h 127.0.0.1 -p 5432 -U postgres -tAc "SELECT 1 FROM pg_database WHERE datname='securevault';")
    if (("$dbExists").Trim() -ne "1") {
        & psql -h 127.0.0.1 -p 5432 -U postgres -c "CREATE DATABASE securevault OWNER securevault_app;" | Out-Null
        Write-Output "[OK] Created PostgreSQL database securevault."
    }
    & psql -h 127.0.0.1 -p 5432 -U postgres -d securevault -c "CREATE EXTENSION IF NOT EXISTS pgcrypto; GRANT ALL PRIVILEGES ON SCHEMA public TO securevault_app;" | Out-Null

    # 4. Run Alembic migration 0001_initial_bootstrap
    Push-Location "$RootDir\backend"
    & "$RootDir\backend\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Alembic upgrade head failed" }
    Write-Output "[OK] Applied Alembic migration to head."
    Pop-Location

    # 5. Start FastAPI backend
    $apiProc = Start-Process -FilePath "$RootDir\backend\.venv\Scripts\python.exe" `
        -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
        -WorkingDirectory "$RootDir\backend" `
        -RedirectStandardOutput "$RootDir\logs\api_out.log" `
        -RedirectStandardError "$RootDir\logs\api_err.log" `
        -PassThru -WindowStyle Hidden

    # 6. Start Vite React frontend
    $webProc = Start-Process -FilePath "npm.cmd" `
        -ArgumentList "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173" `
        -WorkingDirectory "$RootDir\frontend" `
        -RedirectStandardOutput "$RootDir\logs\web_out.log" `
        -RedirectStandardError "$RootDir\logs\web_err.log" `
        -PassThru -WindowStyle Hidden

    # Wait for FastAPI
    $apiReady = $false
    for ($i = 0; $i -lt 40; $i++) {
        try {
            $r = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2
            if ($r.status -eq "ok") { $apiReady = $true; break }
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $apiReady) { throw "FastAPI backend did not become ready on port 8000" }
    Write-Output "[OK] FastAPI backend is live on http://127.0.0.1:8000"

    # Wait for Vite frontend
    $webReady = $false
    for ($i = 0; $i -lt 40; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:5173/" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200 -and $resp.Content -match "SecureVault") { $webReady = $true; break }
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $webReady) { throw "React Vite frontend did not become ready on port 5173" }
    Write-Output "[OK] React Vite frontend is live on http://127.0.0.1:5173"

    # 7. Verify Frontend -> Backend communication through Vite proxy & live PostgreSQL data
    $sysHealth = Invoke-RestMethod -Uri "http://127.0.0.1:5173/api/v1/health/system" -TimeoutSec 5
    Write-Output "[VERIFY] Proxied /api/v1/health/system => status=$($sysHealth.status), pg=$($sysHealth.dependencies.postgresql.status), alembic=$($sysHealth.dependencies.postgresql.alembic_revision), redis=$($sysHealth.dependencies.redis.status), aws_s3=$($sysHealth.dependencies.aws_s3.status)"

    if ($sysHealth.dependencies.postgresql.status -ne "connected") {
        throw "PostgreSQL did not report connected via /api/v1/health/system"
    }
    if ($sysHealth.dependencies.postgresql.alembic_revision -ne "0001_initial_bootstrap") {
        throw "Unexpected Alembic revision: $($sysHealth.dependencies.postgresql.alembic_revision)"
    }

    $pubSettings = Invoke-RestMethod -Uri "http://127.0.0.1:5173/api/v1/system/settings/public" -TimeoutSec 5
    Write-Output "[VERIFY] Proxied /api/v1/system/settings/public => source=$($pubSettings.source), count=$($pubSettings.count)"
    if ($pubSettings.count -lt 2) {
        throw "Expected >= 2 seeded rows in system_settings, got $($pubSettings.count)"
    }

    # 8. Run pytest against live PostgreSQL
    Push-Location "$RootDir\backend"
    & "$RootDir\backend\.venv\Scripts\pytest.exe"
    if ($LASTEXITCODE -ne 0) { throw "Pytest failed" }
    Pop-Location

    Write-Output "=== PHASE 1 VERIFICATION PASSED ==="
}
finally {
    if ($webProc -and -not $webProc.HasExited) { Stop-Process -Id $webProc.Id -Force -ErrorAction SilentlyContinue }
    if ($apiProc -and -not $apiProc.HasExited) { Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue }
    if ($pgProc) {
        & pg_ctl -D "$RootDir\postgres_data" stop -m fast 2>&1 | Out-Null
        if (-not $pgProc.HasExited) { Stop-Process -Id $pgProc.Id -Force -ErrorAction SilentlyContinue }
        Write-Output "[CLEANUP] Stopped local PostgreSQL 18 server."
    }
}
