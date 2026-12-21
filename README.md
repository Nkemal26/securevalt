# SecureVault — Intelligent Zero-Knowledge Cloud Backup, Cybersecurity & Disaster Recovery

SecureVault is a standalone, multi-tenant, **zero-knowledge** cloud backup, cybersecurity monitoring, and disaster recovery platform built for both **individuals** and **organizations**.

## Core Security Guarantees

- **Zero-Knowledge Encryption**: Files are compressed and encrypted client-side using **AES-256-GCM** with unique 96-bit nonces and strict canonical AAD before leaving the device.
- **No Plaintext Keys on Server**: The FastAPI backend, PostgreSQL database, Redis broker, AWS S3, AWS KMS, and Platform Super Admins never receive plaintext user encryption keys or plaintext file contents.
- **Multi-Tenant Isolation**: Enforced at both the application RBAC/ABAC layer and the PostgreSQL Row-Level Security (RLS) layer.
- **Tamper-Evident Accountability**: Hash-chained and Ed25519-signed audit logs with externally anchored checkpoints.
- **No Mock Operational Data**: Every diagnostic, database query, backup job, cloud upload, and threat detection is backed by real services and honest status reporting.

## Architecture & Documentation

- [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md)
- [Database Design & ERD](docs/database/DATABASE_DESIGN.md)
- [Zero-Knowledge Encryption Design](docs/security/ENCRYPTION_DESIGN.md)
- [Key Management & Recovery Protocol](docs/security/KEY_MANAGEMENT.md)
- [Threat Model](docs/security/THREAT_MODEL.md)
- [Security Architecture](docs/security/SECURITY_ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Project Status & Phase Tracker](PROJECT_STATUS.md)

## Repository Structure

```text
securevault/
├── frontend/        # React + TypeScript + Vite + Tailwind CSS web platform
├── backend/         # FastAPI + SQLAlchemy + Alembic + PostgreSQL + Redis + Celery
├── desktop/         # Tauri 2 + React + Rust Windows backup agent
├── infrastructure/  # Dockerfiles, AWS Terraform IaC, monitoring configs
├── ai-models/       # Datasets, training, evaluation & versioned ML models
├── docs/            # Architecture, security, database, deployment & testing docs
├── scripts/         # Operational and verification scripts
├── docker-compose.yml
└── .env.example
```

## Quick Start (Local Development)

### Option 1: Docker Compose (Recommended)

1. Copy the environment template and generate strong local secrets:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Start PostgreSQL, Redis, FastAPI backend, Celery worker, and React frontend:
   ```powershell
   docker compose up --build
   ```
3. Run database migrations:
   ```powershell
   docker compose exec backend alembic upgrade head
   ```
4. Access the application:
   - **Web Platform**: http://localhost:5173
   - **Backend OpenAPI Docs**: http://localhost:8000/api/docs
   - **Live System Health**: http://localhost:8000/api/v1/health/system

### Option 2: Native Local Execution (Windows PowerShell)

#### 1. Backend (FastAPI + Alembic)
```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

#### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```

#### 3. Run Automated Tests
```powershell
cd backend
.\.venv\Scripts\pytest
```

## AWS Configuration Notice

AWS S3, S3 Versioning, Object Lock, and Cross-Region Replication require real AWS credentials and bucket configuration in `.env` (or IAM roles in ECS Fargate). SecureVault never fakes AWS uploads; when AWS credentials are absent, the health endpoint and storage services explicitly report `aws_s3: not_configured`.
