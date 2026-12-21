# SecureVault — System Architecture

> **Status**: Phase 1 Baseline Architecture Specification  
> **Project**: SecureVault — Intelligent Zero-Knowledge Cloud Backup, Cybersecurity and Disaster Recovery System

---

## 1. Architectural Vision

SecureVault is a standalone, multi-tenant, zero-knowledge cloud backup, cybersecurity monitoring, and disaster recovery platform supporting both **Individual** and **Organizational** accounts.

Its architecture enforces five foundational invariants:

1. **Zero-Knowledge Data Plane**: All user file contents are encrypted client-side (AES-256-GCM) prior to network transmission. The backend control plane handles authentication, authorization, metadata, encrypted key envelopes, pre-signed/proxied ciphertext transfers, job orchestration, AI telemetry analysis, and tamper-evident auditing without ever possessing plaintext user encryption keys.
2. **Strict Multi-Tenant Isolation**: Every tenant-scoped database table carries explicit ownership/tenant identifiers enforced at both the application authorization layer (RBAC + ABAC) and the database layer via **PostgreSQL Row-Level Security (RLS)**.
3. **Immutable & Resilient Cloud Storage**: Ciphertext chunks are stored in Amazon S3 with Versioning, optional Object Lock (Compliance/Governance mode after deliberate configuration), lifecycle policies, and Cross-Region Replication (CRR) for disaster recovery.
4. **Defense-in-Depth AI Threat Detection**: Privacy-conscious behavioral telemetry (file modification velocity, deletion/rename bursts, backup anomalies, authentication failures — never plaintext file content) feeds rule-based detectors and calibrated ML models (Isolation Forest, Random Forest, and evaluated Autoencoder) that preserve clean recovery points and trigger human-approved containment actions.
5. **Verifiable Accountability**: Security-critical and lifecycle events are written to a hash-chained, Ed25519-signed audit ledger with externally anchored checkpoints.

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Untrusted / Client Trust Boundary (Plaintext Exists ONLY Here)"]
        WebApp["Web Application\nReact + TypeScript + Vite\nWeb Crypto API"]
        DesktopApp["Windows Desktop Backup Agent\nTauri 2 + React + Rust Core\nLocal FS Watcher + AES-256-GCM"]
    end

    subgraph Edge["Edge & Network Security"]
        WAF["AWS WAF + TLS 1.3 Termination\nRate Limiting & Security Headers"]
    end

    subgraph ControlPlane["Backend Control Plane (Zero-Knowledge — Ciphertext & Metadata Only)"]
        API["FastAPI Application\nREST API v1 + WebSockets\nRBAC/ABAC + Validation"]
        Worker["Celery Workers\nBackup Verification, AI Scoring,\nNotifications, Report Export"]
        AI["AI Threat Detection Engine\nRule Engine + Isolation Forest\n+ Random Forest + Evaluator"]
    end

    subgraph DataLayer["State & Messaging Layer"]
        PG[("PostgreSQL 16/18\nNormalized Metadata + RLS\nHash-Chained Audit Ledger")]
        Redis[("Redis 7\nSessions, Rate Limits,\nCelery Broker, Pub/Sub")]
    end

    subgraph CloudStorage["AWS Distributed Storage & DR Infrastructure"]
        S3Primary[("Amazon S3 Primary\nEncrypted Chunks\nVersioning + Object Lock")]
        S3Replica[("Amazon S3 DR Replica\nCross-Region Replication\nIsolated Recovery Account")]
        Secrets["AWS Secrets Manager & KMS\nInfra Secrets Only\n(Never Customer DEKs)"]
        Observability["CloudWatch + CloudTrail + SNS"]
    end

    WebApp -- "TLS 1.3 (Auth, Metadata, Envelopes)" --> WAF
    DesktopApp -- "TLS 1.3 (Device Auth, Telemetry, Jobs)" --> WAF
    WAF --> API
    WebApp -. "TLS 1.3 Presigned Multipart\n(Encrypted Chunks Only)" .-> S3Primary
    DesktopApp -. "TLS 1.3 Presigned Multipart\n(Encrypted Chunks Only)" .-> S3Primary

    API --> PG
    API --> Redis
    API --> S3Primary
    API --> Secrets

    Redis --> Worker
    Worker --> PG
    Worker --> AI
    Worker --> S3Primary
    Worker --> Observability

    S3Primary -- "CRR" --> S3Replica
```

---

## 3. Component Responsibilities

### 3.1 Web Application (`frontend/`)
- **Stack**: React 18, TypeScript, Vite, Tailwind CSS, React Router, TanStack Query, Zustand, Recharts, Web Crypto API.
- **Role**: Multi-role enterprise web portal supporting Individual Users, Organization Owners, Organization Administrators, Backup Administrators, Security Administrators, Auditors, and Platform Super Admins.
- **Client-Side Cryptography**: Performs Argon2id key derivation (WASM/audited JS library), AES-256-GCM file encryption/decryption, X25519/Ed25519 key envelope wrapping for sharing, and SHA-256 integrity verification locally in the browser.

### 3.2 Windows Desktop Backup Agent (`desktop/`)
- **Stack**: Tauri 2 + React + TypeScript UI with a restricted **Rust** backup agent core (`desktop/backup-agent/`).
- **Role**: Authenticates and registers Windows endpoints with device-bound Ed25519/X25519 keys, monitors only explicitly authorized user folders via filesystem events, performs content-defined chunking (CDC), compresses before encryption, encrypts chunks locally with AES-256-GCM, queues backups offline when disconnected, supports resumable multipart uploads, emits privacy-conscious security telemetry, and restores/verifies files locally.

### 3.3 Backend API & Control Plane (`backend/`)
- **Stack**: Python 3.14, FastAPI, SQLAlchemy 2.0 (async/sync cleanly structured), Pydantic v2, Alembic, PostgreSQL, Redis, Celery, WebSockets.
- **Modular Structure**:
  - `app/core/`: Settings, database engine/session + RLS context helpers, Redis client, logging, exception handlers, middleware (security headers, request IDs, rate limiting).
  - `app/security/`: Password hashing (Argon2id), JWT access tokens + rotating refresh tokens, TOTP MFA, recovery codes, WebAuthn/Passkey verification, RBAC/ABAC policy enforcement.
  - `app/models/` & `app/schemas/`: Normalized SQLAlchemy ORM models and strict Pydantic request/response contracts.
  - `app/services/` & `app/repositories/`: Domain logic separated from persistence queries.
  - `app/storage/`: Real AWS S3 (`boto3`) multipart upload orchestration, presigned URL generation, S3 Versioning/Object Lock metadata checks, storage quota accounting.
  - `app/backup/` & `app/recovery/`: Policy management, full/incremental/differential job tracking, recovery points, restoration workflow & cryptographic verification tracking.
  - `app/ai/`: Telemetry ingestion, feature extraction, Isolation Forest / Random Forest / Autoencoder scoring, rule engine, incident creation & response orchestration.
  - `app/audit/`: Hash-chained, Ed25519-signed audit logger, chain verifier, and external checkpoint exporter.
  - `app/notifications/`: In-app (WebSocket + DB) and SMTP/SES email notifications with user preferences.

### 3.4 AI Threat Detection Pipeline (`ai-models/` & `backend/app/ai/`)
- **Models**: Isolation Forest (unsupervised anomaly detection), Random Forest (supervised behavioral classification), optional PyTorch Autoencoder (evaluated empirically against baselines), combined with deterministic high-precision security rules.
- **Evaluation**: Precision, recall, F1-score, confusion matrices, and false-positive rates tracked per model version. Models never claim 100% accuracy and never destroy user recovery points automatically.

### 3.5 Cloud Infrastructure (`infrastructure/`)
- **Local Development**: Docker Compose running PostgreSQL, Redis, FastAPI backend, Celery worker, and React Vite frontend.
- **AWS Production (Terraform IaC)**: VPC with public/private subnets, ECS Fargate services, ECR repositories, RDS PostgreSQL (Multi-AZ, encrypted), ElastiCache Redis, SQS, S3 Primary + S3 Cross-Region Replica (Versioning, Object Lock, Lifecycle), IAM least-privilege roles, Secrets Manager, KMS, CloudWatch, CloudTrail, WAF, SNS.

---

## 4. Data Flow: Zero-Knowledge Backup & Restore

```mermaid
sequenceDiagram
    participant Agent as Desktop Agent / Web Client
    participant API as SecureVault FastAPI Backend
    participant DB as PostgreSQL (RLS)
    participant S3 as Amazon S3 (Encrypted Chunks)

    Note over Agent: 1. Read local file & run Content-Defined Chunking
    Note over Agent: 2. Compress chunk (if compressible)
    Note over Agent: 3. Generate DEK (or file-version DEK) & 96-bit CSPRNG nonce per chunk
    Note over Agent: 4. Encrypt chunk with AES-256-GCM + canonical AAD
    Note over Agent: 5. Compute tenant-keyed chunk fingerprint & ciphertext SHA-256
    Note over Agent: 6. Wrap DEK with User KEK (and optional Org Recovery PK)

    Agent->>API: POST /api/v1/backups/{job_id}/chunks/init (metadata, keyed hashes, wrapped DEK)
    API->>DB: Verify auth, tenant RLS, quota, and deduplication hits
    API->>S3: Generate short-lived presigned PUT URLs for missing chunks
    API-->>Agent: Return presigned URLs + deduplicated chunk references

    Agent->>S3: PUT encrypted chunk ciphertext directly over TLS 1.3
    S3-->>Agent: 200 OK (ETag + S3 VersionId)

    Agent->>API: POST /api/v1/backups/{job_id}/commit (chunk manifests, S3 versionIds, ciphertext hashes)
    API->>S3: HeadObject verify object existence & size/checksum
    API->>DB: Commit file_version, file_chunks, storage_objects, recovery_point, audit_log
    API-->>Agent: 201 Created (Recovery Point ID)
```

---

## 5. Implementation Roadmap (15 Controlled Phases)

| Phase | Scope | Primary Deliverables |
|---|---|---|
| **Phase 1** | Project Initialization & Architecture | Git repo, full directory structure, architecture/ERD/encryption/key-mgmt/threat-model docs, Docker Compose, FastAPI + React + PostgreSQL + Redis baseline, first Alembic migration, live verification, `PROJECT_STATUS.md` |
| **Phase 2** | Identity & Access Management | Auth (Argon2id), email verification, JWT + refresh rotation, TOTP MFA, recovery codes, WebAuthn/Passkeys, session management, login history, rate limiting, suspicious login detection, Auth UI |
| **Phase 3** | Organizations, Multi-Tenancy & RBAC/ABAC | Organizations, departments, invitations, member roles, quotas, PostgreSQL RLS enforcement, role-specific dashboards & tenant isolation tests |
| **Phase 4** | End-to-End Encryption Engine & Key Management | Client Web Crypto + Python/Rust reference verification suite, Argon2id KDF, AES-256-GCM chunked encryption + AAD, X25519/Ed25519 envelopes, key rotation, recovery key flows |
| **Phase 5** | AWS S3 Storage & Cloud Infrastructure | Real `boto3` S3 integration (multipart, presigned URLs, Versioning, Object Lock metadata, quotas, upload/download verification), Terraform AWS modules, DR documentation |
| **Phase 6** | File Management System | Folders, chunked encrypted upload/download, version history, search/filter, rename/delete/trash/restore, storage optimization & tenant-isolated deduplication |
| **Phase 7** | Windows Desktop Backup Agent | Tauri 2 + React + Rust backup agent: device registration, directory watcher, local CDC/compression/AES-256-GCM encryption, offline queue, background backups, restore |
| **Phase 8** | Automated Backup Engine | Full/incremental/differential policies, schedules, Celery workers, retries, interrupted upload recovery, backup verification, backup dashboard |
| **Phase 9** | Recovery & Disaster Resilience | Point-in-time recovery points, version restore, cryptographic integrity verification, recovery job tracking, DR procedures |
| **Phase 10** | AI-Powered Threat Detection | Telemetry ingestion, feature extraction, Isolation Forest + Random Forest + evaluated Autoencoder, rule engine, evaluation metrics, automated safe containment, AI dashboard |
| **Phase 11** | Security Operations Center & Immutable Audit | SOC incident dashboard, investigation workflow, hash-chained + Ed25519-signed audit logs, chain verification API & UI, checkpoint anchoring, notifications |
| **Phase 12** | Analytics, Reporting & Secure File Sharing | End-to-end encrypted sharing (X25519 envelopes, expiry, revocation, optional password), analytics dashboards, PDF & CSV report exports |
| **Phase 13** | Security Hardening | OWASP audit, CSP/HSTS/CORS hardening, SSRF/XSS/SQLi/tampering security test suite, dependency vulnerability checks, RLS penetration tests |
| **Phase 14** | Integration, E2E & Performance Testing | Full 15-step E2E lifecycle test suite, load/chunking benchmarks, `TESTING_REPORT.md` |
| **Phase 15** | Deployment & Final Verification | CI/CD GitHub Actions, production Dockerfiles, Terraform validation, complete user/admin/troubleshooting/deployment guides, final acceptance audit |
