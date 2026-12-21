import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db
from app.models.files import FileChunk, FileVersion, StorageObject, VaultFile
from app.schemas.files import (
    ChunkUploadResponse,
    CommitFileRequest,
    CreateFolderRequest,
    DedupCheckRequest,
    DedupCheckResponse,
    FileRenameMoveRequest,
    FileVersionManifestPublic,
    ManifestChunkPublic,
    StorageAnalyticsPublic,
    VaultFilePublic,
)
from app.schemas.iam import MessageResponse
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access
from app.storage.chunk_store import (
    ChunkIntegrityError,
    load_encrypted_chunk,
    store_encrypted_chunk,
)

router = APIRouter(prefix="/files", tags=["Encrypted File Management & Deduplication"])

INDIVIDUAL_QUOTA_BYTES = 53_687_091_200  # 50 GiB


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _check_tenant_and_quota(
    db: Session,
    *,
    ctx: AuthContext,
    organization_id: Optional[uuid.UUID],
    required_permission: Optional[str] = None,
) -> tuple[int, bool]:
    """Validates tenant access (binding PostgreSQL RLS) and returns (quota_bytes, dedup_enabled)."""
    if organization_id is not None:
        org_ctx = require_org_access(
            db,
            user=ctx.user,
            organization_id=organization_id,
            required_permission=required_permission,
        )
        return org_ctx.organization.storage_quota_bytes, org_ctx.organization.dedup_enabled
    return INDIVIDUAL_QUOTA_BYTES, True


@router.post("/folders", response_model=VaultFilePublic, status_code=status.HTTP_201_CREATED)
def create_folder(
    payload: CreateFolderRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultFilePublic:
    _check_tenant_and_quota(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="files:manage"
    )
    if payload.parent_folder_id is not None:
        parent = db.execute(
            select(VaultFile).where(
                VaultFile.id == payload.parent_folder_id,
                VaultFile.is_folder.is_(True),
                VaultFile.is_deleted.is_(False),
            )
        ).scalar_one_or_none()
        if parent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Parent folder not found"
            )

    folder = VaultFile(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        parent_folder_id=payload.parent_folder_id,
        is_folder=True,
        display_name=payload.display_name,
        encrypted_name_b64=payload.encrypted_name_b64,
        mime_type="inode/directory",
    )
    db.add(folder)
    db.flush()
    out = VaultFilePublic.model_validate(folder)
    db.commit()
    return out


@router.post("/dedup/check", response_model=DedupCheckResponse)
def check_tenant_deduplication(
    payload: DedupCheckRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DedupCheckResponse:
    """
    Checks keyed tenant chunk hashes strictly within the caller's tenant.
    Returns empty matches when organization deduplication is disabled.
    """
    _, dedup_enabled = _check_tenant_and_quota(
        db, ctx=ctx, organization_id=payload.organization_id
    )
    if not dedup_enabled:
        return DedupCheckResponse(dedup_enabled=False, existing_chunks={})

    stmt = select(StorageObject).where(
        StorageObject.tenant_chunk_hash.in_(payload.tenant_chunk_hashes)
    )
    if payload.organization_id is not None:
        stmt = stmt.where(StorageObject.organization_id == payload.organization_id)
    else:
        stmt = stmt.where(
            StorageObject.organization_id.is_(None),
            StorageObject.owner_user_id == ctx.user.id,
        )

    matches = db.execute(stmt).scalars().all()
    existing_map: Dict[str, uuid.UUID] = {}
    for obj in matches:
        if obj.tenant_chunk_hash and obj.tenant_chunk_hash not in existing_map:
            existing_map[obj.tenant_chunk_hash] = obj.id

    return DedupCheckResponse(dedup_enabled=True, existing_chunks=existing_map)


@router.post(
    "/chunks/upload",
    response_model=ChunkUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_encrypted_chunk(
    ciphertext_sha256: str = Form(..., min_length=64, max_length=64),
    tenant_chunk_hash: Optional[str] = Form(default=None),
    organization_id: Optional[uuid.UUID] = Form(default=None),
    chunk_file: UploadFile = File(...),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> ChunkUploadResponse:
    """
    Receives an already client-side AES-256-GCM encrypted chunk, verifies its SHA-256 digest,
    checks tenant storage quota and optional tenant-isolated deduplication, and stores it.
    """
    quota_bytes, dedup_enabled = _check_tenant_and_quota(
        db, ctx=ctx, organization_id=organization_id, required_permission="files:manage"
    )
    raw_bytes = await chunk_file.read()
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Encrypted chunk cannot be empty"
        )

    # Check tenant-isolated deduplication hit first if enabled
    if dedup_enabled and tenant_chunk_hash:
        dedup_stmt = select(StorageObject).where(
            StorageObject.tenant_chunk_hash == tenant_chunk_hash
        )
        if organization_id is not None:
            dedup_stmt = dedup_stmt.where(StorageObject.organization_id == organization_id)
        else:
            dedup_stmt = dedup_stmt.where(
                StorageObject.organization_id.is_(None),
                StorageObject.owner_user_id == ctx.user.id,
            )
        existing_obj = db.execute(dedup_stmt).scalar_one_or_none()
        if existing_obj is not None:
            existing_obj.ref_count += 1
            db.flush()
            out = ChunkUploadResponse(
                storage_object_id=existing_obj.id,
                storage_provider=existing_obj.storage_provider,
                s3_key=existing_obj.s3_key,
                ciphertext_size_bytes=existing_obj.ciphertext_size_bytes,
                ciphertext_sha256=existing_obj.ciphertext_sha256,
                deduplicated=True,
            )
            db.commit()
            return out

    # Enforce storage quota before writing
    used_stmt = select(func.coalesce(func.sum(StorageObject.ciphertext_size_bytes), 0))
    if organization_id is not None:
        used_stmt = used_stmt.where(StorageObject.organization_id == organization_id)
    else:
        used_stmt = used_stmt.where(
            StorageObject.organization_id.is_(None),
            StorageObject.owner_user_id == ctx.user.id,
        )
    used_bytes = int(db.execute(used_stmt).scalar_one())
    if used_bytes + len(raw_bytes) > quota_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Storage quota exceeded",
        )

    obj_id = uuid.uuid4()
    try:
        stored = store_encrypted_chunk(
            organization_id=str(organization_id) if organization_id else None,
            owner_user_id=str(ctx.user.id),
            object_id=obj_id.hex,
            ciphertext=raw_bytes,
            expected_sha256=ciphertext_sha256,
        )
    except ChunkIntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    storage_obj = StorageObject(
        id=obj_id,
        owner_user_id=ctx.user.id,
        organization_id=organization_id,
        storage_provider=stored["storage_provider"],
        tenant_chunk_hash=tenant_chunk_hash if dedup_enabled else None,
        s3_bucket=stored["s3_bucket"],
        s3_key=stored["s3_key"],
        s3_version_id=stored["s3_version_id"],
        s3_etag=stored["s3_etag"],
        ciphertext_size_bytes=stored["ciphertext_size_bytes"],
        ciphertext_sha256=stored["ciphertext_sha256"],
        ref_count=1,
        verified_at=utcnow(),
    )
    db.add(storage_obj)
    db.flush()
    out = ChunkUploadResponse(
        storage_object_id=storage_obj.id,
        storage_provider=storage_obj.storage_provider,
        s3_key=storage_obj.s3_key,
        ciphertext_size_bytes=storage_obj.ciphertext_size_bytes,
        ciphertext_sha256=storage_obj.ciphertext_sha256,
        deduplicated=False,
    )
    db.commit()
    return out


@router.post("", response_model=VaultFilePublic, status_code=status.HTTP_201_CREATED)
def commit_encrypted_file_version(
    payload: CommitFileRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultFilePublic:
    """Commits a new encrypted file or appends a new immutable version to an existing file."""
    _check_tenant_and_quota(
        db, ctx=ctx, organization_id=payload.organization_id, required_permission="files:manage"
    )

    # Verify all referenced storage objects belong to this tenant (enforced by RLS too)
    obj_ids = [c.storage_object_id for c in payload.chunks]
    found_objs = {
        obj.id: obj
        for obj in db.execute(
            select(StorageObject).where(StorageObject.id.in_(obj_ids))
        ).scalars().all()
    }
    if len(found_objs) != len(set(obj_ids)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="One or more referenced encrypted chunk storage objects were not found",
        )

    if payload.file_id is not None:
        vault_file = db.execute(
            select(VaultFile)
            .options(selectinload(VaultFile.versions))
            .where(VaultFile.id == payload.file_id, VaultFile.is_folder.is_(False))
        ).scalar_one_or_none()
        if vault_file is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
        next_version_num = vault_file.current_version_number + 1
        vault_file.current_version_number = next_version_num
        vault_file.logical_size_bytes = payload.plaintext_size_bytes
        vault_file.display_name = payload.display_name
        vault_file.is_deleted = False
        vault_file.deleted_at = None
    else:
        vault_file = VaultFile(
            owner_user_id=ctx.user.id,
            organization_id=payload.organization_id,
            parent_folder_id=payload.parent_folder_id,
            is_folder=False,
            display_name=payload.display_name,
            encrypted_name_b64=payload.encrypted_name_b64,
            mime_type=payload.mime_type,
            current_version_number=1,
            logical_size_bytes=payload.plaintext_size_bytes,
        )
        db.add(vault_file)
        db.flush()
        next_version_num = 1

    version = FileVersion(
        file_id=vault_file.id,
        version_number=next_version_num,
        key_metadata_id=payload.key_metadata_id,
        plaintext_size_bytes=payload.plaintext_size_bytes,
        compressed_size_bytes=payload.compressed_size_bytes,
        ciphertext_size_bytes=payload.ciphertext_size_bytes,
        plaintext_sha256=payload.plaintext_sha256,
        ciphertext_merkle_root_sha256=payload.ciphertext_merkle_root_sha256,
        compression_algorithm=payload.compression_algorithm,
        chunk_count=len(payload.chunks),
        created_by=ctx.user.id,
    )
    db.add(version)
    db.flush()

    for ch in payload.chunks:
        db.add(
            FileChunk(
                file_version_id=version.id,
                storage_object_id=ch.storage_object_id,
                chunk_index=ch.chunk_index,
                plaintext_offset=ch.plaintext_offset,
                plaintext_length=ch.plaintext_length,
                compressed_length=ch.compressed_length,
                compression_id=ch.compression_id,
                nonce_b64=ch.nonce_b64,
                aad_b64=ch.aad_b64,
                ciphertext_length=ch.ciphertext_length,
            )
        )

    db.flush()
    reloaded = db.execute(
        select(VaultFile)
        .options(selectinload(VaultFile.versions))
        .where(VaultFile.id == vault_file.id)
    ).scalar_one()
    out = VaultFilePublic.model_validate(reloaded)
    db.commit()
    return out


@router.get("/analytics/storage", response_model=StorageAnalyticsPublic)
def get_storage_analytics(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> StorageAnalyticsPublic:
    """Computes live PostgreSQL storage, compression, and deduplication savings metrics."""
    quota_bytes, _ = _check_tenant_and_quota(db, ctx=ctx, organization_id=organization_id)

    file_stmt = select(VaultFile).where(VaultFile.is_deleted.is_(False))
    obj_stmt = select(StorageObject)
    if organization_id is not None:
        file_stmt = file_stmt.where(VaultFile.organization_id == organization_id)
        obj_stmt = obj_stmt.where(StorageObject.organization_id == organization_id)
    else:
        file_stmt = file_stmt.where(
            VaultFile.organization_id.is_(None), VaultFile.owner_user_id == ctx.user.id
        )
        obj_stmt = obj_stmt.where(
            StorageObject.organization_id.is_(None),
            StorageObject.owner_user_id == ctx.user.id,
        )

    files = db.execute(file_stmt.options(selectinload(VaultFile.versions))).scalars().all()
    objects = db.execute(obj_stmt).scalars().all()

    file_count = sum(1 for f in files if not f.is_folder)
    folder_count = sum(1 for f in files if f.is_folder)
    all_versions = [v for f in files for v in f.versions]
    logical_bytes = sum(v.plaintext_size_bytes for v in all_versions)
    compressed_bytes = sum(v.compressed_size_bytes for v in all_versions)
    total_referenced_ct_bytes = sum(v.ciphertext_size_bytes for v in all_versions)
    stored_ct_bytes = sum(o.ciphertext_size_bytes for o in objects)
    dedup_saved = max(0, total_referenced_ct_bytes - stored_ct_bytes)
    compression_ratio = (
        round(compressed_bytes / logical_bytes, 4) if logical_bytes > 0 else 1.0
    )

    return StorageAnalyticsPublic(
        scope="organization" if organization_id else "individual",
        file_count=file_count,
        folder_count=folder_count,
        version_count=len(all_versions),
        logical_bytes=logical_bytes,
        compressed_bytes=compressed_bytes,
        stored_ciphertext_bytes=stored_ct_bytes,
        dedup_saved_bytes=dedup_saved,
        compression_ratio=compression_ratio,
        quota_bytes=quota_bytes,
        storage_providers=sorted({o.storage_provider for o in objects}),
    )


@router.get("", response_model=List[VaultFilePublic])
def list_files(
    organization_id: Optional[uuid.UUID] = None,
    parent_folder_id: Optional[uuid.UUID] = None,
    q: Optional[str] = None,
    include_deleted: bool = False,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[VaultFilePublic]:
    _check_tenant_and_quota(db, ctx=ctx, organization_id=organization_id)
    stmt = select(VaultFile).options(selectinload(VaultFile.versions))
    if organization_id is not None:
        stmt = stmt.where(VaultFile.organization_id == organization_id)
    else:
        stmt = stmt.where(
            VaultFile.organization_id.is_(None), VaultFile.owner_user_id == ctx.user.id
        )

    if include_deleted:
        stmt = stmt.where(VaultFile.is_deleted.is_(True))
    else:
        stmt = stmt.where(VaultFile.is_deleted.is_(False))
        if q:
            stmt = stmt.where(VaultFile.display_name.ilike(f"%{q.strip()}%"))
        elif parent_folder_id is not None:
            stmt = stmt.where(VaultFile.parent_folder_id == parent_folder_id)
        else:
            stmt = stmt.where(VaultFile.parent_folder_id.is_(None))

    rows = db.execute(
        stmt.order_by(desc(VaultFile.is_folder), VaultFile.display_name)
    ).scalars().all()
    return [VaultFilePublic.model_validate(r) for r in rows]


@router.get("/{file_id}", response_model=VaultFilePublic)
def get_file_detail(
    file_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultFilePublic:
    _check_tenant_and_quota(db, ctx=ctx, organization_id=organization_id)
    row = db.execute(
        select(VaultFile)
        .options(selectinload(VaultFile.versions))
        .where(VaultFile.id == file_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    return VaultFilePublic.model_validate(row)


@router.get(
    "/{file_id}/versions/{version_number}/manifest",
    response_model=FileVersionManifestPublic,
)
def get_version_manifest(
    file_id: uuid.UUID,
    version_number: int,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> FileVersionManifestPublic:
    _check_tenant_and_quota(db, ctx=ctx, organization_id=organization_id)
    vf = db.execute(select(VaultFile).where(VaultFile.id == file_id)).scalar_one_or_none()
    if vf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    ver = db.execute(
        select(FileVersion)
        .options(selectinload(FileVersion.chunks).selectinload(FileChunk.storage_object))
        .where(
            FileVersion.file_id == file_id,
            FileVersion.version_number == version_number,
        )
    ).scalar_one_or_none()
    if ver is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="File version not found"
        )

    return FileVersionManifestPublic(
        file_id=vf.id,
        display_name=vf.display_name,
        version_number=ver.version_number,
        key_metadata_id=ver.key_metadata_id,
        plaintext_size_bytes=ver.plaintext_size_bytes,
        plaintext_sha256=ver.plaintext_sha256,
        ciphertext_merkle_root_sha256=ver.ciphertext_merkle_root_sha256,
        chunks=[
            ManifestChunkPublic(
                storage_object_id=c.storage_object_id,
                storage_provider=c.storage_object.storage_provider,
                chunk_index=c.chunk_index,
                plaintext_offset=c.plaintext_offset,
                plaintext_length=c.plaintext_length,
                compressed_length=c.compressed_length,
                compression_id=c.compression_id,
                nonce_b64=c.nonce_b64,
                aad_b64=c.aad_b64,
                ciphertext_length=c.ciphertext_length,
                ciphertext_sha256=c.storage_object.ciphertext_sha256,
            )
            for c in ver.chunks
        ],
    )


@router.get("/chunks/{storage_object_id}/download")
def download_encrypted_chunk(
    storage_object_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    """Streams SHA-256 verified ciphertext bytes for an authorized chunk (strictly RLS-scoped)."""
    _check_tenant_and_quota(db, ctx=ctx, organization_id=organization_id)
    obj = db.execute(
        select(StorageObject).where(StorageObject.id == storage_object_id)
    ).scalar_one_or_none()
    if obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted chunk not found"
        )
    try:
        raw = load_encrypted_chunk(
            storage_provider=obj.storage_provider,
            s3_key=obj.s3_key,
            expected_sha256=obj.ciphertext_sha256,
            s3_version_id=obj.s3_version_id,
        )
    except ChunkIntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"X-Ciphertext-SHA256": obj.ciphertext_sha256},
    )


@router.patch("/{file_id}", response_model=VaultFilePublic)
def rename_or_move_file(
    file_id: uuid.UUID,
    payload: FileRenameMoveRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultFilePublic:
    _check_tenant_and_quota(
        db, ctx=ctx, organization_id=organization_id, required_permission="files:manage"
    )
    vf = db.execute(
        select(VaultFile)
        .options(selectinload(VaultFile.versions))
        .where(VaultFile.id == file_id)
    ).scalar_one_or_none()
    if vf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    if payload.display_name is not None:
        vf.display_name = payload.display_name
    if payload.parent_folder_id is not None:
        vf.parent_folder_id = payload.parent_folder_id
    db.flush()
    out = VaultFilePublic.model_validate(vf)
    db.commit()
    return out


@router.delete("/{file_id}", response_model=MessageResponse)
def soft_delete_file(
    file_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Moves file/folder to Trash while preserving all historical encrypted versions."""
    _check_tenant_and_quota(
        db, ctx=ctx, organization_id=organization_id, required_permission="files:manage"
    )
    vf = db.execute(select(VaultFile).where(VaultFile.id == file_id)).scalar_one_or_none()
    if vf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    vf.is_deleted = True
    vf.deleted_at = utcnow()
    db.commit()
    return MessageResponse(message="Moved to Trash (immutable versions preserved)")


@router.post("/{file_id}/restore-trash", response_model=VaultFilePublic)
def restore_from_trash(
    file_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> VaultFilePublic:
    _check_tenant_and_quota(
        db, ctx=ctx, organization_id=organization_id, required_permission="files:manage"
    )
    vf = db.execute(
        select(VaultFile)
        .options(selectinload(VaultFile.versions))
        .where(VaultFile.id == file_id)
    ).scalar_one_or_none()
    if vf is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    vf.is_deleted = False
    vf.deleted_at = None
    db.flush()
    out = VaultFilePublic.model_validate(vf)
    db.commit()
    return out
