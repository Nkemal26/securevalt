import uuid
from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _sanitize_name(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Name cannot be empty")
    if any(bad in cleaned for bad in ("..", "/", "\\", "\x00")):
        raise ValueError("Name contains forbidden path characters")
    return cleaned


class CreateFolderRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=255)
    parent_folder_id: Optional[uuid.UUID] = None
    organization_id: Optional[uuid.UUID] = None
    encrypted_name_b64: Optional[str] = None

    @field_validator("display_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _sanitize_name(v)


class DedupCheckRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    tenant_chunk_hashes: List[str] = Field(min_length=1, max_length=500)


class DedupCheckResponse(BaseModel):
    dedup_enabled: bool
    existing_chunks: Dict[str, uuid.UUID]


class ChunkUploadResponse(BaseModel):
    storage_object_id: uuid.UUID
    storage_provider: str
    s3_key: str
    ciphertext_size_bytes: int
    ciphertext_sha256: str
    deduplicated: bool = False


class CommitChunkItem(BaseModel):
    storage_object_id: uuid.UUID
    chunk_index: int = Field(ge=0)
    plaintext_offset: int = Field(ge=0)
    plaintext_length: int = Field(ge=0)
    compressed_length: int = Field(ge=0)
    compression_id: Literal["none", "zstd"] = "none"
    nonce_b64: str = Field(min_length=16, max_length=64)
    aad_b64: str = Field(min_length=4)
    ciphertext_length: int = Field(gt=0)


class CommitFileRequest(BaseModel):
    file_id: Optional[uuid.UUID] = None
    organization_id: Optional[uuid.UUID] = None
    parent_folder_id: Optional[uuid.UUID] = None
    display_name: str = Field(min_length=1, max_length=255)
    encrypted_name_b64: Optional[str] = None
    mime_type: Optional[str] = Field(default="application/octet-stream", max_length=128)
    key_metadata_id: Optional[uuid.UUID] = None
    plaintext_size_bytes: int = Field(ge=0)
    compressed_size_bytes: int = Field(ge=0)
    ciphertext_size_bytes: int = Field(gt=0)
    plaintext_sha256: str = Field(min_length=64, max_length=64)
    ciphertext_merkle_root_sha256: str = Field(min_length=64, max_length=64)
    compression_algorithm: Literal["none", "zstd"] = "none"
    chunks: List[CommitChunkItem] = Field(min_length=1)

    @field_validator("display_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _sanitize_name(v)


class FileVersionPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    file_id: uuid.UUID
    version_number: int
    key_metadata_id: Optional[uuid.UUID]
    plaintext_size_bytes: int
    compressed_size_bytes: int
    ciphertext_size_bytes: int
    plaintext_sha256: str
    ciphertext_merkle_root_sha256: str
    compression_algorithm: str
    chunk_count: int
    created_by: uuid.UUID
    created_at: datetime


class VaultFilePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_user_id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    parent_folder_id: Optional[uuid.UUID]
    is_folder: bool
    display_name: str
    encrypted_name_b64: Optional[str]
    mime_type: Optional[str]
    current_version_number: int
    logical_size_bytes: int
    is_deleted: bool
    deleted_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime
    versions: List[FileVersionPublic] = Field(default_factory=list)


class FileRenameMoveRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    parent_folder_id: Optional[uuid.UUID] = None

    @field_validator("display_name")
    @classmethod
    def check_name(cls, v: Optional[str]) -> Optional[str]:
        return _sanitize_name(v) if v is not None else None


class ManifestChunkPublic(BaseModel):
    storage_object_id: uuid.UUID
    storage_provider: str
    chunk_index: int
    plaintext_offset: int
    plaintext_length: int
    compressed_length: int
    compression_id: str
    nonce_b64: str
    aad_b64: str
    ciphertext_length: int
    ciphertext_sha256: str


class FileVersionManifestPublic(BaseModel):
    file_id: uuid.UUID
    display_name: str
    version_number: int
    key_metadata_id: Optional[uuid.UUID]
    plaintext_size_bytes: int
    plaintext_sha256: str
    ciphertext_merkle_root_sha256: str
    chunks: List[ManifestChunkPublic]


class StorageAnalyticsPublic(BaseModel):
    scope: str
    file_count: int
    folder_count: int
    version_count: int
    logical_bytes: int
    compressed_bytes: int
    stored_ciphertext_bytes: int
    dedup_saved_bytes: int
    compression_ratio: float
    quota_bytes: int
    storage_providers: List[str]
