import { useAuthStore, type UserProfile } from '../stores/authStore';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api/v1';

export interface SystemHealthResponse {
  status: 'healthy' | 'degraded';
  service: string;
  version: string;
  environment: string;
  timestamp_utc: string;
  dependencies: {
    postgresql: {
      status: string;
      engine: string;
      server_version?: string | null;
      alembic_revision?: string | null;
      error?: string;
    };
    redis: {
      status: string;
      redis_version?: string | null;
      error?: string;
    };
    aws_s3: {
      status: 'configured' | 'not_configured';
      region: string;
      bucket_configured: boolean;
      dr_replica_configured: boolean;
    };
  };
  security_posture: {
    zero_knowledge_mode: boolean;
    client_side_cipher: string;
    kdf: string;
    asymmetric_primitives: string[];
    aws_kms_customer_dek_access: boolean;
  };
}

export interface PublicSettingsResponse {
  source: string;
  count: number;
  error?: string;
  items: Array<{
    key: string;
    value: Record<string, unknown>;
    description: string | null;
    updated_at: string;
  }>;
}

export interface RegisterResponse {
  user: UserProfile;
  email_verification_required: boolean;
  message: string;
  dev_verification_token?: string | null;
}

export interface TokenPairResponse {
  mfa_required: boolean;
  access_token?: string | null;
  refresh_token?: string | null;
  token_type: string;
  expires_in?: number | null;
  session_id?: string | null;
  mfa_challenge_token?: string | null;
  available_mfa_methods: string[];
  suspicious_login_detected: boolean;
  risk_factors: string[];
  user?: UserProfile | null;
}

export interface SessionInfo {
  id: string;
  device_name: string | null;
  device_fingerprint: string | null;
  ip_address: string | null;
  user_agent: string | null;
  is_revoked: boolean;
  revoked_reason: string | null;
  rotation_count: number;
  expires_at: string;
  last_seen_at: string;
  created_at: string;
  is_current: boolean;
}

export interface MfaMethodInfo {
  id: string;
  method_type: string;
  label: string;
  is_verified: boolean;
  is_primary: boolean;
  last_used_at: string | null;
  created_at: string;
  remaining_recovery_codes?: number | null;
}

export interface LoginHistoryEntry {
  id: string;
  attempted_email: string;
  event_type: string;
  outcome: string;
  failure_reason: string | null;
  ip_address: string | null;
  user_agent: string | null;
  is_suspicious: boolean;
  risk_score: number;
  risk_factors_json: string[];
  created_at: string;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  authenticated = false,
  retryOn401 = true
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set('Accept', 'application/json');
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  if (authenticated) {
    const token = useAuthStore.getState().accessToken;
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (response.status === 401 && authenticated && retryOn401) {
    const refreshToken = useAuthStore.getState().refreshToken;
    if (refreshToken) {
      try {
        const refreshed = await requestJson<TokenPairResponse>(
          '/auth/refresh',
          {
            method: 'POST',
            body: JSON.stringify({ refresh_token: refreshToken }),
          },
          false,
          false
        );
        if (refreshed.access_token && refreshed.refresh_token && refreshed.user) {
          useAuthStore.getState().setSession({
            accessToken: refreshed.access_token,
            refreshToken: refreshed.refresh_token,
            sessionId: refreshed.session_id,
            user: refreshed.user,
          });
          return requestJson<T>(path, options, true, false);
        }
      } catch {
        useAuthStore.getState().clearAuth();
      }
    }
  }

  if (!response.ok) {
    let detail = `HTTP ${response.status}: ${response.statusText}`;
    try {
      const errBody = await response.json();
      if (typeof errBody.detail === 'string') {
        detail = errBody.detail;
      } else if (Array.isArray(errBody.detail) && errBody.detail[0]?.msg) {
        detail = errBody.detail[0].msg;
      }
    } catch {
      // keep default status text
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export const systemApi = {
  getSystemHealth: () => requestJson<SystemHealthResponse>('/health/system'),
  getPublicSettings: () => requestJson<PublicSettingsResponse>('/system/settings/public'),
};

export const authApi = {
  register: (payload: {
    email: string;
    password: string;
    full_name: string;
    account_type: 'individual' | 'organization_member';
  }) =>
    requestJson<RegisterResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  verifyEmail: (token: string) =>
    requestJson<UserProfile>('/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify({ token }),
    }),

  login: (payload: { email: string; password: string; device_name?: string }) =>
    requestJson<TokenPairResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  verifyMfa: (payload: {
    mfa_challenge_token: string;
    method: 'totp' | 'recovery_code';
    code: string;
  }) =>
    requestJson<TokenPairResponse>('/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  logout: () => requestJson<{ message: string }>('/auth/logout', { method: 'POST' }, true),

  logoutAll: () =>
    requestJson<{ message: string }>('/auth/logout-all', { method: 'POST' }, true),

  listSessions: () => requestJson<SessionInfo[]>('/auth/sessions', {}, true),

  revokeSession: (sessionId: string) =>
    requestJson<{ message: string }>(`/auth/sessions/${sessionId}`, { method: 'DELETE' }, true),

  setupTotp: () =>
    requestJson<{ method_id: string; secret: string; provisioning_uri: string; issuer: string }>(
      '/auth/mfa/totp/setup',
      { method: 'POST' },
      true
    ),

  verifyTotpSetup: (payload: { method_id: string; code: string }) =>
    requestJson<{ mfa_enabled: boolean; recovery_codes: string[]; message: string }>(
      '/auth/mfa/totp/verify-setup',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),

  listMfaMethods: () => requestJson<MfaMethodInfo[]>('/auth/mfa/methods', {}, true),

  deleteMfaMethod: (methodId: string) =>
    requestJson<{ message: string }>(`/auth/mfa/methods/${methodId}`, { method: 'DELETE' }, true),

  regenerateRecoveryCodes: () =>
    requestJson<{ mfa_enabled: boolean; recovery_codes: string[]; message: string }>(
      '/auth/mfa/recovery-codes/regenerate',
      { method: 'POST' },
      true
    ),

  requestPasswordReset: (email: string) =>
    requestJson<{ message: string; dev_reset_token?: string | null }>(
      '/auth/password-reset/request',
      { method: 'POST', body: JSON.stringify({ email }) }
    ),

  confirmPasswordReset: (payload: { token: string; new_password: string }) =>
    requestJson<{ message: string }>('/auth/password-reset/confirm', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  changePassword: (payload: { current_password: string; new_password: string }) =>
    requestJson<{ message: string }>(
      '/auth/change-password',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
};

export const usersApi = {
  getMe: () => requestJson<UserProfile>('/users/me', {}, true),
  updateMe: (payload: { full_name?: string }) =>
    requestJson<UserProfile>(
      '/users/me',
      { method: 'PATCH', body: JSON.stringify(payload) },
      true
    ),
  getLoginHistory: () => requestJson<LoginHistoryEntry[]>('/users/me/login-history', {}, true),
};

export interface OrganizationInfo {
  id: string;
  name: string;
  slug: string;
  owner_user_id: string;
  storage_quota_bytes: number;
  dedup_enabled: boolean;
  org_recovery_enabled: boolean;
  org_recovery_public_key_x25519: string | null;
  require_mfa_for_members: boolean;
  status: string;
  created_at: string;
  my_role_slug: string | null;
  my_permissions: string[];
}

export interface DepartmentInfo {
  id: string;
  organization_id: string;
  parent_department_id: string | null;
  name: string;
  description: string | null;
  storage_quota_bytes: number | null;
  created_at: string;
}

export interface OrganizationMemberInfo {
  id: string;
  organization_id: string;
  user_id: string | null;
  invited_email: string;
  full_name: string | null;
  department_id: string | null;
  department_name: string | null;
  role_slug: string;
  role_name: string;
  status: string;
  joined_at: string | null;
  created_at: string;
  dev_invitation_token?: string | null;
}

export interface RolePermissionMatrix {
  id: string;
  name: string;
  slug: string;
  scope: string;
  description: string | null;
  permissions: string[];
}

export const orgsApi = {
  list: () => requestJson<OrganizationInfo[]>('/organizations', {}, true),
  create: (payload: {
    name: string;
    slug?: string;
    storage_quota_bytes?: number;
    dedup_enabled?: boolean;
    require_mfa_for_members?: boolean;
  }) =>
    requestJson<OrganizationInfo>(
      '/organizations',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  update: (
    orgId: string,
    payload: {
      name?: string;
      dedup_enabled?: boolean;
      require_mfa_for_members?: boolean;
      storage_quota_bytes?: number;
    }
  ) =>
    requestJson<OrganizationInfo>(
      `/organizations/${orgId}`,
      { method: 'PATCH', body: JSON.stringify(payload) },
      true
    ),
  listDepartments: (orgId: string) =>
    requestJson<DepartmentInfo[]>(`/organizations/${orgId}/departments`, {}, true),
  createDepartment: (
    orgId: string,
    payload: { name: string; description?: string; storage_quota_bytes?: number }
  ) =>
    requestJson<DepartmentInfo>(
      `/organizations/${orgId}/departments`,
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  deleteDepartment: (orgId: string, deptId: string) =>
    requestJson<{ message: string }>(
      `/organizations/${orgId}/departments/${deptId}`,
      { method: 'DELETE' },
      true
    ),
  listMembers: (orgId: string) =>
    requestJson<OrganizationMemberInfo[]>(`/organizations/${orgId}/members`, {}, true),
  inviteMember: (
    orgId: string,
    payload: { email: string; role_slug: string; department_id?: string | null }
  ) =>
    requestJson<OrganizationMemberInfo>(
      `/organizations/${orgId}/invitations`,
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  acceptInvitation: (invitation_token: string) =>
    requestJson<OrganizationMemberInfo>(
      '/organizations/invitations/accept',
      { method: 'POST', body: JSON.stringify({ invitation_token }) },
      true
    ),
  updateMember: (
    orgId: string,
    memberId: string,
    payload: { role_slug?: string; status?: 'active' | 'suspended'; department_id?: string | null }
  ) =>
    requestJson<OrganizationMemberInfo>(
      `/organizations/${orgId}/members/${memberId}`,
      { method: 'PATCH', body: JSON.stringify(payload) },
      true
    ),
  removeMember: (orgId: string, memberId: string) =>
    requestJson<{ message: string }>(
      `/organizations/${orgId}/members/${memberId}`,
      { method: 'DELETE' },
      true
    ),
  listRoles: (orgId: string) =>
    requestJson<RolePermissionMatrix[]>(`/organizations/${orgId}/roles`, {}, true),
};

export interface KeyEnvelopeInfo {
  id: string;
  key_metadata_id: string;
  recipient_type: string;
  recipient_id: string;
  wrapping_algorithm: string;
  ephemeral_public_key_b64: string | null;
  nonce_b64: string;
  wrapped_key_ciphertext_b64: string;
  aad_b64: string;
  key_version: number;
  is_revoked: boolean;
  created_at: string;
}

export interface KeyMetadataInfo {
  id: string;
  owner_user_id: string;
  organization_id: string | null;
  key_scope: string;
  algorithm: string;
  protocol_version: string;
  key_version: number;
  status: string;
  public_key_b64: string | null;
  key_fingerprint_sha256: string;
  created_at: string;
  rotated_at: string | null;
  envelopes: KeyEnvelopeInfo[];
}

export interface VaultBootstrapInfo {
  initialized: boolean;
  kdf_salt_b64?: string | null;
  kdf_params_json: Record<string, unknown>;
  public_identity_key_ed25519?: string | null;
  public_exchange_key_x25519?: string | null;
  umk_metadata?: KeyMetadataInfo | null;
  recovery_credential?: {
    id: string;
    recovery_type: string;
    key_commitment_hash: string;
    last_verified_at: string | null;
  } | null;
}

export const keysApi = {
  getVaultBootstrap: () => requestJson<VaultBootstrapInfo>('/keys/vault/bootstrap', {}, true),
  initializeVault: (payload: Record<string, unknown>) =>
    requestJson<VaultBootstrapInfo>(
      '/keys/vault/initialize',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  verifyRecoveryCommitment: (key_commitment_hash: string) =>
    requestJson<{ id: string; last_verified_at: string }>(
      '/keys/recovery/verify',
      { method: 'POST', body: JSON.stringify({ key_commitment_hash }) },
      true
    ),
  registerKeyWithEnvelopes: (payload: Record<string, unknown>) =>
    requestJson<KeyMetadataInfo>(
      '/keys/envelopes',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  listKeys: (organizationId?: string) =>
    requestJson<KeyMetadataInfo[]>(
      organizationId ? `/keys?organization_id=${organizationId}` : '/keys',
      {},
      true
    ),
};

export interface FileVersionInfo {
  id: string;
  file_id: string;
  version_number: number;
  key_metadata_id: string | null;
  plaintext_size_bytes: number;
  compressed_size_bytes: number;
  ciphertext_size_bytes: number;
  plaintext_sha256: string;
  ciphertext_merkle_root_sha256: string;
  compression_algorithm: string;
  chunk_count: number;
  created_at: string;
}

export interface VaultFileInfo {
  id: string;
  owner_user_id: string;
  organization_id: string | null;
  parent_folder_id: string | null;
  is_folder: boolean;
  display_name: string;
  mime_type: string | null;
  current_version_number: number;
  logical_size_bytes: number;
  is_deleted: boolean;
  deleted_at: string | null;
  created_at: string;
  updated_at: string;
  versions: FileVersionInfo[];
}

export interface StorageAnalyticsInfo {
  scope: string;
  file_count: number;
  folder_count: number;
  version_count: number;
  logical_bytes: number;
  compressed_bytes: number;
  stored_ciphertext_bytes: number;
  dedup_saved_bytes: number;
  compression_ratio: number;
  quota_bytes: number;
  storage_providers: string[];
}

export interface FileVersionManifestInfo {
  file_id: string;
  display_name: string;
  version_number: number;
  key_metadata_id: string | null;
  plaintext_size_bytes: number;
  plaintext_sha256: string;
  ciphertext_merkle_root_sha256: string;
  chunks: Array<{
    storage_object_id: string;
    storage_provider: string;
    chunk_index: number;
    plaintext_offset: number;
    plaintext_length: number;
    compressed_length: number;
    compression_id: string;
    nonce_b64: string;
    aad_b64: string;
    ciphertext_length: number;
    ciphertext_sha256: string;
  }>;
}

export const filesApi = {
  list: (params?: { parent_folder_id?: string | null; q?: string; include_deleted?: boolean }) => {
    const sp = new URLSearchParams();
    if (params?.parent_folder_id) sp.set('parent_folder_id', params.parent_folder_id);
    if (params?.q) sp.set('q', params.q);
    if (params?.include_deleted) sp.set('include_deleted', 'true');
    const qs = sp.toString();
    return requestJson<VaultFileInfo[]>(`/files${qs ? `?${qs}` : ''}`, {}, true);
  },
  createFolder: (payload: { display_name: string; parent_folder_id?: string | null }) =>
    requestJson<VaultFileInfo>(
      '/files/folders',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  uploadEncryptedChunk: async (payload: {
    ciphertext: Uint8Array;
    ciphertextSha256: string;
    tenantChunkHash?: string;
  }) => {
    const form = new FormData();
    form.append('ciphertext_sha256', payload.ciphertextSha256);
    if (payload.tenantChunkHash) {
      form.append('tenant_chunk_hash', payload.tenantChunkHash);
    }
    const copy = new Uint8Array(payload.ciphertext.byteLength);
    copy.set(payload.ciphertext);
    form.append('chunk_file', new Blob([copy], { type: 'application/octet-stream' }), 'chunk.enc');

    const token = useAuthStore.getState().accessToken;
    const resp = await fetch(`${API_BASE_URL}/files/chunks/upload`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: form,
      credentials: 'include',
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, `Chunk upload failed (${resp.status})`);
    }
    return (await resp.json()) as {
      storage_object_id: string;
      storage_provider: string;
      s3_key: string;
      ciphertext_size_bytes: number;
      ciphertext_sha256: string;
      deduplicated: boolean;
    };
  },
  commitFile: (payload: Record<string, unknown>) =>
    requestJson<VaultFileInfo>('/files', { method: 'POST', body: JSON.stringify(payload) }, true),
  getVersionManifest: (fileId: string, versionNumber: number) =>
    requestJson<FileVersionManifestInfo>(
      `/files/${fileId}/versions/${versionNumber}/manifest`,
      {},
      true
    ),
  downloadEncryptedChunk: async (storageObjectId: string): Promise<Uint8Array> => {
    const token = useAuthStore.getState().accessToken;
    const resp = await fetch(`${API_BASE_URL}/files/chunks/${storageObjectId}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, `Chunk download failed (${resp.status})`);
    }
    return new Uint8Array(await resp.arrayBuffer());
  },
  rename: (fileId: string, display_name: string) =>
    requestJson<VaultFileInfo>(
      `/files/${fileId}`,
      { method: 'PATCH', body: JSON.stringify({ display_name }) },
      true
    ),
  softDelete: (fileId: string) =>
    requestJson<{ message: string }>(`/files/${fileId}`, { method: 'DELETE' }, true),
  restoreTrash: (fileId: string) =>
    requestJson<VaultFileInfo>(`/files/${fileId}/restore-trash`, { method: 'POST' }, true),
  getStorageAnalytics: () =>
    requestJson<StorageAnalyticsInfo>('/files/analytics/storage', {}, true),
};

export interface DeviceInfo {
  id: string;
  owner_user_id: string;
  organization_id: string | null;
  name: string;
  device_type: string;
  os_version: string;
  public_signing_key_ed25519: string;
  public_exchange_key_x25519: string;
  status: 'active' | 'isolated' | 'revoked';
  isolation_reason: string | null;
  authorized_folders_json: string[];
  available_disk_bytes: number | null;
  last_seen_at: string | null;
  last_backup_at: string | null;
  registered_at: string;
  agent: {
    agent_version: string;
    health_status: string;
    watched_folders_count: number;
    offline_queue_depth: number;
    last_heartbeat_at: string | null;
  } | null;
}

export const devicesApi = {
  list: () => requestJson<DeviceInfo[]>('/devices', {}, true),
  register: (payload: {
    name: string;
    device_type: 'windows' | 'linux' | 'macos' | 'web';
    os_version: string;
    agent_version: string;
    public_signing_key_ed25519: string;
    public_exchange_key_x25519: string;
    authorized_folders: string[];
  }) =>
    requestJson<{ device: DeviceInfo; device_token: string; message: string }>(
      '/devices/register',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  isolate: (deviceId: string, reason: string) =>
    requestJson<DeviceInfo>(
      `/devices/${deviceId}/isolate`,
      { method: 'POST', body: JSON.stringify({ reason }) },
      true
    ),
  releaseIsolation: (deviceId: string) =>
    requestJson<DeviceInfo>(`/devices/${deviceId}/release-isolation`, { method: 'POST' }, true),
  revoke: (deviceId: string) =>
    requestJson<{ message: string }>(`/devices/${deviceId}`, { method: 'DELETE' }, true),
};

export interface BackupPolicyInfo {
  id: string;
  name: string;
  backup_type: 'full' | 'incremental' | 'differential';
  schedule_cron: string;
  continuous_watch: boolean;
  included_paths_json: string[];
  excluded_patterns_json: string[];
  bandwidth_limit_kbps: number | null;
  dedup_enabled: boolean;
  is_active: boolean;
  created_at: string;
}

export interface BackupJobInfo {
  id: string;
  policy_id: string | null;
  device_id: string | null;
  backup_type: string;
  trigger_source: string;
  status: string;
  total_files: number;
  processed_files: number;
  bytes_scanned: number;
  bytes_uploaded: number;
  bytes_deduplicated: number;
  retry_count: number;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface RecoveryPointInfo {
  id: string;
  backup_job_id: string;
  file_count: number;
  total_bytes: number;
  is_clean: boolean;
  is_preserved: boolean;
  preservation_reason: string | null;
  verified_at: string | null;
  created_at: string;
}

export interface RecoveryJobInfo {
  id: string;
  recovery_point_id: string | null;
  file_version_id: string | null;
  status: string;
  integrity_verified: boolean;
  restored_files_count: number;
  bytes_restored: number;
  verification_proof_sha256: string | null;
  created_at: string;
}

export const backupsApi = {
  listPolicies: () => requestJson<BackupPolicyInfo[]>('/backups/policies', {}, true),
  createPolicy: (payload: {
    name: string;
    backup_type: 'full' | 'incremental' | 'differential';
    schedule_cron: string;
    included_paths: string[];
    bandwidth_limit_kbps?: number | null;
  }) =>
    requestJson<BackupPolicyInfo>(
      '/backups/policies',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  listJobs: () => requestJson<BackupJobInfo[]>('/backups', {}, true),
  startJob: (payload: {
    policy_id?: string | null;
    backup_type: 'full' | 'incremental' | 'differential';
    trigger_source?: 'manual' | 'scheduled';
  }) =>
    requestJson<BackupJobInfo>('/backups', { method: 'POST', body: JSON.stringify(payload) }, true),
  retryJob: (jobId: string) =>
    requestJson<BackupJobInfo>(`/backups/${jobId}/retry`, { method: 'POST' }, true),
  listRecoveryPoints: () => requestJson<RecoveryPointInfo[]>('/recovery-points', {}, true),
  preserveRecoveryPoint: (rpId: string, reason: string) =>
    requestJson<RecoveryPointInfo>(
      `/recovery-points/${rpId}/preserve`,
      { method: 'POST', body: JSON.stringify({ reason }) },
      true
    ),
  listRecoveryJobs: () => requestJson<RecoveryJobInfo[]>('/recovery', {}, true),
  startRecovery: (payload: { recovery_point_id: string }) =>
    requestJson<RecoveryJobInfo>(
      '/recovery',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
};

export interface ThreatDetectionInfo {
  id: string;
  model_name: string;
  model_version: string;
  detection_category: string;
  classification: 'anomaly' | 'suspected_attack' | 'confirmed_incident';
  risk_score: number;
  confidence: number;
  severity: string;
  supporting_features_json: Record<string, unknown>;
  recommended_actions_json: string[];
  is_false_positive: boolean | null;
  detected_at: string;
}

export interface SecurityIncidentInfo {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  device_id: string | null;
  preserved_recovery_point_id: string | null;
  actions_taken_json: Array<Record<string, unknown>>;
  investigation_notes_json: Array<Record<string, unknown>>;
  created_at: string;
  resolved_at: string | null;
}

export interface AuditLogInfo {
  id: string;
  sequence_number: number;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  entry_hash: string;
  signing_key_id: string;
  checkpoint_id: string | null;
  created_at: string;
}

export interface NotificationInfo {
  id: string;
  category: string;
  severity: string;
  title: string;
  body: string;
  is_read: boolean;
  created_at: string;
}

export const securityOpsApi = {
  getModelMetrics: () =>
    requestJson<Record<string, unknown>>('/security/models/metrics', {}, true),
  listDetections: () =>
    requestJson<ThreatDetectionInfo[]>('/security/detections', {}, true),
  markFalsePositive: (id: string) =>
    requestJson<ThreatDetectionInfo>(
      `/security/detections/${id}/false-positive`,
      { method: 'POST' },
      true
    ),
  listIncidents: () =>
    requestJson<SecurityIncidentInfo[]>('/security/incidents', {}, true),
  incidentAction: (id: string, payload: { action: string; note?: string }) =>
    requestJson<SecurityIncidentInfo>(
      `/security/incidents/${id}/actions`,
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  listAuditLogs: () => requestJson<AuditLogInfo[]>('/audit/logs', {}, true),
  verifyAuditChain: () =>
    requestJson<{ valid: boolean; checked_entries: number; issues: string[] }>(
      '/audit/verify',
      { method: 'POST' },
      true
    ),
  anchorCheckpoint: () =>
    requestJson<{ anchored: boolean; checkpoint_id?: string; sequence_number?: number }>(
      '/audit/checkpoint',
      { method: 'POST' },
      true
    ),
  listNotifications: () => requestJson<NotificationInfo[]>('/notifications', {}, true),
  markNotificationRead: (id: string) =>
    requestJson<{ message: string }>(`/notifications/${id}/read`, { method: 'POST' }, true),
};

export interface AnalyticsSummaryInfo {
  generated_at_utc: string;
  scope: string;
  backups: {
    total_jobs: number;
    completed_jobs: number;
    failed_jobs: number;
    paused_jobs: number;
    success_rate_pct: number;
    recovery_points_count: number;
    preserved_recovery_points: number;
  };
  recovery: {
    total_recovery_jobs: number;
    verified_recoveries: number;
  };
  storage: {
    versions_count: number;
    logical_bytes: number;
    stored_ciphertext_bytes: number;
  };
  devices: {
    total: number;
    active: number;
    isolated: number;
    revoked: number;
  };
  security: {
    threat_detections: number;
    incidents_total: number;
    incidents_open: number;
    incidents_contained_or_resolved: number;
  };
}

export interface SharedResourceInfo {
  id: string;
  file_id: string;
  allow_download: boolean;
  password_protected: boolean;
  max_downloads: number | null;
  download_count: number;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  share_token?: string | null;
  recipients: Array<{
    id: string;
    recipient_email: string;
    can_download: boolean;
    revoked_at: string | null;
    accessed_at: string | null;
  }>;
}

export const reportsAndSharingApi = {
  getSummary: () => requestJson<AnalyticsSummaryInfo>('/reports/summary', {}, true),
  downloadReport: async (format: 'pdf' | 'csv') => {
    const token = useAuthStore.getState().accessToken;
    const resp = await fetch(`${API_BASE_URL}/reports/export/${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!resp.ok) throw new ApiError(resp.status, `Export failed (${resp.status})`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securevault-report.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },
  listShares: () => requestJson<SharedResourceInfo[]>('/shares', {}, true),
  createShare: (payload: {
    file_id: string;
    recipient_email: string;
    password?: string;
    max_downloads?: number;
    expires_in_hours?: number;
  }) =>
    requestJson<SharedResourceInfo>(
      '/shares',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  revokeShare: (shareId: string) =>
    requestJson<{ message: string }>(`/shares/${shareId}`, { method: 'DELETE' }, true),
};
