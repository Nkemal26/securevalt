const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || '/api/v1';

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

async function fetchJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: {
      Accept: 'application/json',
    },
    credentials: 'include',
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}: ${response.statusText}`);
  }
  return (await response.json()) as T;
}

export const systemApi = {
  getSystemHealth: () => fetchJson<SystemHealthResponse>('/health/system'),
  getPublicSettings: () => fetchJson<PublicSettingsResponse>('/system/settings/public'),
};
