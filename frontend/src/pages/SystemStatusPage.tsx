import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Database,
  Lock,
  RefreshCw,
  Server,
} from 'lucide-react';
import { systemApi } from '../services/api';

function StatusBadge({ status }: { status: string }) {
  const positive = status === 'connected' || status === 'healthy' || status === 'configured';
  const warn = status === 'not_configured' || status === 'degraded';

  const classes = positive
    ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
    : warn
      ? 'bg-amber-500/15 text-amber-400 border-amber-500/30'
      : 'bg-rose-500/15 text-rose-400 border-rose-500/30';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${classes}`}
    >
      {positive ? (
        <CheckCircle2 className="h-3.5 w-3.5" />
      ) : (
        <AlertTriangle className="h-3.5 w-3.5" />
      )}
      {status.replace('_', ' ')}
    </span>
  );
}

export function SystemStatusPage() {
  const healthQuery = useQuery({
    queryKey: ['system-health'],
    queryFn: systemApi.getSystemHealth,
    refetchInterval: 30000,
    retry: 1,
  });

  const settingsQuery = useQuery({
    queryKey: ['public-settings'],
    queryFn: systemApi.getPublicSettings,
    retry: 1,
  });

  const health = healthQuery.data;

  return (
    <div className="space-y-8">
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700/80 bg-white dark:bg-vault-900 p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
              Live Platform Telemetry
            </p>
            <h2 className="mt-1 text-2xl font-bold">Real-Time Infrastructure Diagnostics</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              All indicators are queried live from FastAPI, PostgreSQL, and Redis. Zero synthetic or
              mocked metrics are displayed.
            </p>
          </div>
          <div className="flex items-center gap-3">
            {health && <StatusBadge status={health.status} />}
            <button
              type="button"
              onClick={() => {
                void healthQuery.refetch();
                void settingsQuery.refetch();
              }}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-vault-700 bg-white dark:bg-vault-800 px-3 py-1.5 text-sm font-medium hover:border-emerald-500/50 transition"
            >
              <RefreshCw
                className={`h-4 w-4 ${healthQuery.isFetching ? 'animate-spin' : ''}`}
              />
              Refresh
            </button>
          </div>
        </div>

        {healthQuery.isError && (
          <div className="mt-5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
            Unable to reach FastAPI backend:{' '}
            {healthQuery.error instanceof Error
              ? healthQuery.error.message
              : 'Unknown network error'}
          </div>
        )}

        {health && (
          <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/70 p-4">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  <Server className="h-4 w-4 text-cyan-400" />
                  Control Plane API
                </span>
                <StatusBadge status="connected" />
              </div>
              <dl className="mt-3 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                <div>Version: {health.version}</div>
                <div>Environment: {health.environment}</div>
              </dl>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/70 p-4">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  <Database className="h-4 w-4 text-emerald-400" />
                  PostgreSQL
                </span>
                <StatusBadge status={health.dependencies.postgresql.status} />
              </div>
              <dl className="mt-3 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                <div>
                  Migration:{' '}
                  <code className="font-mono">
                    {health.dependencies.postgresql.alembic_revision || 'not applied'}
                  </code>
                </div>
                {health.dependencies.postgresql.error && (
                  <div
                    className="truncate text-rose-400"
                    title={health.dependencies.postgresql.error}
                  >
                    {health.dependencies.postgresql.error}
                  </div>
                )}
              </dl>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/70 p-4">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  <RefreshCw className="h-4 w-4 text-amber-400" />
                  Redis Broker
                </span>
                <StatusBadge status={health.dependencies.redis.status} />
              </div>
              <dl className="mt-3 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                <div>Version: {health.dependencies.redis.redis_version || 'unavailable'}</div>
                {health.dependencies.redis.error && (
                  <div className="truncate text-rose-400" title={health.dependencies.redis.error}>
                    {health.dependencies.redis.error}
                  </div>
                )}
              </dl>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/70 p-4">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  <Cloud className="h-4 w-4 text-indigo-400" />
                  AWS S3 Storage
                </span>
                <StatusBadge status={health.dependencies.aws_s3.status} />
              </div>
              <dl className="mt-3 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                <div>Region: {health.dependencies.aws_s3.region}</div>
                <div>
                  DR Replica:{' '}
                  {health.dependencies.aws_s3.dr_replica_configured ? 'Configured' : 'Pending'}
                </div>
              </dl>
            </div>
          </div>
        )}
      </section>

      <section className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200 dark:border-vault-700/80 bg-white dark:bg-vault-900 p-6">
          <h3 className="flex items-center gap-2 text-base font-semibold">
            <Lock className="h-4 w-4 text-emerald-400" />
            Zero-Knowledge Cryptographic Posture
          </h3>
          {health ? (
            <ul className="mt-4 space-y-2.5 text-sm text-slate-600 dark:text-slate-300">
              <li className="flex justify-between border-b border-slate-200/70 dark:border-vault-700/60 pb-2">
                <span>Client-Side Encryption</span>
                <code className="font-mono text-emerald-400">
                  {health.security_posture.client_side_cipher}
                </code>
              </li>
              <li className="flex justify-between border-b border-slate-200/70 dark:border-vault-700/60 pb-2">
                <span>Key Derivation Function</span>
                <code className="font-mono text-emerald-400">{health.security_posture.kdf}</code>
              </li>
              <li className="flex justify-between border-b border-slate-200/70 dark:border-vault-700/60 pb-2">
                <span>Asymmetric Envelopes &amp; Signatures</span>
                <code className="font-mono text-emerald-400">
                  {health.security_posture.asymmetric_primitives.join(' / ')}
                </code>
              </li>
              <li className="flex justify-between">
                <span>AWS KMS Access to Customer DEKs</span>
                <code className="font-mono text-emerald-400">
                  {health.security_posture.aws_kms_customer_dek_access ? 'ENABLED' : 'PROHIBITED'}
                </code>
              </li>
            </ul>
          ) : (
            <p className="mt-3 text-sm text-slate-500">Loading posture from API...</p>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-vault-700/80 bg-white dark:bg-vault-900 p-6">
          <h3 className="flex items-center gap-2 text-base font-semibold">
            <Database className="h-4 w-4 text-cyan-400" />
            Live PostgreSQL Metadata Records
          </h3>
          {settingsQuery.data?.error ? (
            <p className="mt-3 text-sm text-amber-400">{settingsQuery.data.error}</p>
          ) : settingsQuery.data?.items.length ? (
            <div className="mt-4 space-y-3">
              {settingsQuery.data.items.map((item) => (
                <div
                  key={item.key}
                  className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/60 p-3 text-xs"
                >
                  <div className="font-mono font-semibold text-cyan-400">{item.key}</div>
                  <pre className="mt-1 overflow-x-auto text-slate-600 dark:text-slate-300">
                    {JSON.stringify(item.value, null, 2)}
                  </pre>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-sm text-slate-500">No database records returned yet.</p>
          )}
        </div>
      </section>
    </div>
  );
}
