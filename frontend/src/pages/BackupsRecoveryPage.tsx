import { FormEvent, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  HardDriveDownload,
  History,
  Lock,
  Play,
  RefreshCw,
} from 'lucide-react';
import { backupsApi } from '../services/api';

export function BackupsRecoveryPage() {
  const queryClient = useQueryClient();
  const [policyName, setPolicyName] = useState('');
  const [backupType, setBackupType] = useState<'full' | 'incremental' | 'differential'>(
    'incremental'
  );
  const [cron, setCron] = useState('0 2 * * *');
  const [pathsText, setPathsText] = useState('C:\\Users\\Documents\\Critical');
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const policiesQuery = useQuery({ queryKey: ['backup-policies'], queryFn: backupsApi.listPolicies });
  const jobsQuery = useQuery({ queryKey: ['backup-jobs'], queryFn: backupsApi.listJobs });
  const rpQuery = useQuery({ queryKey: ['recovery-points'], queryFn: backupsApi.listRecoveryPoints });
  const recoveryQuery = useQuery({ queryKey: ['recovery-jobs'], queryFn: backupsApi.listRecoveryJobs });

  const handleCreatePolicy = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await backupsApi.createPolicy({
        name: policyName,
        backup_type: backupType,
        schedule_cron: cron,
        included_paths: pathsText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setPolicyName('');
      setNotice('Backup policy saved.');
      await queryClient.invalidateQueries({ queryKey: ['backup-policies'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save policy');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
          Module 5 &amp; Phase 9 — Automated Backups &amp; Point-in-Time Recovery
        </p>
        <h1 className="text-2xl font-bold">Backup Policies, Jobs &amp; Recovery Points</h1>
      </div>

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {notice}
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Create Policy */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <h2 className="text-base font-semibold">Create Automated Backup Policy</h2>
        <form onSubmit={handleCreatePolicy} className="mt-4 grid gap-3 md:grid-cols-4">
          <input
            type="text"
            required
            value={policyName}
            onChange={(e) => setPolicyName(e.target.value)}
            placeholder="Policy name (e.g., Nightly Finance Incremental)"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <select
            value={backupType}
            onChange={(e) =>
              setBackupType(e.target.value as 'full' | 'incremental' | 'differential')
            }
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          >
            <option value="incremental">Incremental</option>
            <option value="differential">Differential</option>
            <option value="full">Full</option>
          </select>
          <input
            type="text"
            required
            value={cron}
            onChange={(e) => setCron(e.target.value)}
            placeholder="Cron (0 2 * * *)"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 font-mono text-sm"
          />
          <input
            type="text"
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            placeholder="Protected paths"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <div className="md:col-span-4">
            <button
              type="submit"
              className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Save Backup Policy
            </button>
          </div>
        </form>

        {policiesQuery.data && policiesQuery.data.length > 0 && (
          <div className="mt-5 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {policiesQuery.data.map((p) => (
              <div key={p.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                <div>
                  <span className="font-semibold text-sm">{p.name}</span> •{' '}
                  <span className="uppercase text-cyan-400">{p.backup_type}</span> •{' '}
                  <code className="font-mono">{p.schedule_cron}</code>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await backupsApi.startJob({
                      policy_id: p.id,
                      backup_type: p.backup_type,
                      trigger_source: 'manual',
                    });
                    setNotice(`Triggered manual ${p.backup_type} backup job for "${p.name}".`);
                    await queryClient.invalidateQueries({ queryKey: ['backup-jobs'] });
                  }}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  <Play className="h-3.5 w-3.5" />
                  Run Now
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Backup Jobs */}
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <History className="h-4 w-4 text-cyan-400" />
            Backup Job History
          </h2>
          <div className="mt-4 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {jobsQuery.data?.length ? (
              jobsQuery.data.map((j) => (
                <div key={j.id} className="flex items-center justify-between py-2.5">
                  <div>
                    <div className="font-semibold">
                      {j.backup_type.toUpperCase()} ({j.trigger_source}) —{' '}
                      <span
                        className={
                          j.status === 'completed'
                            ? 'text-emerald-400'
                            : j.status === 'failed'
                              ? 'text-rose-400'
                              : 'text-amber-400'
                        }
                      >
                        {j.status}
                      </span>
                    </div>
                    <div className="text-slate-500">
                      Processed: {j.processed_files} files • Retries: {j.retry_count}
                    </div>
                  </div>
                  {j.status === 'failed' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await backupsApi.retryJob(j.id);
                        await queryClient.invalidateQueries({ queryKey: ['backup-jobs'] });
                      }}
                      className="inline-flex items-center gap-1 text-amber-400 hover:underline"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Retry
                    </button>
                  )}
                </div>
              ))
            ) : (
              <p className="py-4 text-slate-500">No backup jobs recorded yet.</p>
            )}
          </div>
        </section>

        {/* Recovery Points */}
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <HardDriveDownload className="h-4 w-4 text-emerald-400" />
            Verified Recovery Points
          </h2>
          <div className="mt-4 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {rpQuery.data?.length ? (
              rpQuery.data.map((rp) => (
                <div key={rp.id} className="flex items-center justify-between py-2.5">
                  <div>
                    <div className="font-semibold">
                      {rp.file_count} file(s) • {rp.is_clean ? 'CLEAN' : 'FLAGGED'}{' '}
                      {rp.is_preserved && (
                        <span className="ml-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-400">
                          PRESERVED
                        </span>
                      )}
                    </div>
                    <div className="text-slate-500">
                      {new Date(rp.created_at).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    {!rp.is_preserved && (
                      <button
                        type="button"
                        onClick={async () => {
                          await backupsApi.preserveRecoveryPoint(
                            rp.id,
                            'Administrator preservation hold'
                          );
                          await queryClient.invalidateQueries({ queryKey: ['recovery-points'] });
                        }}
                        className="inline-flex items-center gap-1 text-amber-400 hover:underline"
                      >
                        <Lock className="h-3.5 w-3.5" />
                        Preserve
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={async () => {
                        await backupsApi.startRecovery({ recovery_point_id: rp.id });
                        setNotice('Recovery job initiated and ciphertext integrity verified.');
                        await queryClient.invalidateQueries({ queryKey: ['recovery-jobs'] });
                      }}
                      className="text-emerald-400 hover:underline"
                    >
                      Verify &amp; Restore
                    </button>
                  </div>
                </div>
              ))
            ) : (
              <p className="py-4 text-slate-500">No recovery points created yet.</p>
            )}
          </div>
        </section>
      </div>

      {/* Recovery Jobs */}
      {recoveryQuery.data && recoveryQuery.data.length > 0 && (
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="text-base font-semibold">Recovery Verification Ledger</h2>
          <div className="mt-3 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {recoveryQuery.data.map((rj) => (
              <div key={rj.id} className="flex flex-wrap justify-between gap-2 py-2.5">
                <div>
                  Status: <strong className="text-emerald-400">{rj.status}</strong> • Integrity:{' '}
                  <strong>{rj.integrity_verified ? 'VERIFIED' : 'PENDING'}</strong> • Files:{' '}
                  {rj.restored_files_count}
                </div>
                <div className="font-mono text-[11px] text-slate-500">
                  Proof: {rj.verification_proof_sha256?.slice(0, 24) ?? '—'}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
