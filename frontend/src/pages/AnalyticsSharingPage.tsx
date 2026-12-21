import { FormEvent, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { BarChart3, CheckCircle2, Download, Share2, Trash2 } from 'lucide-react';
import { filesApi, reportsAndSharingApi } from '../services/api';

export function AnalyticsSharingPage() {
  const queryClient = useQueryClient();
  const [selectedFileId, setSelectedFileId] = useState('');
  const [recipientEmail, setRecipientEmail] = useState('');
  const [sharePassword, setSharePassword] = useState('');
  const [maxDownloads, setMaxDownloads] = useState('5');
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const summaryQuery = useQuery({
    queryKey: ['analytics-summary'],
    queryFn: reportsAndSharingApi.getSummary,
  });
  const sharesQuery = useQuery({
    queryKey: ['shares'],
    queryFn: reportsAndSharingApi.listShares,
  });
  const filesQuery = useQuery({
    queryKey: ['vault-files-share-select'],
    queryFn: () => filesApi.list(),
  });

  const handleCreateShare = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedFileId) return;
    const res = await reportsAndSharingApi.createShare({
      file_id: selectedFileId,
      recipient_email: recipientEmail,
      password: sharePassword || undefined,
      max_downloads: Number(maxDownloads) || 5,
      expires_in_hours: 72,
    });
    setCreatedToken(res.share_token ?? null);
    setRecipientEmail('');
    setSharePassword('');
    setNotice('Encrypted share created and logged in tamper-evident audit.');
    await queryClient.invalidateQueries({ queryKey: ['shares'] });
  };

  const summary = summaryQuery.data;
  const chartData = summary
    ? [
        { name: 'Completed', count: summary.backups.completed_jobs },
        { name: 'Failed', count: summary.backups.failed_jobs },
        { name: 'Paused', count: summary.backups.paused_jobs },
        { name: 'Verified Recov.', count: summary.recovery.verified_recoveries },
        { name: 'AI Detections', count: summary.security.threat_detections },
        { name: 'SOC Incidents', count: summary.security.incidents_total },
      ]
    : [];

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
            Modules 12 &amp; 15 — Analytics, Reporting &amp; Zero-Knowledge File Sharing
          </p>
          <h1 className="text-2xl font-bold">Analytics, Exports &amp; Secure Sharing</h1>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void reportsAndSharingApi.downloadReport('csv')}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-vault-700 px-3.5 py-2 text-xs font-semibold hover:border-emerald-500"
          >
            <Download className="h-4 w-4" />
            Export CSV Report
          </button>
          <button
            type="button"
            onClick={() => void reportsAndSharingApi.downloadReport('pdf')}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <Download className="h-4 w-4" />
            Export PDF Report
          </button>
        </div>
      </div>

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {notice}
        </div>
      )}

      {/* Recharts Live Operational Metrics */}
      {summary && (
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <BarChart3 className="h-4 w-4 text-emerald-400" />
            Live PostgreSQL Operational &amp; Security Metrics (Backup Success Rate:{' '}
            {summary.backups.success_rate_pct}%)
          </h2>
          <div className="mt-4 h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip />
                <Bar dataKey="count" fill="#10b981" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      {/* Secure Encrypted File Sharing */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6 space-y-4">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Share2 className="h-4 w-4 text-cyan-400" />
            Create End-to-End Encrypted Share
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Expiring, revocable, optionally password-protected share grants. Revoking blocks future
            access; already-downloaded plaintext copies cannot be remotely erased.
          </p>
        </div>

        <form onSubmit={handleCreateShare} className="grid gap-3 md:grid-cols-4">
          <select
            required
            value={selectedFileId}
            onChange={(e) => setSelectedFileId(e.target.value)}
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          >
            <option value="">Select encrypted file...</option>
            {filesQuery.data
              ?.filter((f) => !f.is_folder)
              .map((f) => (
                <option key={f.id} value={f.id}>
                  {f.display_name} (v{f.current_version_number})
                </option>
              ))}
          </select>
          <input
            type="email"
            required
            value={recipientEmail}
            onChange={(e) => setRecipientEmail(e.target.value)}
            placeholder="Recipient email"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <input
            type="password"
            value={sharePassword}
            onChange={(e) => setSharePassword(e.target.value)}
            placeholder="Optional password (8+ chars)"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <input
            type="number"
            min={1}
            value={maxDownloads}
            onChange={(e) => setMaxDownloads(e.target.value)}
            placeholder="Max downloads"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <div className="md:col-span-4">
            <button
              type="submit"
              className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Issue Encrypted Share Grant
            </button>
          </div>
        </form>

        {createdToken && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
            Share Access Token (deliver out-of-band):{' '}
            <code className="block break-all font-mono mt-1">{createdToken}</code>
          </div>
        )}

        <div className="divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
          {sharesQuery.data?.map((s) => (
            <div key={s.id} className="flex items-center justify-between py-2.5">
              <div>
                <div className="font-semibold">
                  Recipients: {s.recipients.map((r) => r.recipient_email).join(', ')}
                </div>
                <div className="text-slate-500">
                  Downloads: {s.download_count}/{s.max_downloads ?? '∞'} •{' '}
                  {s.revoked_at ? 'REVOKED' : 'ACTIVE'}
                </div>
              </div>
              {!s.revoked_at && (
                <button
                  type="button"
                  onClick={async () => {
                    await reportsAndSharingApi.revokeShare(s.id);
                    await queryClient.invalidateQueries({ queryKey: ['shares'] });
                  }}
                  className="inline-flex items-center gap-1 text-rose-400 hover:underline"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
