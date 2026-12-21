import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Bell,
  Brain,
  CheckCircle2,
  FileCheck2,
  ShieldAlert,
} from 'lucide-react';
import { securityOpsApi } from '../services/api';

export function SecuritySocPage() {
  const queryClient = useQueryClient();
  const [auditVerifyResult, setAuditVerifyResult] = useState<{
    valid: boolean;
    checked_entries: number;
    issues: string[];
  } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const metricsQuery = useQuery({
    queryKey: ['ai-metrics'],
    queryFn: securityOpsApi.getModelMetrics,
  });
  const detectionsQuery = useQuery({
    queryKey: ['threat-detections'],
    queryFn: securityOpsApi.listDetections,
  });
  const incidentsQuery = useQuery({
    queryKey: ['security-incidents'],
    queryFn: securityOpsApi.listIncidents,
  });
  const auditQuery = useQuery({
    queryKey: ['audit-logs'],
    queryFn: securityOpsApi.listAuditLogs,
  });
  const notificationsQuery = useQuery({
    queryKey: ['notifications'],
    queryFn: securityOpsApi.listNotifications,
  });

  const rfMetrics = (metricsQuery.data?.random_forest ?? null) as Record<string, unknown> | null;
  const isoMetrics = (metricsQuery.data?.isolation_forest ?? null) as Record<string, unknown> | null;

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
          Modules 9, 11, 13 &amp; 14 — AI Threat Detection, SOC, Tamper-Evident Audit &amp; Alerts
        </p>
        <h1 className="text-2xl font-bold">Security Operations Center (SOC)</h1>
      </div>

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {notice}
        </div>
      )}

      {/* AI Model Evaluation Metrics */}
      {rfMetrics && isoMetrics && (
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Brain className="h-4 w-4 text-cyan-400" />
            AI Model Evaluation Benchmarks ({String(metricsQuery.data?.model_version ?? 'v1')})
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Held-out test evaluation metrics (Isolation Forest + Random Forest). Detection is
            probabilistic and never claimed to be 100% infallible.
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/60 p-4 text-xs space-y-1">
              <div className="font-semibold text-emerald-400">Random Forest Classifier</div>
              <div>
                Precision: <strong>{String(rfMetrics.precision)}</strong> • Recall:{' '}
                <strong>{String(rfMetrics.recall)}</strong> • F1:{' '}
                <strong>{String(rfMetrics.f1_score)}</strong>
              </div>
              <div>
                False Positive Rate: <strong>{String(rfMetrics.false_positive_rate)}</strong>
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/60 p-4 text-xs space-y-1">
              <div className="font-semibold text-cyan-400">Isolation Forest Anomaly Detector</div>
              <div>
                Precision: <strong>{String(isoMetrics.precision)}</strong> • Recall:{' '}
                <strong>{String(isoMetrics.recall)}</strong> • F1:{' '}
                <strong>{String(isoMetrics.f1_score)}</strong>
              </div>
              <div>
                False Positive Rate: <strong>{String(isoMetrics.false_positive_rate)}</strong>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Active Security Incidents */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <ShieldAlert className="h-4 w-4 text-rose-400" />
          Security Incidents &amp; Human-Approved Containment
        </h2>
        <div className="mt-4 space-y-3">
          {incidentsQuery.data?.length ? (
            incidentsQuery.data.map((inc) => (
              <div
                key={inc.id}
                className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/60 p-4 text-xs space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-sm">{inc.title}</div>
                  <span className="rounded-full bg-rose-500/15 px-2.5 py-0.5 font-semibold uppercase text-rose-400">
                    {inc.status} • {inc.severity}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-300">{inc.description}</p>
                {inc.preserved_recovery_point_id && (
                  <div className="text-emerald-400">
                    Clean Recovery Point Auto-Preserved: {inc.preserved_recovery_point_id}
                  </div>
                )}
                <div className="flex flex-wrap gap-2 pt-1">
                  {inc.status === 'open' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await securityOpsApi.incidentAction(inc.id, {
                          action: 'start_investigation',
                          note: 'SOC analyst assigned investigation',
                        });
                        await queryClient.invalidateQueries({ queryKey: ['security-incidents'] });
                        await queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
                      }}
                      className="rounded-lg bg-cyan-600 px-3 py-1 font-semibold text-white"
                    >
                      Investigate
                    </button>
                  )}
                  {inc.device_id && inc.status !== 'contained' && inc.status !== 'resolved' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await securityOpsApi.incidentAction(inc.id, {
                          action: 'approve_device_isolation',
                          note: 'Analyst approved endpoint isolation',
                        });
                        setNotice('Device isolation approved and logged in tamper-evident audit.');
                        await queryClient.invalidateQueries({ queryKey: ['security-incidents'] });
                        await queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
                      }}
                      className="rounded-lg bg-amber-600 px-3 py-1 font-semibold text-white"
                    >
                      Approve Device Isolation
                    </button>
                  )}
                  {inc.status !== 'resolved' && inc.status !== 'false_positive' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await securityOpsApi.incidentAction(inc.id, {
                          action: 'resolve',
                          note: 'Incident contained and verified clean',
                        });
                        await queryClient.invalidateQueries({ queryKey: ['security-incidents'] });
                        await queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
                      }}
                      className="rounded-lg bg-emerald-600 px-3 py-1 font-semibold text-white"
                    >
                      Resolve
                    </button>
                  )}
                </div>
              </div>
            ))
          ) : (
            <p className="text-sm text-slate-500">No security incidents recorded.</p>
          )}
        </div>
      </section>

      {/* AI Detections & Notifications */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            AI Threat Detections
          </h2>
          <div className="mt-3 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {detectionsQuery.data?.length ? (
              detectionsQuery.data.map((d) => (
                <div key={d.id} className="flex items-center justify-between py-2.5">
                  <div>
                    <div className="font-semibold">
                      {d.detection_category} ({d.classification}) — Risk {d.risk_score}/100
                    </div>
                    <div className="text-slate-500">
                      Confidence: {(d.confidence * 100).toFixed(1)}% • {d.model_version}
                    </div>
                  </div>
                  {!d.is_false_positive && (
                    <button
                      type="button"
                      onClick={async () => {
                        await securityOpsApi.markFalsePositive(d.id);
                        await queryClient.invalidateQueries({ queryKey: ['threat-detections'] });
                      }}
                      className="text-slate-400 hover:text-amber-400"
                    >
                      Mark False Positive
                    </button>
                  )}
                </div>
              ))
            ) : (
              <p className="py-3 text-slate-500">No threat detections recorded.</p>
            )}
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Bell className="h-4 w-4 text-cyan-400" />
            Security &amp; Backup Notifications
          </h2>
          <div className="mt-3 divide-y divide-slate-200 dark:divide-vault-700/70 text-xs">
            {notificationsQuery.data?.length ? (
              notificationsQuery.data.map((n) => (
                <div key={n.id} className="flex items-center justify-between py-2.5">
                  <div>
                    <div className={`font-semibold ${n.is_read ? 'opacity-60' : ''}`}>
                      {n.title}
                    </div>
                    <div className="text-slate-500">{n.body}</div>
                  </div>
                  {!n.is_read && (
                    <button
                      type="button"
                      onClick={async () => {
                        await securityOpsApi.markNotificationRead(n.id);
                        await queryClient.invalidateQueries({ queryKey: ['notifications'] });
                      }}
                      className="ml-2 shrink-0 text-emerald-400 hover:underline"
                    >
                      Mark Read
                    </button>
                  )}
                </div>
              ))
            ) : (
              <p className="py-3 text-slate-500">No notifications yet.</p>
            )}
          </div>
        </section>
      </div>

      {/* Tamper-Evident Audit Ledger */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <FileCheck2 className="h-4 w-4 text-emerald-400" />
            Tamper-Evident Hash-Chained &amp; Ed25519-Signed Audit Ledger
          </h2>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={async () => {
                const res = await securityOpsApi.verifyAuditChain();
                setAuditVerifyResult(res);
              }}
              className="rounded-xl bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Verify Hash Chain &amp; Signatures
            </button>
            <button
              type="button"
              onClick={async () => {
                const cp = await securityOpsApi.anchorCheckpoint();
                setNotice(
                  cp.anchored
                    ? `Signed audit checkpoint anchored at sequence #${cp.sequence_number}.`
                    : 'No audit entries yet to checkpoint.'
                );
                await queryClient.invalidateQueries({ queryKey: ['audit-logs'] });
              }}
              className="rounded-xl border border-slate-300 dark:border-vault-700 px-3 py-1.5 text-xs font-semibold hover:border-emerald-500"
            >
              Anchor External Checkpoint
            </button>
          </div>
        </div>

        {auditVerifyResult && (
          <div
            className={`mt-4 rounded-xl border p-3 text-xs ${
              auditVerifyResult.valid
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            Chain Verification: <strong>{auditVerifyResult.valid ? 'VALID' : 'TAMPERING DETECTED'}</strong>{' '}
            ({auditVerifyResult.checked_entries} entries verified)
            {auditVerifyResult.issues.length > 0 && (
              <ul className="mt-1 list-disc pl-5">
                {auditVerifyResult.issues.map((i) => (
                  <li key={i}>{i}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-vault-700 text-slate-500">
              <tr>
                <th className="py-2 pr-3">Seq</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2 pr-3">Entry SHA-256</th>
                <th className="py-2">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-vault-700/60">
              {auditQuery.data?.map((row) => (
                <tr key={row.id}>
                  <td className="py-2 pr-3 font-mono">#{row.sequence_number}</td>
                  <td className="py-2 pr-3 font-semibold">{row.action}</td>
                  <td className="py-2 pr-3">{row.resource_type}</td>
                  <td className="py-2 pr-3 font-mono text-[11px]">
                    {row.entry_hash.slice(0, 20)}...
                  </td>
                  <td className="py-2 font-mono">{new Date(row.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
