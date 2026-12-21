import { FormEvent, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Laptop,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { authApi, usersApi } from '../services/api';
import { useAuthStore } from '../stores/authStore';

export function AccountSecurityPage() {
  const queryClient = useQueryClient();
  const { user, setUser, clearAuth } = useAuthStore();

  const [fullName, setFullName] = useState(user?.full_name ?? '');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // TOTP enrollment state
  const [totpSetup, setTotpSetup] = useState<{
    method_id: string;
    secret: string;
    provisioning_uri: string;
  } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  // Change password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const meQuery = useQuery({
    queryKey: ['users-me'],
    queryFn: async () => {
      const profile = await usersApi.getMe();
      setUser(profile);
      setFullName(profile.full_name);
      return profile;
    },
  });

  const sessionsQuery = useQuery({
    queryKey: ['auth-sessions'],
    queryFn: authApi.listSessions,
  });

  const mfaMethodsQuery = useQuery({
    queryKey: ['mfa-methods'],
    queryFn: authApi.listMfaMethods,
  });

  const loginHistoryQuery = useQuery({
    queryKey: ['login-history'],
    queryFn: usersApi.getLoginHistory,
  });

  const updateProfileMutation = useMutation({
    mutationFn: () => usersApi.updateMe({ full_name: fullName }),
    onSuccess: (updated) => {
      setUser(updated);
      setStatusMessage('Profile updated in PostgreSQL.');
      setErrorMessage(null);
    },
    onError: (err) => setErrorMessage(err instanceof Error ? err.message : 'Update failed'),
  });

  const revokeSessionMutation = useMutation({
    mutationFn: (sessionId: string) => authApi.revokeSession(sessionId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth-sessions'] });
      setStatusMessage('Session revoked.');
    },
  });

  const handleStartTotp = async () => {
    setErrorMessage(null);
    try {
      const data = await authApi.setupTotp();
      setTotpSetup(data);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to initialize TOTP');
    }
  };

  const handleVerifyTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (!totpSetup) return;
    setErrorMessage(null);
    try {
      const res = await authApi.verifyTotpSetup({
        method_id: totpSetup.method_id,
        code: totpCode,
      });
      setRecoveryCodes(res.recovery_codes);
      setTotpSetup(null);
      setTotpCode('');
      setStatusMessage(res.message);
      void queryClient.invalidateQueries({ queryKey: ['users-me'] });
      void queryClient.invalidateQueries({ queryKey: ['mfa-methods'] });
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Invalid TOTP code');
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    try {
      const res = await authApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setStatusMessage(res.message);
      void queryClient.invalidateQueries({ queryKey: ['auth-sessions'] });
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Password change failed');
    }
  };

  const profile = meQuery.data ?? user;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
            Module 1 — Identity &amp; Access Management
          </p>
          <h1 className="text-2xl font-bold">Account Security &amp; Session Control</h1>
        </div>
        {profile && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`rounded-full border px-3 py-1 font-semibold ${
                profile.mfa_enabled
                  ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-400'
                  : 'border-amber-500/30 bg-amber-500/15 text-amber-400'
              }`}
            >
              {profile.mfa_enabled ? 'MFA Enabled' : 'MFA Recommended'}
            </span>
            <span
              className={`rounded-full border px-3 py-1 font-semibold ${
                profile.email_verified_at
                  ? 'border-cyan-500/30 bg-cyan-500/15 text-cyan-400'
                  : 'border-amber-500/30 bg-amber-500/15 text-amber-400'
              }`}
            >
              {profile.email_verified_at ? 'Email Verified' : 'Email Unverified'}
            </span>
          </div>
        )}
      </div>

      {statusMessage && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {statusMessage}
        </div>
      )}
      {errorMessage && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {errorMessage}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Profile */}
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="text-base font-semibold">Profile Details</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              updateProfileMutation.mutate();
            }}
            className="mt-4 space-y-4"
          >
            <div>
              <label className="block text-xs font-semibold uppercase text-slate-500 dark:text-slate-400">
                Email
              </label>
              <input
                type="email"
                disabled
                value={profile?.email ?? ''}
                className="mt-1 w-full rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-100 dark:bg-vault-800/50 px-3.5 py-2 text-sm opacity-75"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase text-slate-500 dark:text-slate-400">
                Full Name
              </label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="mt-1 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={updateProfileMutation.isPending}
              className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 transition"
            >
              Save Profile
            </button>
          </form>
        </section>

        {/* Change Password */}
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            Change Password
          </h2>
          <form onSubmit={handleChangePassword} className="mt-4 space-y-3">
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="Current password"
              className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
            />
            <input
              type="password"
              required
              minLength={12}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New password (12+ chars, upper/lower/digit/symbol)"
              className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
            />
            <button
              type="submit"
              className="rounded-xl bg-slate-900 dark:bg-vault-700 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-600 transition"
            >
              Update Password &amp; Revoke Other Sessions
            </button>
          </form>
        </section>
      </div>

      {/* Multi-Factor Authentication */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Multi-Factor Authentication (TOTP, Passkeys &amp; Recovery Codes)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              TOTP secrets are encrypted at rest with AES-256-GCM; recovery codes are salted hashes.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleStartTotp}
              className="rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition"
            >
              Enroll TOTP Authenticator
            </button>
            {profile?.mfa_enabled && (
              <button
                type="button"
                onClick={async () => {
                  const res = await authApi.regenerateRecoveryCodes();
                  setRecoveryCodes(res.recovery_codes);
                  setStatusMessage(res.message);
                  void queryClient.invalidateQueries({ queryKey: ['mfa-methods'] });
                }}
                className="rounded-xl border border-slate-300 dark:border-vault-700 px-3.5 py-2 text-xs font-semibold hover:border-emerald-500 transition"
              >
                Regenerate Recovery Codes
              </button>
            )}
          </div>
        </div>

        {totpSetup && (
          <form
            onSubmit={handleVerifyTotp}
            className="mt-4 space-y-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4"
          >
            <div className="text-xs font-semibold text-emerald-400">
              Add this TOTP secret to your authenticator app, then enter the 6-digit code:
            </div>
            <div className="rounded-lg bg-slate-900/80 p-3 font-mono text-xs text-emerald-300 break-all">
              Secret: {totpSetup.secret}
            </div>
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit TOTP code"
                className="rounded-xl border border-slate-300 dark:border-vault-700 bg-white dark:bg-vault-800 px-3.5 py-2 font-mono text-sm"
              />
              <button
                type="submit"
                className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
              >
                Verify &amp; Activate TOTP
              </button>
            </div>
          </form>
        )}

        {recoveryCodes && (
          <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4">
            <div className="text-xs font-semibold text-amber-300">
              Save these single-use recovery codes offline right now. They will not be shown again:
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
              {recoveryCodes.map((code) => (
                <code
                  key={code}
                  className="rounded-lg bg-slate-950/80 px-2 py-1.5 text-center font-mono text-xs text-amber-200"
                >
                  {code}
                </code>
              ))}
            </div>
          </div>
        )}

        <div className="mt-4 divide-y divide-slate-200 dark:divide-vault-700/70">
          {mfaMethodsQuery.data?.length ? (
            mfaMethodsQuery.data.map((m) => (
              <div key={m.id} className="flex items-center justify-between py-3 text-sm">
                <div>
                  <div className="font-medium">{m.label}</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Type: {m.method_type}
                    {m.remaining_recovery_codes != null
                      ? ` • ${m.remaining_recovery_codes} unused codes remaining`
                      : ''}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await authApi.deleteMfaMethod(m.id);
                    void queryClient.invalidateQueries({ queryKey: ['mfa-methods'] });
                    void queryClient.invalidateQueries({ queryKey: ['users-me'] });
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 px-2.5 py-1 text-xs text-rose-400 hover:bg-rose-500/10"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove
                </button>
              </div>
            ))
          ) : (
            <p className="py-3 text-sm text-slate-500">No MFA factors enrolled yet.</p>
          )}
        </div>
      </section>

      {/* Active Sessions */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Laptop className="h-4 w-4 text-cyan-400" />
            Active &amp; Recent Sessions
          </h2>
          <button
            type="button"
            onClick={async () => {
              await authApi.logoutAll();
              clearAuth();
            }}
            className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/20"
          >
            Revoke All Sessions
          </button>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-vault-700 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2 pr-4">Device / Agent</th>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">Rotations</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-vault-700/60">
              {sessionsQuery.data?.map((s) => (
                <tr key={s.id}>
                  <td className="py-2.5 pr-4">
                    <div className="font-medium">
                      {s.device_name || 'Web Session'}{' '}
                      {s.is_current && (
                        <span className="ml-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-400">
                          CURRENT
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 pr-4 font-mono">{s.ip_address || '-'}</td>
                  <td className="py-2.5 pr-4">{s.rotation_count}</td>
                  <td className="py-2.5 pr-4">
                    {s.is_revoked ? (
                      <span className="text-rose-400">Revoked ({s.revoked_reason})</span>
                    ) : (
                      <span className="text-emerald-400">Active</span>
                    )}
                  </td>
                  <td className="py-2.5">
                    {!s.is_revoked && (
                      <button
                        type="button"
                        onClick={() => revokeSessionMutation.mutate(s.id)}
                        className="text-rose-400 hover:underline"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Login History & Suspicious Activity */}
      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <ShieldAlert className="h-4 w-4 text-amber-400" />
          Login History &amp; Suspicious Activity Detection
        </h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-vault-700 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2 pr-4">Time (UTC)</th>
                <th className="py-2 pr-4">Event</th>
                <th className="py-2 pr-4">Outcome</th>
                <th className="py-2 pr-4">IP</th>
                <th className="py-2">Risk Assessment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-vault-700/60">
              {loginHistoryQuery.data?.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2.5 pr-4 font-mono">
                    {new Date(ev.created_at).toLocaleString()}
                  </td>
                  <td className="py-2.5 pr-4">{ev.event_type}</td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={
                        ev.outcome === 'success'
                          ? 'text-emerald-400'
                          : ev.outcome === 'mfa_required'
                            ? 'text-cyan-400'
                            : 'text-rose-400'
                      }
                    >
                      {ev.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 pr-4 font-mono">{ev.ip_address || '-'}</td>
                  <td className="py-2.5">
                    <span
                      className={
                        ev.is_suspicious ? 'font-semibold text-amber-400' : 'text-slate-400'
                      }
                    >
                      Score {ev.risk_score}
                      {ev.risk_factors_json.length ? ` (${ev.risk_factors_json.join(', ')})` : ''}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
