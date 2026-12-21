import { FormEvent, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertTriangle, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { authApi } from '../services/api';
import { useAuthStore } from '../stores/authStore';

export function LoginPage() {
  const navigate = useNavigate();
  const setSession = useAuthStore((s) => s.setSession);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // MFA challenge state
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaMethod, setMfaMethod] = useState<'totp' | 'recovery_code'>('totp');
  const [mfaCode, setMfaCode] = useState('');
  const [riskAlert, setRiskAlert] = useState<string[] | null>(null);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await authApi.login({
        email,
        password,
        device_name: navigator.userAgent.slice(0, 80),
      });
      if (res.suspicious_login_detected && res.risk_factors.length) {
        setRiskAlert(res.risk_factors);
      }
      if (res.mfa_required && res.mfa_challenge_token) {
        setMfaChallengeToken(res.mfa_challenge_token);
        return;
      }
      if (res.access_token && res.refresh_token && res.user) {
        setSession({
          accessToken: res.access_token,
          refreshToken: res.refresh_token,
          sessionId: res.session_id,
          user: res.user,
        });
        navigate('/security');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setLoading(false);
    }
  };

  const handleMfaVerify = async (e: FormEvent) => {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    setError(null);
    setLoading(true);
    try {
      const res = await authApi.verifyMfa({
        mfa_challenge_token: mfaChallengeToken,
        method: mfaMethod,
        code: mfaCode,
      });
      if (res.access_token && res.refresh_token && res.user) {
        setSession({
          accessToken: res.access_token,
          refreshToken: res.refresh_token,
          sessionId: res.session_id,
          user: res.user,
        });
        navigate('/security');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-md py-8">
      <div className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-8 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400">
            {mfaChallengeToken ? <ShieldCheck className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
          </div>
          <div>
            <h1 className="text-xl font-bold">
              {mfaChallengeToken ? 'Multi-Factor Verification' : 'Sign in to SecureVault'}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {mfaChallengeToken
                ? 'Complete second-factor authentication to unlock your session.'
                : 'Zero-knowledge session authentication with rotating refresh tokens.'}
            </p>
          </div>
        </div>

        {riskAlert && (
          <div className="mt-4 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              Suspicious login indicators recorded: <strong>{riskAlert.join(', ')}</strong>
            </div>
          </div>
        )}

        {error && (
          <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        {!mfaChallengeToken ? (
          <form onSubmit={handleLogin} className="mt-6 space-y-4">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@organization.com"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50 transition"
            >
              {loading ? 'Authenticating...' : 'Sign In'}
            </button>

            <div className="flex items-center justify-between pt-2 text-xs text-slate-500 dark:text-slate-400">
              <Link to="/reset-password" className="hover:text-emerald-400">
                Forgot password?
              </Link>
              <Link to="/register" className="font-semibold text-emerald-400 hover:underline">
                Create account
              </Link>
            </div>
          </form>
        ) : (
          <form onSubmit={handleMfaVerify} className="mt-6 space-y-4">
            <div className="flex gap-2 rounded-xl bg-slate-100 dark:bg-vault-800 p-1 text-xs font-semibold">
              <button
                type="button"
                onClick={() => setMfaMethod('totp')}
                className={`flex-1 rounded-lg py-2 transition ${
                  mfaMethod === 'totp'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                Authenticator TOTP
              </button>
              <button
                type="button"
                onClick={() => setMfaMethod('recovery_code')}
                className={`flex-1 rounded-lg py-2 transition ${
                  mfaMethod === 'recovery_code'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                Recovery Code
              </button>
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                {mfaMethod === 'totp' ? '6-Digit Authenticator Code' : 'Single-Use Recovery Code'}
              </label>
              <input
                type="text"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder={mfaMethod === 'totp' ? '123456' : 'XXXX-XXXX-XXXX'}
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 font-mono text-sm focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50 transition"
            >
              <KeyRound className="h-4 w-4" />
              {loading ? 'Verifying...' : 'Verify & Unlock Session'}
            </button>

            <button
              type="button"
              onClick={() => {
                setMfaChallengeToken(null);
                setMfaCode('');
              }}
              className="w-full text-xs text-slate-500 hover:text-slate-300"
            >
              Back to password sign-in
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
