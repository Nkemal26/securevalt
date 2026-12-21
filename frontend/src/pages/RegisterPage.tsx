import { FormEvent, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, UserPlus } from 'lucide-react';
import { authApi } from '../services/api';

export function RegisterPage() {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [accountType, setAccountType] = useState<'individual' | 'organization_member'>(
    'individual'
  );
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Email verification step
  const [verifyToken, setVerifyToken] = useState('');
  const [registeredEmail, setRegisteredEmail] = useState<string | null>(null);
  const [verified, setVerified] = useState(false);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await authApi.register({
        email,
        password,
        full_name: fullName,
        account_type: accountType,
      });
      setRegisteredEmail(res.user.email);
      if (res.dev_verification_token) {
        setVerifyToken(res.dev_verification_token);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyEmail = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await authApi.verifyEmail(verifyToken);
      setVerified(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Email verification failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-md py-8">
      <div className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-8 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400">
            <UserPlus className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold">Create SecureVault Account</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Passwords are protected with Argon2id; vault keys never touch the server in plaintext.
            </p>
          </div>
        </div>

        {error && (
          <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        {verified ? (
          <div className="mt-6 space-y-4 text-center">
            <CheckCircle2 className="mx-auto h-12 w-12 text-emerald-400" />
            <h2 className="text-lg font-semibold">Email Verified</h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Your account <strong>{registeredEmail}</strong> is verified and ready to sign in.
            </p>
            <Link
              to="/login"
              className="inline-block w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 transition"
            >
              Proceed to Sign In
            </Link>
          </div>
        ) : registeredEmail ? (
          <form onSubmit={handleVerifyEmail} className="mt-6 space-y-4">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              Account created for <strong>{registeredEmail}</strong>. Enter your verification token
              below to activate email verification.
            </div>
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Verification Token
              </label>
              <input
                type="text"
                required
                value={verifyToken}
                onChange={(e) => setVerifyToken(e.target.value)}
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50 transition"
            >
              {loading ? 'Verifying...' : 'Verify Email Address'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleRegister} className="mt-6 space-y-4">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Account Category
              </label>
              <div className="mt-1.5 grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setAccountType('individual')}
                  className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                    accountType === 'individual'
                      ? 'border-emerald-500 bg-emerald-500/15 text-emerald-400'
                      : 'border-slate-300 dark:border-vault-700 text-slate-500 dark:text-slate-400'
                  }`}
                >
                  Individual Vault
                </button>
                <button
                  type="button"
                  onClick={() => setAccountType('organization_member')}
                  className={`rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                    accountType === 'organization_member'
                      ? 'border-emerald-500 bg-emerald-500/15 text-emerald-400'
                      : 'border-slate-300 dark:border-vault-700 text-slate-500 dark:text-slate-400'
                  }`}
                >
                  Organization Account
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Full Name
              </label>
              <input
                type="text"
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Ada Lovelace"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="ada@example.org"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Strong Password
              </label>
              <input
                type="password"
                required
                minLength={12}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 12 chars, upper, lower, digit, symbol"
                className="mt-1.5 w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                Requires 12+ characters with uppercase, lowercase, number, and special character.
              </p>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50 transition"
            >
              {loading ? 'Creating Account...' : 'Create Account'}
            </button>

            <p className="text-center text-xs text-slate-500 dark:text-slate-400">
              Already registered?{' '}
              <Link to="/login" className="font-semibold text-emerald-400 hover:underline">
                Sign in
              </Link>
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
