import { ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  BarChart3,
  Building2,
  FolderLock,
  HardDriveDownload,
  KeyRound,
  Laptop,
  LogIn,
  LogOut,
  Moon,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserPlus,
} from 'lucide-react';
import { authApi } from '../services/api';
import { useAuthStore } from '../stores/authStore';
import { useThemeStore } from '../stores/themeStore';

export function AppShell({ children }: { children: ReactNode }) {
  const { theme, toggleTheme } = useThemeStore();
  const { user, accessToken, clearAuth } = useAuthStore();
  const location = useLocation();
  const navigate = useNavigate();

  const handleLogout = async () => {
    try {
      if (accessToken) {
        await authApi.logout();
      }
    } catch {
      // Clear local session regardless of network/revocation state
    } finally {
      clearAuth();
      navigate('/login');
    }
  };

  const navLinkClass = (path: string) =>
    `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition ${
      location.pathname === path
        ? 'bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30'
        : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
    }`;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-vault-950 dark:text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-200 dark:border-vault-700/80 bg-white/85 dark:bg-vault-900/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <Link to="/" className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-500 ring-1 ring-emerald-500/30">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-base font-bold tracking-tight">SecureVault</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Zero-Knowledge Cloud Backup &amp; Cyber Resilience
              </div>
            </div>
          </Link>

          <nav className="flex flex-wrap items-center gap-2">
            <Link to="/status" className={navLinkClass('/status')}>
              <Activity className="h-4 w-4" />
              System Diagnostics
            </Link>

            {user ? (
              <>
                <Link to="/files" className={navLinkClass('/files')}>
                  <FolderLock className="h-4 w-4" />
                  Encrypted Files
                </Link>
                <Link to="/devices" className={navLinkClass('/devices')}>
                  <Laptop className="h-4 w-4" />
                  Devices
                </Link>
                <Link to="/backups" className={navLinkClass('/backups')}>
                  <HardDriveDownload className="h-4 w-4" />
                  Backups &amp; Recovery
                </Link>
                <Link to="/soc" className={navLinkClass('/soc')}>
                  <ShieldAlert className="h-4 w-4" />
                  SOC &amp; AI
                </Link>
                <Link to="/analytics" className={navLinkClass('/analytics')}>
                  <BarChart3 className="h-4 w-4" />
                  Reports &amp; Sharing
                </Link>
                <Link to="/vault-keys" className={navLinkClass('/vault-keys')}>
                  <KeyRound className="h-4 w-4" />
                  Vault Keys
                </Link>
                <Link to="/organizations" className={navLinkClass('/organizations')}>
                  <Building2 className="h-4 w-4" />
                  Organizations
                </Link>
                <Link to="/security" className={navLinkClass('/security')}>
                  <ShieldCheck className="h-4 w-4" />
                  Account &amp; Security
                </Link>
                <span className="hidden md:inline-block rounded-lg bg-slate-100 dark:bg-vault-800 px-2.5 py-1 text-xs text-slate-600 dark:text-slate-300">
                  {user.email}
                </span>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-sm font-medium text-rose-400 hover:bg-rose-500/20 transition"
                >
                  <LogOut className="h-4 w-4" />
                  Sign Out
                </button>
              </>
            ) : (
              <>
                <Link to="/login" className={navLinkClass('/login')}>
                  <LogIn className="h-4 w-4" />
                  Sign In
                </Link>
                <Link to="/register" className={navLinkClass('/register')}>
                  <UserPlus className="h-4 w-4" />
                  Create Account
                </Link>
              </>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="rounded-lg border border-slate-300 dark:border-vault-700 bg-white dark:bg-vault-800 p-2 hover:border-emerald-500/50 transition"
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
    </div>
  );
}
