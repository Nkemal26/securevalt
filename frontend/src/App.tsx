import { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { AccountSecurityPage } from './pages/AccountSecurityPage';
import { AnalyticsSharingPage } from './pages/AnalyticsSharingPage';
import { BackupsRecoveryPage } from './pages/BackupsRecoveryPage';
import { DevicesPage } from './pages/DevicesPage';
import { FileManagerPage } from './pages/FileManagerPage';
import { LoginPage } from './pages/LoginPage';
import { OrganizationsPage } from './pages/OrganizationsPage';
import { PasswordResetPage } from './pages/PasswordResetPage';
import { RegisterPage } from './pages/RegisterPage';
import { SecuritySocPage } from './pages/SecuritySocPage';
import { SystemStatusPage } from './pages/SystemStatusPage';
import { VaultKeysPage } from './pages/VaultKeysPage';
import { useAuthStore } from './stores/authStore';

function RequireAuth({ children }: { children: ReactNode }) {
  const accessToken = useAuthStore((s) => s.accessToken);
  if (!accessToken) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

export function App() {
  return (
    <BrowserRouter>
      <AppShell>
        <Routes>
          <Route path="/" element={<Navigate to="/status" replace />} />
          <Route path="/status" element={<SystemStatusPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/reset-password" element={<PasswordResetPage />} />
          <Route
            path="/security"
            element={
              <RequireAuth>
                <AccountSecurityPage />
              </RequireAuth>
            }
          />
          <Route
            path="/organizations"
            element={
              <RequireAuth>
                <OrganizationsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/vault-keys"
            element={
              <RequireAuth>
                <VaultKeysPage />
              </RequireAuth>
            }
          />
          <Route
            path="/files"
            element={
              <RequireAuth>
                <FileManagerPage />
              </RequireAuth>
            }
          />
          <Route
            path="/devices"
            element={
              <RequireAuth>
                <DevicesPage />
              </RequireAuth>
            }
          />
          <Route
            path="/backups"
            element={
              <RequireAuth>
                <BackupsRecoveryPage />
              </RequireAuth>
            }
          />
          <Route
            path="/soc"
            element={
              <RequireAuth>
                <SecuritySocPage />
              </RequireAuth>
            }
          />
          <Route
            path="/analytics"
            element={
              <RequireAuth>
                <AnalyticsSharingPage />
              </RequireAuth>
            }
          />
          <Route path="*" element={<Navigate to="/status" replace />} />
        </Routes>
      </AppShell>
    </BrowserRouter>
  );
}

export default App;
