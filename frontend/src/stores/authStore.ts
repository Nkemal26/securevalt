import { create } from 'zustand';

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  account_type: string;
  platform_role: string;
  email_verified_at: string | null;
  is_active: boolean;
  is_suspended: boolean;
  mfa_enabled: boolean;
  kdf_salt_b64: string | null;
  kdf_params_json: Record<string, unknown>;
  public_identity_key_ed25519: string | null;
  public_exchange_key_x25519: string | null;
  last_login_at: string | null;
  created_at: string;
}

interface AuthState {
  accessToken: string | null;
  refreshToken: string | null;
  sessionId: string | null;
  user: UserProfile | null;
  setSession: (payload: {
    accessToken: string;
    refreshToken: string;
    sessionId?: string | null;
    user: UserProfile;
  }) => void;
  setUser: (user: UserProfile) => void;
  clearAuth: () => void;
}

const STORAGE_KEY = 'securevault-auth-session';

function loadInitial(): Pick<AuthState, 'accessToken' | 'refreshToken' | 'sessionId' | 'user'> {
  if (typeof window === 'undefined') {
    return { accessToken: null, refreshToken: null, sessionId: null, user: null };
  }
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return { accessToken: null, refreshToken: null, sessionId: null, user: null };
    return JSON.parse(raw);
  } catch {
    return { accessToken: null, refreshToken: null, sessionId: null, user: null };
  }
}

const initial = loadInitial();

export const useAuthStore = create<AuthState>((set) => ({
  ...initial,
  setSession: ({ accessToken, refreshToken, sessionId = null, user }) => {
    const next = { accessToken, refreshToken, sessionId, user };
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    set(next);
  },
  setUser: (user) =>
    set((state) => {
      const next = {
        accessToken: state.accessToken,
        refreshToken: state.refreshToken,
        sessionId: state.sessionId,
        user,
      };
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      return { user };
    }),
  clearAuth: () => {
    sessionStorage.removeItem(STORAGE_KEY);
    set({ accessToken: null, refreshToken: null, sessionId: null, user: null });
  },
}));
