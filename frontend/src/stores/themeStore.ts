import { create } from 'zustand';

type Theme = 'dark' | 'light';

interface ThemeState {
  theme: Theme;
  toggleTheme: () => void;
  setTheme: (theme: Theme) => void;
}

const applyThemeClass = (theme: Theme) => {
  const root = document.documentElement;
  if (theme === 'dark') {
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
  }
  localStorage.setItem('securevault-theme', theme);
};

const initialTheme: Theme =
  (typeof window !== 'undefined' &&
    (localStorage.getItem('securevault-theme') as Theme | null)) ||
  'dark';

if (typeof window !== 'undefined') {
  applyThemeClass(initialTheme);
}

export const useThemeStore = create<ThemeState>((set) => ({
  theme: initialTheme,
  toggleTheme: () =>
    set((state) => {
      const next: Theme = state.theme === 'dark' ? 'light' : 'dark';
      applyThemeClass(next);
      return { theme: next };
    }),
  setTheme: (theme) => {
    applyThemeClass(theme);
    set({ theme });
  },
}));
