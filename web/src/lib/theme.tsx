import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

export type Theme = 'dark' | 'light';

const STORAGE_KEY = 'hosting-panel:theme';

function readStoredTheme(): Theme {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY);
    if (val === 'light' || val === 'dark') {
      return val;
    }
  } catch {
    // Ignore storage restriction errors in sandboxed/private frames
  }
  return 'dark';
}

function applyThemeToDocument(theme: Theme): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.setAttribute('data-theme', theme);
  root.classList.toggle('dark', theme === 'dark');
  root.style.colorScheme = theme;
}

export interface ThemeContextValue {
  theme: Theme;
  setTheme: (next: Theme) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export interface ThemeProviderProps {
  initialTheme?: Theme;
  children: ReactNode;
}

export function ThemeProvider({ initialTheme, children }: ThemeProviderProps) {
  const [theme, setThemeState] = useState<Theme>(() => {
    const resolved = initialTheme ?? readStoredTheme();
    applyThemeToDocument(resolved);
    return resolved;
  });

  useEffect(() => {
    applyThemeToDocument(theme);
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // Ignore storage write errors
    }
  }, [theme]);

  const setTheme = useCallback((next: Theme) => {
    setThemeState(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setThemeState((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const value = useMemo<ThemeContextValue>(
    () => ({ theme, setTheme, toggleTheme }),
    [theme, setTheme, toggleTheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    // Graceful fallback when a single component is rendered in isolation in unit tests
    return {
      theme: (typeof document !== 'undefined' &&
      document.documentElement.getAttribute('data-theme') === 'light'
        ? 'light'
        : 'dark') as Theme,
      setTheme: (next) => {
        applyThemeToDocument(next);
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch {
          // noop
        }
      },
      toggleTheme: () => {
        const current =
          typeof document !== 'undefined' &&
          document.documentElement.getAttribute('data-theme') === 'light'
            ? 'light'
            : 'dark';
        const next: Theme = current === 'dark' ? 'light' : 'dark';
        applyThemeToDocument(next);
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch {
          // noop
        }
      },
    };
  }
  return ctx;
}
