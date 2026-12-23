import { createContext, useContext, useEffect, useState, useCallback, ReactNode } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export interface User {
  id: string;
  username: string;
  createdAt: string;
}

interface AuthContextType {
  user: User | null;
  loading: boolean;
  register: (username: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  login: (username: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  logout: () => Promise<void>;
  currentUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const register = useCallback(async (username: string, password: string) => {
    try {
      const result = await invoke<{ ok: boolean; user?: User; error?: string }>('auth_register', {
        username,
        password,
      });
      if (result.ok && result.user) {
        setUser(result.user);
        return { ok: true };
      }
      return { ok: false, error: result.error };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? 'Registration failed' };
    }
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    try {
      const result = await invoke<{ ok: boolean; user?: User; error?: string }>('auth_login', {
        username,
        password,
      });
      if (result.ok && result.user) {
        setUser(result.user);
        return { ok: true };
      }
      return { ok: false, error: result.error };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? 'Login failed' };
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await invoke('auth_logout');
    } catch {
      // ignore errors on logout
    }
    setUser(null);
  }, []);

  const currentUser = useCallback(async () => {
    try {
      const result = await invoke<{ ok: boolean; user?: User; error?: string }>('auth_current_user');
      if (result.ok && result.user) {
        setUser(result.user);
      } else {
        setUser(null);
      }
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    currentUser();

    let unlisten: (() => void) | null = null;
    listen<'auth_logged_out'>('auth_logged_out', () => {
      setUser(null);
    }).then((u) => {
      unlisten = u;
    });

    return () => {
      if (unlisten) {
        unlisten();
      }
    };
  }, [currentUser]);

  return (
    <AuthContext.Provider value={{ user, loading, register, login, logout, currentUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}
