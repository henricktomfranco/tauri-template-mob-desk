import { createContext, useContext, useEffect, useState, useCallback, ReactNode } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export interface User {
  id: string;
  username: string;
  createdAt: string;
}

export interface Note {
  id: string;
  user_id: string;
  title: string;
  content: string;
  created_at: string;
  updated_at: string;
}

interface AuthContextType {
  user: User | null;
  loading: boolean;
  notes: Note[];
  register: (username: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  login: (username: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  logout: () => Promise<void>;
  currentUser: () => Promise<void>;
  createNote: (title: string, content: string) => Promise<{ ok: boolean; note?: Note; error?: string }>;
  getNotes: () => Promise<void>;
  updateNote: (id: string, title: string, content: string) => Promise<{ ok: boolean; error?: string }>;
  deleteNote: (id: string) => Promise<{ ok: boolean; error?: string }>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [notes, setNotes] = useState<Note[]>([]);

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

  const createNote = useCallback(async (title: string, content: string) => {
    try {
      if (!user) return { ok: false, error: 'Not authenticated' };
      const result = await invoke<{ ok: boolean; note?: Note; error?: string }>('note_create', {
        user_id: user.id,
        title,
        content,
      });
      if (result.ok && result.note) {
        setNotes((prev) => [result.note!, ...prev]);
        return { ok: true, note: result.note };
      }
      return { ok: false, error: result.error };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? 'Create note failed' };
    }
  }, [user]);

  const getNotes = useCallback(async () => {
    try {
      if (!user) return;
      const result = await invoke<{ ok: boolean; notes?: Note[]; error?: string }>('note_list', {
        user_id: user.id,
      });
      if (result.ok && result.notes) {
        setNotes(result.notes);
      }
    } catch {
      // ignore errors on notes load
    }
  }, [user]);

  const updateNote = useCallback(async (id: string, title: string, content: string) => {
    try {
      await invoke('note_update', { id, title, content });
      await getNotes();
      return { ok: true };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? 'Update note failed' };
    }
  }, [getNotes]);

  const deleteNote = useCallback(async (id: string) => {
    try {
      await invoke('note_delete', { id });
      setNotes((prev) => prev.filter((n) => n.id !== id));
      return { ok: true };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? 'Delete note failed' };
    }
  }, []);

  const currentUser = useCallback(async () => {
    try {
      const result = await invoke<{ ok: boolean; user?: User; error?: string }>('auth_current_user');
      if (result.ok && result.user) {
        setUser(result.user);
      } else {
        setUser(null);
        setNotes([]);
      }
    } catch {
      setUser(null);
      setNotes([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (user) {
      getNotes();
    } else {
      setNotes([]);
    }
  }, [user, getNotes]);

  useEffect(() => {
    currentUser();

    let unlisten: (() => void) | null = null;
    listen<'auth_logged_out'>('auth_logged_out', () => {
      setUser(null);
      setNotes([]);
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
    <AuthContext.Provider
      value={{
        user,
        loading,
        notes,
        register,
        login,
        logout,
        currentUser,
        createNote,
        getNotes,
        updateNote,
        deleteNote,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}
