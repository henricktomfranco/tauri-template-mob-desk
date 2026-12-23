import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { AuthProvider, useAuth } from './AuthContext';

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(),
}));
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn().mockResolvedValue(vi.fn() as any),
}));

import { invoke } from '@tauri-apps/api/core';
const mockInvoke = invoke as ReturnType<typeof vi.fn>;

function renderWithAuth(ui: React.ReactElement) {
  const results: any[] = [];
  const Probe = () => {
    results.push(useAuth());
    return null;
  };
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  root.render(
    <AuthProvider>
      {ui}
      <Probe />
    </AuthProvider>,
  );
  return {
    results,
    unmount: () => {
      root.unmount();
      document.body.removeChild(container);
    },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mockInvoke.mockImplementation(async (channel: string) => {
    if (channel === 'auth_current_user') {
      return { ok: true, user: { id: '1', username: 'alice', created_at: 't' } };
    }
    if (channel === 'auth_login') {
      return { ok: true, user: { id: '1', username: 'alice', created_at: 't' } };
    }
    if (channel === 'auth_register') {
      return { ok: true, user: { id: '2', username: 'bob', created_at: 't' } };
    }
    if (channel === 'auth_logout') {
      return undefined;
    }
    return { ok: false, error: 'unknown channel' };
  });
});

describe('AuthContext', () => {
  it('loads current user on mount', async () => {
    const { results, unmount } = renderWithAuth(<></>);
    await act(async () => {});
    expect(results[results.length - 1].user?.username).toBe('alice');
    unmount();
  });

  it('login sets user', async () => {
    const { results, unmount } = renderWithAuth(<></>);
    await act(async () => {});
    const auth = results[results.length - 1];
    const res = await auth.login('alice', 'pw');
    expect(res.ok).toBe(true);
    await act(async () => {});
    expect(results[results.length - 1].user?.username).toBe('alice');
    unmount();
  });

  it('logout clears user', async () => {
    const { results, unmount } = renderWithAuth(<></>);
    await act(async () => {});
    const auth = results[results.length - 1];
    await act(async () => {
      await auth.logout();
    });
    expect(results[results.length - 1].user).toBeNull();
    unmount();
  });

  it('session guard: unauthenticated returns null user', async () => {
    mockInvoke.mockImplementation(async (channel: string) => {
      if (channel === 'auth_current_user') return { ok: false, error: 'no session' };
      return { ok: false, error: 'unknown' };
    });
    const { results, unmount } = renderWithAuth(<></>);
    await act(async () => {});
    expect(results[results.length - 1].user).toBeNull();
    expect(results[results.length - 1].loading).toBe(false);
    unmount();
  });
});
