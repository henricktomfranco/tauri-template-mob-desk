import { useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { useTheme } from '@/context/ThemeContext';
import LoginPage from '@/pages/LoginPage';
import RegisterPage from '@/pages/RegisterPage';
import Dashboard from '@/pages/Dashboard';

export default function App() {
  const { user, loading } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [route, setRoute] = useState<'login' | 'register'>('login');

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-2">
          <div className="w-8 h-8 border-4 border-primary rounded-full border-t-transparent animate-spin" />
          <p className="text-muted-foreground text-sm">Loading…</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-background sm:px-6 lg:px-8 px-4 py-4">
        <div className="w-full max-w-md space-y-6">
          <div className="flex items-center gap-2 mb-6">
            <div className="w-10 h-10 rounded-lg bg-primary flex items-center justify-center text-primary-foreground text-xl font-bold">M</div>
            <span className="text-xl font-semibold tracking-tight">MyApps</span>
          </div>
          {route === 'login' ? <LoginPage /> : <RegisterPage />}
          <div className="text-center text-sm text-muted-foreground">
            {route === 'login' ? "Don't have an account? " : 'Already have an account? '}
            <button
              onClick={() => setRoute(route === 'login' ? 'register' : 'login')}
              className="font-medium text-primary underline-offset-4 hover:underline"
            >
              {route === 'login' ? 'Sign up' : 'Sign in'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return <Dashboard user={user} theme={theme} toggleTheme={toggleTheme} />;
}
