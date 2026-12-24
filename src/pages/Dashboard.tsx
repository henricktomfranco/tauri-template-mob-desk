import { useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Button } from '@/components/Button';
import Home from '@/components/Home';
import NotesPage from '@/pages/NotesPage';

interface DashboardProps {
  user: { id: string; username: string; createdAt: string };
  theme: 'light' | 'dark';
  toggleTheme: () => void;
}

export default function Dashboard({ user, theme, toggleTheme }: DashboardProps) {
  const { logout } = useAuth();
  const [view, setView] = useState<'home' | 'settings' | 'notes'>('home');

  const handleLogout = async () => {
    await logout();
  };

  const isMobile = window.innerWidth < 768;

  return (
    <div className="flex flex-col h-screen bg-background">
      {!isMobile && (
        <aside className="hidden md:flex w-60 flex-col border-r border-border bg-card p-4">
          <div className="flex items-center gap-2 mb-8">
            <div className="w-8 h-8 rounded-lg bg-primary flex items-center justify-center text-primary-foreground text-xl font-bold">M</div>
            <span className="text-xl font-bold tracking-tight">MyApps</span>
          </div>
          <nav className="space-y-1">
            <button
              onClick={() => setView('home')}
              className={cn('flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors', view === 'home' ? 'bg-primary/10 text-primary' : 'text-foreground hover:bg-accent')}
            >
              <span className="w-5">🏠</span> Home
            </button>
            <button
              onClick={() => setView('settings')}
              className={cn('flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors', view === 'settings' ? 'bg-primary/10 text-primary' : 'text-foreground hover:bg-accent')}
            >
              <span className="w-5">⚙️</span> Settings
            </button>
            <button
              onClick={() => setView('notes')}
              className={cn('flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors', view === 'notes' ? 'bg-primary/10 text-primary' : 'text-foreground hover:bg-accent')}
            >
              <span className="w-5">📝</span> Notes
            </button>
          </nav>
          <div className="mt-auto pt-4 border-t border-border">
            <button onClick={handleLogout} className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-destructive hover:bg-destructive/10">
              <span className="w-5">🚪</span> Sign out ({user.username})
            </button>
          </div>
        </aside>
      )}
      <main className="flex-1 overflow-y-auto p-4 md:p-6">
        {view === 'home' ? <Home user={user} /> : view === 'settings' ? <Settings user={user} theme={theme} toggleTheme={toggleTheme} /> : <NotesPage />}
      </main>
      {isMobile && (
        <nav className="fixed bottom-0 left-0 right-0 border-t border-border bg-background/95 backdrop-blur p-2">
          <div className="flex justify-around">
            <button
              onClick={() => setView('home')}
              className={cn('flex flex-col items-center gap-1 text-sm', view === 'home' ? 'text-primary' : 'text-muted-foreground')}
            >
              <span className="text-xl">🏠</span> Home
            </button>
            <button
              onClick={() => setView('settings')}
              className={cn('flex flex-col items-center gap-1 text-sm', view === 'settings' ? 'text-primary' : 'text-muted-foreground')}
            >
              <span className="text-xl">⚙️</span> Settings
            </button>
            <button
              onClick={() => setView('notes')}
              className={cn('flex flex-col items-center gap-1 text-sm', view === 'notes' ? 'text-primary' : 'text-muted-foreground')}
            >
              <span className="text-xl">📝</span> Notes
            </button>
            <button
              onClick={handleLogout}
              className="flex flex-col items-center gap-1 text-sm text-destructive"
            >
              <span className="text-xl">🚪</span> Sign out
            </button>
          </div>
        </nav>
      )}
    </div>
  );
}

function Settings({ user, theme, toggleTheme }: { user: { username: string }; theme: 'light' | 'dark'; toggleTheme: () => void }) {
  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-border bg-card p-6">
        <h2 className="text-lg font-semibold mb-4">Profile</h2>
        <div className="flex items-center gap-4">
          <div className="w-12 h-12 rounded-full bg-primary flex items-center justify-center text-primary-foreground font-bold text-lg">
            {user.username.charAt(0).toUpperCase()}
          </div>
          <div>
            <p className="font-medium">{user.username}</p>
            <p className="text-sm text-muted-foreground">Account member</p>
          </div>
        </div>
      </div>
      <div className="rounded-lg border border-border bg-card p-6">
        <h2 className="text-lg font-semibold mb-4">Appearance</h2>
        <div className="flex items-center justify-between">
          <div>
            <p className="font-medium">Theme</p>
            <p className="text-sm text-muted-foreground">Choose light or dark mode</p>
          </div>
          <Button onClick={toggleTheme} size="sm">
            Switch to {theme === 'light' ? 'dark' : 'light'} mode
          </Button>
        </div>
        <p className="text-xs text-muted-foreground mt-2">Current: {theme} mode</p>
      </div>
    </div>
  );
}

function cn(...classes: (string | undefined | null | false)[]): string {
  return classes.filter(Boolean).join(' ');
}
