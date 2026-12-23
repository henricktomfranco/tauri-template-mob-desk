import { useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Button } from '@/components/Button';
import { Input } from '@/components/Input';
import { validateLogin } from '@/lib/validation';

export default function LoginPage(): JSX.Element {
  const { login, loading } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [errors, setErrors] = useState<{ field: string; message: string }[]>([]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const validation = validateLogin(username, password);
    if (validation.length > 0) {
      setErrors(validation);
      return;
    }
    setErrors([]);
    const result = await login(username.trim(), password);
    if (!result.ok) setErrors([{ field: 'password', message: result.error ?? 'Login failed' }]);
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <h2 className="text-2xl font-bold tracking-tight">Sign in</h2>
      <Input
        label="Username"
        value={username}
        onChange={(e) => setUsername(e.target.value)}
        error={errors.find((e) => e.field === 'username')?.message}
        required
      />
      <Input
        label="Password"
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        error={errors.find((e) => e.field === 'password')?.message}
        required
      />
      <Button type="submit" disabled={loading} className="w-full">
        {loading ? 'Signing in…' : 'Sign in'}
      </Button>
    </form>
  );
}
