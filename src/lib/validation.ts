export type ValidationError = { field: string; message: string };

export function validateLogin(username: string, password: string): ValidationError[] {
  const errors: ValidationError[] = [];
  if (!username || !username.trim()) {
    errors.push({ field: 'username', message: 'Username is required.' });
  }
  if (!password) {
    errors.push({ field: 'password', message: 'Password is required.' });
  }
  return errors;
}

export function validateRegister(
  username: string,
  password: string,
  confirmPassword: string,
): ValidationError[] {
  const errors: ValidationError[] = [];
  if (!username || !username.trim()) {
    errors.push({ field: 'username', message: 'Username is required.' });
  }
  if (!password) {
    errors.push({ field: 'password', message: 'Password is required.' });
  } else if (password.length < 6) {
    errors.push({
      field: 'password',
      message: 'Password must be at least 6 characters.',
    });
  }
  if (!confirmPassword) {
    errors.push({ field: 'confirmPassword', message: 'Please confirm your password.' });
  } else if (password !== confirmPassword) {
    errors.push({ field: 'confirmPassword', message: 'Passwords do not match.' });
  }
  return errors;
}
