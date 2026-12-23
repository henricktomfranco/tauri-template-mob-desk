import { describe, expect, it } from 'vitest';
import { validateLogin, validateRegister } from './validation';

describe('validateLogin', () => {
  it('returns no errors for valid input', () => {
    expect(validateLogin('alice', 'password123')).toEqual([]);
  });

  it('reports missing username', () => {
    expect(validateLogin('', 'password123')).toEqual([
      { field: 'username', message: 'Username is required.' },
    ]);
  });

  it('reports missing password', () => {
    expect(validateLogin('alice', '')).toEqual([
      { field: 'password', message: 'Password is required.' },
    ]);
  });

  it('reports both missing', () => {
    expect(validateLogin('', '')).toEqual([
      { field: 'username', message: 'Username is required.' },
      { field: 'password', message: 'Password is required.' },
    ]);
  });
});

describe('validateRegister', () => {
  it('returns no errors for valid input', () => {
    expect(validateRegister('alice', 'password123', 'password123')).toEqual([]);
  });

  it('reports missing username', () => {
    expect(validateRegister('', 'password123', 'password123')).toEqual([
      { field: 'username', message: 'Username is required.' },
    ]);
  });

  it('reports short password', () => {
    expect(validateRegister('alice', 'abc', 'abc')).toEqual([
      { field: 'password', message: 'Password must be at least 6 characters.' },
    ]);
  });

  it('reports missing confirm password', () => {
    expect(validateRegister('alice', 'password123', '')).toEqual([
      { field: 'confirmPassword', message: 'Please confirm your password.' },
    ]);
  });

  it('reports mismatched passwords', () => {
    expect(validateRegister('alice', 'password123', 'other')).toEqual([
      { field: 'confirmPassword', message: 'Passwords do not match.' },
    ]);
  });
});
