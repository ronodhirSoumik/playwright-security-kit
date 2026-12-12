import { describe, expect, it } from 'vitest';
import {
  redactEvidence,
  redactHeaderValue,
  redactSetCookieHeader,
} from '../../src/engine/redact.js';

describe('redactEvidence', () => {
  it('redacts Bearer tokens, JWTs, cloud keys, private keys, and password fields', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NSJ9.signatureHere123';
    const input = `Authorization: Bearer super_secret_token_value jwt=${jwt} AKIAIOSFODNN7EXAMPLE password="mySecretPassword"`;
    const redacted = redactEvidence(input);
    expect(redacted).not.toContain('super_secret_token_value');
    expect(redacted).not.toContain('signatureHere123');
    expect(redacted).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(redacted).not.toContain('mySecretPassword');
    expect(redacted).toContain('Bearer [REDACTED]');
    expect(redacted).toContain('[REDACTED:JWT]');
    expect(redacted).toContain('[REDACTED:AWS_KEY]');
  });

  it('truncates long evidence strings cleanly', () => {
    const long = 'x'.repeat(500);
    const out = redactEvidence(long, 100);
    expect(out.length).toBeLessThan(130);
    expect(out.endsWith('...[truncated]')).toBe(true);
  });
});

describe('redactHeaderValue and redactSetCookieHeader', () => {
  it('redacts sensitive headers and cookie values while preserving attributes', () => {
    expect(redactHeaderValue('Authorization', 'Bearer abc')).toBe('[REDACTED]');
    expect(redactHeaderValue('Cookie', 'sid=secret')).toBe('[REDACTED]');
    expect(redactHeaderValue('Content-Type', 'application/json')).toBe('application/json');
    expect(redactSetCookieHeader('session_id=top_secret_val; Path=/; HttpOnly')).toBe(
      'session_id=[REDACTED]; Path=/; HttpOnly',
    );
  });
});
