import { describe, expect, it } from 'vitest';
import {
  computeAuthFingerprint,
  markPublicEndpoints,
  normalizeAndDeduplicateExchanges,
  normalizeHeaders,
  normalizeRoutePath,
} from '../../src/capture/normalizer.js';
import type { CapturedExchange } from '../../src/types.js';

describe('normalizeRoutePath', () => {
  it('replaces numeric IDs, UUIDs, and long hex hashes while keeping semantic segments', () => {
    expect(normalizeRoutePath('/')).toBe('/');
    expect(normalizeRoutePath('/api/users/12345/orders/98')).toBe('/api/users/{id}/orders/{id}');
    expect(normalizeRoutePath('/items/550e8400-e29b-41d4-a716-446655440000')).toBe('/items/{uuid}');
    expect(normalizeRoutePath('/tokens/0123456789abcdef0123456789abcdef')).toBe('/tokens/{hex}');
    expect(normalizeRoutePath('/api/auth/forgot-password/')).toBe('/api/auth/forgot-password/');
  });
});

describe('normalizeHeaders', () => {
  it('lowercases header names and preserves multi-value set-cookie headers via newline', () => {
    const normalized = normalizeHeaders([
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Set-Cookie', value: 'a=1; HttpOnly' },
      { name: 'Set-Cookie', value: 'b=2; Path=/' },
      { name: 'Vary', value: 'Origin' },
      { name: 'Vary', value: 'Accept-Encoding' },
    ]);
    expect(normalized['content-type']).toBe('application/json');
    expect(normalized['set-cookie']).toBe('a=1; HttpOnly\nb=2; Path=/');
    expect(normalized['vary']).toBe('Origin, Accept-Encoding');
  });
});

describe('computeAuthFingerprint', () => {
  it('returns anonymous when no auth headers exist and hashes credential values', () => {
    expect(computeAuthFingerprint({ accept: 'application/json' })).toBe('anonymous');
    const fp1 = computeAuthFingerprint({ authorization: 'Bearer secret-token-1' });
    const fp2 = computeAuthFingerprint({ authorization: 'Bearer secret-token-2' });
    expect(fp1).toMatch(/^auth:[0-9a-f]{16}$/);
    expect(fp1).not.toBe(fp2);
    expect(fp1).not.toContain('secret-token');
  });
});

describe('markPublicEndpoints and normalizeAndDeduplicateExchanges', () => {
  const baseExchange: CapturedExchange = {
    id: '1',
    method: 'GET',
    url: 'http://localhost:3000/api/posts/10',
    origin: 'http://localhost:3000',
    canonicalPath: '/api/posts/{id}',
    queryParams: ['page'],
    requestHeaders: {},
    statusCode: 200,
    responseHeaders: {},
    authFingerprint: 'anonymous',
    isPublic: false,
  };

  it('marks routes seen anonymously with 2xx/3xx as public and deduplicates identical routes', () => {
    const authedSameRoute: CapturedExchange = {
      ...baseExchange,
      id: '2',
      url: 'http://localhost:3000/api/posts/11',
      authFingerprint: 'auth:1234567890abcdef',
    };
    const duplicateAuthed: CapturedExchange = {
      ...authedSameRoute,
      id: '3',
      url: 'http://localhost:3000/api/posts/12',
      console: [{ level: 'log', text: 'loaded' }],
    };
    const privateRoute: CapturedExchange = {
      ...baseExchange,
      id: '4',
      url: 'http://localhost:3000/api/admin',
      canonicalPath: '/api/admin',
      queryParams: [],
      authFingerprint: 'auth:1234567890abcdef',
    };

    const marked = markPublicEndpoints([baseExchange, authedSameRoute, privateRoute]);
    expect(marked[0]?.isPublic).toBe(true);
    expect(marked[1]?.isPublic).toBe(true);
    expect(marked[2]?.isPublic).toBe(false);

    const res = normalizeAndDeduplicateExchanges([
      baseExchange,
      authedSameRoute,
      duplicateAuthed,
      privateRoute,
    ]);
    expect(res.rawExchangesCaptured).toBe(4);
    expect(res.uniqueRoutesDiscovered).toBe(2);
    expect(res.exchanges).toHaveLength(3);
    expect(res.endpointsSeen).toEqual([
      'GET http://localhost:3000/api/admin',
      'GET http://localhost:3000/api/posts/{id}',
    ]);
    const mergedAuthed = res.exchanges.find(
      (e) => e.canonicalPath === '/api/posts/{id}' && e.authFingerprint !== 'anonymous',
    );
    expect(mergedAuthed?.console).toEqual([{ level: 'log', text: 'loaded' }]);
  });
});
