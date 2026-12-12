import { describe, expect, it } from 'vitest';
import { getDefaultOptions } from '../../src/config/defaults.js';
import { passiveCookiesRule } from '../../src/engine/rules/passive-cookies.js';
import { passiveHeadersRule } from '../../src/engine/rules/passive-headers.js';
import { passiveLeakageRule } from '../../src/engine/rules/passive-leakage.js';
import type { CapturedExchange } from '../../src/types.js';

function makeExchange(overrides: Partial<CapturedExchange> = {}): CapturedExchange {
  return {
    id: 'ex-1',
    method: 'GET',
    url: 'http://localhost:3000/',
    origin: 'http://localhost:3000',
    canonicalPath: '/',
    queryParams: [],
    requestHeaders: {},
    statusCode: 200,
    responseHeaders: {},
    authFingerprint: 'anonymous',
    isPublic: true,
    ...overrides,
  };
}

describe('passiveHeadersRule', () => {
  it('detects missing CSP, XCTO, clickjacking, CORS wildcard, and version disclosure', async () => {
    const opts = getDefaultOptions({});
    opts.environment = 'prod-like';
    const ex = makeExchange({
      origin: 'https://localhost:3443',
      url: 'https://localhost:3443/',
      authFingerprint: 'auth:1234',
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        'x-powered-by': 'Express/4.18',
        server: 'nginx/1.24.0',
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
      },
    });
    const findings = await passiveHeadersRule.execute(ex, { options: opts });
    const ids = findings.map((f) => f.ruleId);
    expect(ids).toContain('PSA-HDR-CSP-MISSING');
    expect(ids).toContain('PSA-HDR-XCTO-MISSING');
    expect(ids).toContain('PSA-HDR-CLICKJACKING');
    expect(ids).toContain('PSA-HDR-HSTS-MISSING');
    expect(ids).toContain('PSA-HDR-CORS-WILDCARD');
    expect(ids).toContain('PSA-HDR-VERSION-DISCLOSURE');
    expect(ids).toContain('PSA-HDR-SERVER-VERSION');
  });

  it('respects expectedAtEdge and stays silent on hardened responses', async () => {
    const opts = getDefaultOptions({});
    opts.expectedAtEdge = ['content-security-policy', 'strict-transport-security'];
    const ex = makeExchange({
      origin: 'https://localhost:3443',
      responseHeaders: {
        'content-type': 'text/html',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
      },
    });
    const findings = await passiveHeadersRule.execute(ex, { options: opts });
    expect(findings).toEqual([]);
  });

  it('handles 3xx redirects and empty headers without throwing', () => {
    const redir = makeExchange({ statusCode: 302 });
    expect(passiveHeadersRule.appliesTo(redir)).toBe(false);
  });
});

describe('passiveCookiesRule', () => {
  it('flags missing HttpOnly and SameSite while redacting cookie values', async () => {
    const opts = getDefaultOptions({});
    const ex = makeExchange({
      responseHeaders: {
        'set-cookie': 'session_id=super_secret_12345; Path=/',
      },
    });
    const findings = await passiveCookiesRule.execute(ex, { options: opts });
    expect(findings.map((f) => f.ruleId)).toEqual(['PSA-COOKIE-HTTPONLY', 'PSA-COOKIE-SAMESITE']);
    for (const f of findings) {
      expect(f.evidence).not.toContain('super_secret_12345');
    }
  });

  it('stays silent on properly hardened cookies and skips Secure check on HTTP', async () => {
    const opts = getDefaultOptions({});
    const ex = makeExchange({
      origin: 'http://localhost:3000',
      responseHeaders: {
        'set-cookie': 'session_id=abc; Path=/; HttpOnly; SameSite=Lax',
      },
    });
    const findings = await passiveCookiesRule.execute(ex, { options: opts });
    expect(findings).toEqual([]);
  });

  it('handles malformed Set-Cookie header gracefully', async () => {
    const opts = getDefaultOptions({});
    const ex = makeExchange({ responseHeaders: { 'set-cookie': 'malformed_no_equals' } });
    const findings = await passiveCookiesRule.execute(ex, { options: opts });
    expect(findings).toEqual([]);
  });
});

describe('passiveLeakageRule', () => {
  it('detects DB errors, stack traces, and leaked console tokens with redaction', async () => {
    const opts = getDefaultOptions({});
    const ex = makeExchange({
      statusCode: 500,
      responseBodySnippet: 'SQL syntax error near MySQL; at Object.run (/app/index.ts:12:4)',
      console: [
        {
          level: 'log',
          text: 'auth Bearer my_super_secret_token_99999',
        },
      ],
    });
    const findings = await passiveLeakageRule.execute(ex, { options: opts });
    const ids = findings.map((f) => f.ruleId);
    expect(ids).toContain('PSA-LEAK-DB-ERROR');
    expect(ids).toContain('PSA-LEAK-STACK-TRACE');
    expect(ids).toContain('PSA-LEAK-JWT-CONSOLE');
    for (const f of findings) {
      expect(f.evidence).not.toContain('my_super_secret_token_99999');
    }
  });

  it('does not flag a normal 200 login JSON response returning a JWT', async () => {
    const opts = getDefaultOptions({});
    const ex = makeExchange({
      statusCode: 200,
      responseBodySnippet:
        '{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig_value_here"}',
    });
    const findings = await passiveLeakageRule.execute(ex, { options: opts });
    expect(findings).toEqual([]);
  });

  it('handles empty bodies and console arrays cleanly', () => {
    const ex = makeExchange({ responseBodySnippet: '', console: [] });
    expect(passiveLeakageRule.appliesTo(ex)).toBe(false);
  });
});
