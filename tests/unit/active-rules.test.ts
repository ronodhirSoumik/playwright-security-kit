import { describe, expect, it } from 'vitest';
import { getDefaultOptions } from '../../src/config/defaults.js';
import { authBoundaryRule, computeBodySimilarity } from '../../src/engine/rules/auth-boundary.js';
import {
  CANARY_PAYLOAD,
  CANARY_TOKEN,
  inputEncodingRule,
} from '../../src/engine/rules/input-encoding.js';
import type { ActiveHttpResponse, CapturedExchange } from '../../src/types.js';

function makeAuthedExchange(overrides: Partial<CapturedExchange> = {}): CapturedExchange {
  return {
    id: 'ex-1',
    method: 'GET',
    url: 'http://localhost:3000/api/private',
    origin: 'http://localhost:3000',
    canonicalPath: '/api/private',
    queryParams: [],
    requestHeaders: { authorization: 'Bearer secret', accept: 'application/json' },
    statusCode: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBodySnippet: '{"user":"alice","role":"admin"}',
    authFingerprint: 'auth:1234567890abcdef',
    isPublic: false,
    ...overrides,
  };
}

describe('computeBodySimilarity', () => {
  it('scores identical strings 1.0 and dissimilar SPA shells low', () => {
    expect(computeBodySimilarity('{"a":1}', '{"a":1}')).toBe(1);
    expect(computeBodySimilarity('', 'non-empty')).toBe(0);
    const sim = computeBodySimilarity(
      '{"user":"alice","email":"alice@example.com","role":"admin"}',
      '<!doctype html><html><body><div id="root">SPA Shell</div></body></html>',
    );
    expect(sim).toBeLessThan(0.3);
  });
});

describe('authBoundaryRule decision table', () => {
  const opts = getDefaultOptions({});

  it('skips anonymous, public, and non-GET/HEAD exchanges', () => {
    expect(authBoundaryRule.appliesTo(makeAuthedExchange({ authFingerprint: 'anonymous' }))).toBe(
      false,
    );
    expect(authBoundaryRule.appliesTo(makeAuthedExchange({ isPublic: true }))).toBe(false);
    expect(authBoundaryRule.appliesTo(makeAuthedExchange({ method: 'POST' }))).toBe(false);
    expect(authBoundaryRule.appliesTo(makeAuthedExchange())).toBe(true);
  });

  it('passes on 401, 403, 404, and 3xx redirect to login', async () => {
    const responses: ActiveHttpResponse[] = [
      { status: 401, headers: {}, body: 'Unauthorized' },
      { status: 403, headers: {}, body: 'Forbidden' },
      { status: 404, headers: {}, body: 'Not Found' },
      { status: 302, headers: { location: '/login?next=/api/private' }, body: '' },
    ];
    for (const resp of responses) {
      const findings = await authBoundaryRule.execute(makeAuthedExchange(), {
        options: opts,
        httpClient: { request: () => Promise.resolve(resp) },
      });
      expect(findings).toEqual([]);
    }
  });

  it('reports high-confidence finding when 200 matches authenticated body', async () => {
    let sentHeaders: Record<string, string> | undefined;
    const findings = await authBoundaryRule.execute(makeAuthedExchange(), {
      options: opts,
      httpClient: {
        request: (_m, _u, headers) => {
          sentHeaders = headers;
          return Promise.resolve({
            status: 200,
            headers: {},
            body: '{"user":"alice","role":"admin"}',
          });
        },
      },
    });
    expect(sentHeaders?.authorization).toBeUndefined();
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('PSA-AUTH-UNAUTH-BYPASS');
    expect(findings[0]?.severity).toBe('high');
    expect(findings[0]?.confidence).toBe('high');
  });

  it('reports info/low-confidence inconclusive finding when 200 returns dissimilar SPA shell', async () => {
    const findings = await authBoundaryRule.execute(makeAuthedExchange(), {
      options: opts,
      httpClient: {
        request: () =>
          Promise.resolve({
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: '<!doctype html><html><body><div id="root">Loading App</div></body></html>',
          }),
      },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('PSA-AUTH-INCONCLUSIVE');
    expect(findings[0]?.severity).toBe('info');
    expect(findings[0]?.confidence).toBe('low');
  });
});

describe('inputEncodingRule', () => {
  const opts = getDefaultOptions({});

  it('applies only to GET HTML exchanges with query parameters', () => {
    expect(
      inputEncodingRule.appliesTo(
        makeAuthedExchange({
          url: 'http://localhost:3000/search?q=test',
          queryParams: ['q'],
          responseHeaders: { 'content-type': 'text/html' },
        }),
      ),
    ).toBe(true);
    expect(
      inputEncodingRule.appliesTo(
        makeAuthedExchange({
          url: 'http://localhost:3000/api/search?q=test',
          queryParams: ['q'],
          responseHeaders: { 'content-type': 'application/json' },
        }),
      ),
    ).toBe(false);
  });

  it('detects unencoded raw HTML or DOM injection and stays silent on safe/ignored pages', async () => {
    const ex = makeAuthedExchange({
      url: 'http://localhost:3000/search?q=hello',
      canonicalPath: '/search',
      queryParams: ['q'],
      responseHeaders: { 'content-type': 'text/html' },
    });

    const unsafeFindings = await inputEncodingRule.execute(ex, {
      options: opts,
      browserChecker: {
        checkCanaryReflection: (url, tok, payload) => {
          expect(new URL(url).searchParams.get('q')).toBe(CANARY_PAYLOAD);
          expect(tok).toBe(CANARY_TOKEN);
          expect(payload).toBe(CANARY_PAYLOAD);
          return Promise.resolve({
            rawHtmlUnencoded: false,
            domElementInjected: true,
            domTextContainsToken: true,
            statusCode: 200,
          });
        },
      },
    });
    expect(unsafeFindings).toHaveLength(1);
    expect(unsafeFindings[0]?.ruleId).toBe('PSA-ENC-REFLECTED-HTML');
    expect(unsafeFindings[0]?.parameter).toBe('q');

    const safeFindings = await inputEncodingRule.execute(ex, {
      options: opts,
      browserChecker: {
        checkCanaryReflection: () =>
          Promise.resolve({
            rawHtmlUnencoded: false,
            domElementInjected: false,
            domTextContainsToken: true,
            statusCode: 200,
          }),
      },
    });
    expect(safeFindings).toEqual([]);
  });
});
