import { describe, expect, it } from 'vitest';
import { getDefaultOptions } from '../../src/config/defaults.js';
import {
  SafetyGuard,
  SafetyGuardError,
  isLoopbackHostname,
  isLoopbackIp,
  isOriginInPassiveScope,
} from '../../src/engine/safety-guard.js';

describe('loopback and passive scope helpers', () => {
  it('identifies loopback IPs and hostnames accurately', () => {
    expect(isLoopbackIp('127.0.0.1')).toBe(true);
    expect(isLoopbackIp('127.0.1.5')).toBe(true);
    expect(isLoopbackIp('::1')).toBe(true);
    expect(isLoopbackIp('::ffff:127.0.0.1')).toBe(true);
    expect(isLoopbackIp('10.0.0.1')).toBe(false);

    expect(isLoopbackHostname('localhost')).toBe(true);
    expect(isLoopbackHostname('api.localhost')).toBe(true);
    expect(isLoopbackHostname('127.0.0.1')).toBe(true);
    expect(isLoopbackHostname('example.com')).toBe(false);
  });

  it('keeps third-party origins out of passive scope while allowing baseURL and allowedOrigins', () => {
    const opts = getDefaultOptions({});
    opts.allowedOrigins = ['http://app:8080'];
    expect(isOriginInPassiveScope('http://localhost:3000', opts, 'http://localhost:3000')).toBe(
      true,
    );
    expect(isOriginInPassiveScope('http://app:8080', opts, 'http://localhost:3000')).toBe(true);
    expect(
      isOriginInPassiveScope('https://www.google-analytics.com', opts, 'http://localhost:3000'),
    ).toBe(false);
  });
});

describe('SafetyGuard', () => {
  const loopbackDns = () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]);

  it('allows loopback GET/HEAD and blocks non-loopback origins without allowRemote', async () => {
    const guard = new SafetyGuard({ options: getDefaultOptions({}), dnsLookup: loopbackDns });
    await expect(
      guard.assertRequestAllowed('GET', 'http://localhost:3000/api/items'),
    ).resolves.toBeInstanceOf(URL);
    await expect(
      guard.assertRequestAllowed('HEAD', 'http://127.0.0.1:3000/health'),
    ).resolves.toBeInstanceOf(URL);
    await expect(guard.assertRequestAllowed('GET', 'https://evil.example.com/api')).rejects.toThrow(
      SafetyGuardError,
    );
  });

  it('blocks DNS rebinding where a local-looking hostname resolves to a non-loopback IP', async () => {
    const guard = new SafetyGuard({
      options: getDefaultOptions({}),
      dnsLookup: () => Promise.resolve([{ address: '192.168.1.50', family: 4 }]),
    });
    await expect(guard.assertRequestAllowed('GET', 'http://fake.localhost:3000/')).rejects.toThrow(
      /non-loopback address/,
    );
  });

  it('allows explicit allowRemote + allowedOrigins', async () => {
    const opts = getDefaultOptions({});
    opts.allowRemote = true;
    opts.allowedOrigins = ['http://app:8080'];
    const guard = new SafetyGuard({ options: opts, dnsLookup: loopbackDns });
    await expect(
      guard.assertRequestAllowed('GET', 'http://app:8080/api/users'),
    ).resolves.toBeInstanceOf(URL);
  });

  it('blocks non-GET methods unless matched by mutationRoutes', async () => {
    const opts = getDefaultOptions({});
    opts.mutationRoutes = [{ kind: 'glob', value: '/api/cart/*' }];
    const guard = new SafetyGuard({ options: opts, dnsLookup: loopbackDns });

    await expect(
      guard.assertRequestAllowed('POST', 'http://localhost:3000/api/users'),
    ).rejects.toThrow(/mutating-method/);
    await expect(
      guard.assertRequestAllowed('POST', 'http://localhost:3000/api/cart/items'),
    ).resolves.toBeInstanceOf(URL);
  });

  it('blocks built-in destructive routes, excludeRoutes, off-origin redirects, and rate caps', async () => {
    const opts = getDefaultOptions({});
    opts.excludeRoutes = [{ kind: 'glob', value: '/internal/*' }];
    const guard = new SafetyGuard({
      options: opts,
      maxRequestsPerEndpoint: 2,
      concurrency: 2,
      dnsLookup: loopbackDns,
    });

    await expect(guard.assertRequestAllowed('GET', 'http://localhost:3000/logout')).rejects.toThrow(
      /destructive-route/,
    );
    await expect(
      guard.assertRequestAllowed('GET', 'http://localhost:3000/internal/metrics'),
    ).rejects.toThrow(/excluded-route/);
    await expect(
      guard.assertRedirectTargetAllowed(
        'https://attacker.example.com/steal',
        'http://localhost:3000/',
      ),
    ).rejects.toThrow(/non-loopback-origin/);

    await guard.assertRequestAllowed('GET', 'http://localhost:3000/items');
    await guard.assertRequestAllowed('GET', 'http://localhost:3000/items');
    await expect(guard.assertRequestAllowed('GET', 'http://localhost:3000/items')).rejects.toThrow(
      /rate-cap/,
    );

    const results = await Promise.all([
      guard.runBounded(() => Promise.resolve(1)),
      guard.runBounded(() => Promise.resolve(2)),
      guard.runBounded(() => Promise.resolve(3)),
    ]);
    expect(results).toEqual([1, 2, 3]);
  });
});
