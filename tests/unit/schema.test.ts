import { describe, expect, it } from 'vitest';
import { SecurityAuditConfigError, validateAndResolveOptions } from '../../src/config/schema.js';

describe('validateAndResolveOptions', () => {
  it('resolves defaults properly outside CI and inside CI', () => {
    const localOpts = validateAndResolveOptions({}, {});
    expect(localOpts.enabled).toBe(true);
    expect(localOpts.outputDir).toBe('playwright-security-report');
    expect(localOpts.formats).toEqual(['html', 'json']);
    expect(localOpts.environment).toBe('dev');
    expect(localOpts.failOnSeverity).toBe('high');
    expect(localOpts.minConfidence).toBe('medium');
    expect(localOpts.requireAuditRun).toBe(false);
    expect(localOpts.wiring).toBe('auto');
    expect(localOpts.onTeardownConflict).toBe('warn-skip');
    expect(localOpts.allowRemote).toBe(false);
    expect(localOpts.timeoutMs).toBe(120_000);
    expect(localOpts.rules.rbacMatrix).toBe(false);
    expect(localOpts.rules.clientIntegrity).toBe(false);

    const ciOpts = validateAndResolveOptions({}, { CI: 'true' });
    expect(ciOpts.requireAuditRun).toBe(true);
  });

  it('auto-enables rbacMatrix when roles are provided unless explicitly disabled', () => {
    const roles = [{ name: 'user', storageState: 'user.json', privilegeLevel: 1 }];
    const autoOn = validateAndResolveOptions({ roles });
    expect(autoOn.rules.rbacMatrix).toBe(true);

    const explicitOff = validateAndResolveOptions({ roles, rules: { rbacMatrix: false } });
    expect(explicitOff.rules.rbacMatrix).toBe(false);
  });

  it('serializes excludeRoutes and mutationRoutes strings and RegExps', () => {
    const resolved = validateAndResolveOptions({
      excludeRoutes: ['/healthz', /^\/internal\/\d+$/i],
      mutationRoutes: ['/api/cart/*'],
    });
    expect(resolved.excludeRoutes).toEqual([
      { kind: 'glob', value: '/healthz' },
      { kind: 'regex', source: '^\\/internal\\/\\d+$', flags: 'i' },
    ]);
    expect(resolved.mutationRoutes).toEqual([{ kind: 'glob', value: '/api/cart/*' }]);
  });

  it('normalizes expectedAtEdge header names to lowercase', () => {
    const resolved = validateAndResolveOptions({
      expectedAtEdge: ['Strict-Transport-Security', ' Content-Security-Policy '],
    });
    expect(resolved.expectedAtEdge).toEqual([
      'strict-transport-security',
      'content-security-policy',
    ]);
  });

  it('validates allowRemote requires valid allowedOrigins', () => {
    expect(() => validateAndResolveOptions({ allowRemote: true })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() =>
      validateAndResolveOptions({ allowRemote: true, allowedOrigins: ['not-a-url'] }),
    ).toThrow(SecurityAuditConfigError);
    expect(() =>
      validateAndResolveOptions({ allowRemote: true, allowedOrigins: ['ftp://example.com'] }),
    ).toThrow(SecurityAuditConfigError);

    const valid = validateAndResolveOptions({
      allowRemote: true,
      allowedOrigins: ['https://staging.example.com/some/path'],
    });
    expect(valid.allowedOrigins).toEqual(['https://staging.example.com']);
  });

  it('throws clear errors on invalid option types and values', () => {
    expect(() => validateAndResolveOptions({ environment: 'staging' as 'dev' })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ formats: [] })).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ outputDir: '   ' })).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ timeoutMs: -10 })).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ failOnSeverity: 'urgent' as 'high' })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ minConfidence: 'sure' as 'high' })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ wiring: 'custom' as 'auto' })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() =>
      validateAndResolveOptions({ onTeardownConflict: 'ignore' as 'warn-skip' }),
    ).toThrow(SecurityAuditConfigError);
    expect(() =>
      validateAndResolveOptions({
        roles: [{ name: '', storageState: 'a.json', privilegeLevel: 1 }],
      }),
    ).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ excludeRoutes: [''] })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions(null as unknown as Record<string, unknown>)).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ enabled: 'yes' as unknown as boolean })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ expectedAtEdge: [''] })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() =>
      validateAndResolveOptions({ requireAuditRun: 'true' as unknown as boolean }),
    ).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ allowRemote: 'true' as unknown as boolean })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() =>
      validateAndResolveOptions({ allowedOrigins: 'http://a' as unknown as string[] }),
    ).toThrow(SecurityAuditConfigError);
    expect(() => validateAndResolveOptions({ excludeRoutes: [123 as unknown as string] })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() => validateAndResolveOptions({ roles: 'admin' as unknown as [] })).toThrow(
      SecurityAuditConfigError,
    );
    expect(() =>
      validateAndResolveOptions({ rules: { passiveHeaders: 'yes' as unknown as boolean } }),
    ).toThrow(SecurityAuditConfigError);
  });
});
