import type { PlaywrightTestConfig } from '@playwright/test';
import { describe, expect, it, vi } from 'vitest';
import { AUDIT_PROJECT_NAME } from '../../src/config/defaults.js';
import { SecurityAuditConfigError } from '../../src/config/schema.js';
import {
  normalizeTraceMode,
  securityAuditProject,
  shouldBypassAudit,
  withSecurityAudit,
} from '../../src/config/wrapper.js';

describe('shouldBypassAudit', () => {
  it('bypasses on enabled: false, SECURITY_AUDIT=false, PWDEBUG, --ui, and --debug', () => {
    expect(shouldBypassAudit({ enabled: false }, {}, [])).toBe(true);
    expect(shouldBypassAudit({}, { SECURITY_AUDIT: 'false' }, [])).toBe(true);
    expect(shouldBypassAudit({}, { SECURITY_AUDIT: '0' }, [])).toBe(true);
    expect(shouldBypassAudit({}, { PWDEBUG: '1' }, [])).toBe(true);
    expect(shouldBypassAudit({}, { PWDEBUG: '0' }, [])).toBe(false);
    expect(shouldBypassAudit({}, {}, ['node', 'playwright', 'test', '--ui'])).toBe(true);
    expect(shouldBypassAudit({}, {}, ['node', 'playwright', 'test', '--ui-port=9000'])).toBe(true);
    expect(shouldBypassAudit({}, {}, ['node', 'playwright', 'test', '--debug'])).toBe(true);
    expect(shouldBypassAudit({}, {}, ['node', 'playwright', 'test'])).toBe(false);
  });
});

describe('normalizeTraceMode', () => {
  it('handles strings, objects, and unknown values', () => {
    expect(normalizeTraceMode(undefined)).toBe('off');
    expect(normalizeTraceMode('retain-on-failure')).toBe('retain-on-failure');
    expect(normalizeTraceMode({ mode: 'on-first-retry', snapshots: true })).toBe('on-first-retry');
    expect(normalizeTraceMode('unknown')).toBe('off');
  });
});

describe('withSecurityAudit', () => {
  it('synthesizes a default project when projects array is absent without mutating input', () => {
    const input: PlaywrightTestConfig = {
      use: { baseURL: 'http://localhost:3000', trace: 'retain-on-failure' },
    };
    const wrapped = withSecurityAudit(input, { environment: 'dev' }, { env: {}, argv: [] });

    expect(input.projects).toBeUndefined();
    expect(wrapped.projects).toHaveLength(2);
    expect(wrapped.projects?.[0]?.name).toBe('default');
    expect(wrapped.projects?.[0]?.teardown).toBe(AUDIT_PROJECT_NAME);
    expect(wrapped.projects?.[0]?.use?.trace).toEqual({
      mode: 'on',
      snapshots: true,
      screenshots: false,
      sources: false,
    });
    expect(wrapped.projects?.[1]?.name).toBe(AUDIT_PROJECT_NAME);
    expect(wrapped.projects?.[1]?.use?.trace).toBe('off');
    expect(Array.isArray(wrapped.reporter)).toBe(true);
  });

  it('is pure and idempotent when wrapped twice', () => {
    const input: PlaywrightTestConfig = {
      projects: [{ name: 'web' }, { name: 'api' }],
      reporter: [['html']],
    };
    const once = withSecurityAudit(input, {}, { env: {}, argv: [] });
    const twice = withSecurityAudit(once, {}, { env: {}, argv: [] });

    expect(twice.projects).toHaveLength(3);
    expect(twice.projects?.filter((p) => p.name === AUDIT_PROJECT_NAME)).toHaveLength(1);
    expect(Array.isArray(twice.reporter) ? twice.reporter.length : 0).toBe(2);
  });

  it('wires setup + cleanup + functional projects cleanly', () => {
    const input: PlaywrightTestConfig = {
      projects: [
        { name: 'setup', teardown: 'cleanup' },
        { name: 'cleanup' },
        { name: 'chromium', dependencies: ['setup'] },
      ],
    };
    const wrapped = withSecurityAudit(input, {}, { env: {}, argv: [] });
    const byName = new Map((wrapped.projects ?? []).map((p) => [p.name, p]));

    expect(byName.get('setup')?.teardown).toBe('cleanup');
    expect(byName.get('cleanup')?.teardown).toBeUndefined();
    expect(byName.get('cleanup')?.use?.trace).toBeUndefined();
    expect(byName.get('chromium')?.teardown).toBe(AUDIT_PROJECT_NAME);
    expect(byName.has(AUDIT_PROJECT_NAME)).toBe(true);
  });

  it('handles teardown conflicts per policy (warn-skip vs error)', () => {
    const conflictConfig: PlaywrightTestConfig = {
      projects: [{ name: 'web', teardown: 'custom-teardown' }, { name: 'custom-teardown' }],
    };

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const skipped = withSecurityAudit(
      conflictConfig,
      { onTeardownConflict: 'warn-skip' },
      { env: {}, argv: [] },
    );
    expect(warnSpy).toHaveBeenCalledOnce();
    expect(skipped.projects?.find((p) => p.name === 'web')?.teardown).toBe('custom-teardown');
    warnSpy.mockRestore();

    expect(() =>
      withSecurityAudit(conflictConfig, { onTeardownConflict: 'error' }, { env: {}, argv: [] }),
    ).toThrow(SecurityAuditConfigError);
  });

  it('throws on user project name collision with security-audit', () => {
    const collision: PlaywrightTestConfig = {
      projects: [{ name: 'security-audit' }],
    };
    expect(() => withSecurityAudit(collision, {}, { env: {}, argv: [] })).toThrow(
      SecurityAuditConfigError,
    );
  });

  it('supports manual wiring via securityAuditProject', () => {
    const manualConfig: PlaywrightTestConfig = {
      projects: [{ name: 'web', teardown: 'security-audit' }, securityAuditProject()],
    };
    const wrapped = withSecurityAudit(
      manualConfig,
      { wiring: 'manual', environment: 'prod-like' },
      { env: {}, argv: [] },
    );
    expect(wrapped.projects).toHaveLength(2);
    expect(wrapped.projects?.find((p) => p.name === 'web')?.teardown).toBe('security-audit');
  });

  it('returns config unchanged when bypassed via env or argv', () => {
    const input: PlaywrightTestConfig = { use: { baseURL: 'http://localhost:8080' } };
    expect(withSecurityAudit(input, {}, { env: { SECURITY_AUDIT: 'false' }, argv: [] })).toBe(
      input,
    );
    expect(withSecurityAudit(input, {}, { env: {}, argv: ['--ui'] })).toBe(input);
  });
});
