import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  FullConfig,
  FullResult,
  Suite,
  TestCase,
  TestResult,
} from '@playwright/test/reporter';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AUDIT_PROJECT_NAME,
  AUDIT_REPORT_ATTACHMENT_NAME,
  getDefaultOptions,
} from '../../src/config/defaults.js';
import { runAudit } from '../../src/engine/runner.js';
import { AuditReporter, shouldRetainTraceForUserMode } from '../../src/reporter/audit-reporter.js';
import type { AuditReport, CapturedExchange, VerificationRule } from '../../src/types.js';

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-rep-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('runAudit', () => {
  it('excludes matching routes and records coverage metadata', async () => {
    const opts = getDefaultOptions({});
    opts.excludeRoutes = [
      { kind: 'glob', value: '/healthz' },
      { kind: 'regex', source: '^\\/internal\\/', flags: '' },
    ];

    const exchanges: CapturedExchange[] = [
      {
        id: '1',
        method: 'GET',
        url: 'http://localhost:3000/healthz',
        origin: 'http://localhost:3000',
        canonicalPath: '/healthz',
        queryParams: [],
        requestHeaders: {},
        statusCode: 200,
        responseHeaders: {},
        authFingerprint: 'anonymous',
        isPublic: true,
      },
      {
        id: '2',
        method: 'GET',
        url: 'http://localhost:3000/api/items',
        origin: 'http://localhost:3000',
        canonicalPath: '/api/items',
        queryParams: [],
        requestHeaders: {},
        statusCode: 200,
        responseHeaders: {},
        authFingerprint: 'anonymous',
        isPublic: true,
      },
    ];

    const report = await runAudit({
      exchanges,
      rawExchangesCaptured: 5,
      uniqueRoutesDiscovered: 2,
      endpointsSeen: ['GET http://localhost:3000/api/items', 'GET http://localhost:3000/healthz'],
      traceArchivesProcessed: 2,
      options: opts,
      rules: [],
    });

    expect(report.summary.total).toBe(0);
    expect(report.coverage.skippedEndpoints).toEqual([
      { method: 'GET', endpoint: 'http://localhost:3000/healthz', reason: 'excluded' },
      { method: 'GET', endpoint: 'http://localhost:3000/api/items', reason: 'public' },
    ]);
    expect(report.coverage.traceArchivesProcessed).toBe(2);
    expect(report.coverage.rawExchangesCaptured).toBe(5);
  });

  it('executes matching rules, tracks rule coverage, and skips non-matching exchanges', async () => {
    const opts = getDefaultOptions({});
    const mockRule: VerificationRule = {
      id: 'MOCK-RULE',
      mode: 'passive',
      appliesTo: (ex) => ex.method === 'POST',
      execute: (ex) =>
        Promise.resolve([
          {
            ruleId: 'MOCK-RULE',
            title: 'Mock finding',
            severity: 'high',
            confidence: 'high',
            category: 'headers',
            endpoint: `${ex.origin}${ex.canonicalPath}`,
            method: ex.method,
            evidence: 'mock',
            remediation: 'fix',
          },
        ]),
    };

    const report = await runAudit({
      exchanges: [
        {
          id: '1',
          method: 'GET',
          url: 'http://localhost:3000/a',
          origin: 'http://localhost:3000',
          canonicalPath: '/a',
          queryParams: [],
          requestHeaders: {},
          statusCode: 200,
          responseHeaders: {},
          authFingerprint: 'anonymous',
          isPublic: true,
        },
        {
          id: '2',
          method: 'POST',
          url: 'http://localhost:3000/b',
          origin: 'http://localhost:3000',
          canonicalPath: '/b',
          queryParams: [],
          requestHeaders: {},
          statusCode: 200,
          responseHeaders: {},
          authFingerprint: 'anonymous',
          isPublic: false,
        },
      ],
      rawExchangesCaptured: 2,
      uniqueRoutesDiscovered: 2,
      endpointsSeen: ['GET http://localhost:3000/a', 'POST http://localhost:3000/b'],
      traceArchivesProcessed: 1,
      options: opts,
      rules: [mockRule],
      baseURL: 'http://localhost:3000',
      warnings: ['test warning'],
    });

    expect(report.summary.high).toBe(1);
    expect(report.summary.total).toBe(1);
    expect(report.coverage.rulesExecuted).toEqual([
      { ruleId: 'MOCK-RULE', verifiedCount: 1, skippedCount: 1 },
    ]);
    expect(report.warnings).toEqual(['test warning']);
  });
});

describe('shouldRetainTraceForUserMode', () => {
  it('matches Playwright trace retention semantics', () => {
    expect(shouldRetainTraceForUserMode('off', 'failed', 0)).toBe(false);
    expect(shouldRetainTraceForUserMode('on', 'passed', 0)).toBe(true);
    expect(shouldRetainTraceForUserMode('retain-on-failure', 'passed', 0)).toBe(false);
    expect(shouldRetainTraceForUserMode('retain-on-failure', 'failed', 0)).toBe(true);
    expect(shouldRetainTraceForUserMode('retain-on-first-failure', 'failed', 0)).toBe(true);
    expect(shouldRetainTraceForUserMode('retain-on-first-failure', 'failed', 1)).toBe(false);
    expect(shouldRetainTraceForUserMode('on-first-retry', 'passed', 0)).toBe(false);
    expect(shouldRetainTraceForUserMode('on-first-retry', 'passed', 1)).toBe(true);
    expect(shouldRetainTraceForUserMode('on-all-retries', 'passed', 2)).toBe(true);
  });
});

describe('AuditReporter', () => {
  function fakeTestCase(projectName: string): TestCase {
    return {
      parent: {
        project: () => ({ name: projectName }),
        parent: undefined,
      },
    } as unknown as TestCase;
  }

  it('fails the run when requireAuditRun is true and security-audit did not run', async () => {
    const opts = getDefaultOptions({ CI: 'true' });
    const reporter = new AuditReporter({
      options: opts,
      originalTraceModes: { web: 'off' },
      defaultTraceMode: 'off',
    });
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const res = await reporter.onEnd({ status: 'passed' } as FullResult);
    expect(res).toEqual({ status: 'failed' });
    expect(errSpy).toHaveBeenCalledOnce();
    errSpy.mockRestore();
  });

  it('writes report.json and cleans up unrequested traces', async () => {
    const dir = makeTmp();
    const passTrace = path.join(dir, 'pass-trace.zip');
    const failTrace = path.join(dir, 'fail-trace.zip');
    fs.writeFileSync(passTrace, 'zip');
    fs.writeFileSync(failTrace, 'zip');

    const opts = getDefaultOptions({});
    opts.outputDir = 'out-report';
    opts.formats = ['json'];

    const reporter = new AuditReporter({
      options: opts,
      originalTraceModes: { web: 'retain-on-failure' },
      defaultTraceMode: 'off',
    });
    reporter.onBegin(
      {
        rootDir: path.join(dir, 'tests'),
        configFile: path.join(dir, 'playwright.config.ts'),
      } as FullConfig,
      {} as Suite,
    );

    reporter.onTestEnd(fakeTestCase('web'), {
      status: 'passed',
      retry: 0,
      attachments: [{ name: 'trace', contentType: 'application/zip', path: passTrace }],
    } as unknown as TestResult);

    reporter.onTestEnd(fakeTestCase('web'), {
      status: 'failed',
      retry: 0,
      attachments: [{ name: 'trace', contentType: 'application/zip', path: failTrace }],
    } as unknown as TestResult);

    const sampleReport = await runAudit({
      exchanges: [],
      rawExchangesCaptured: 0,
      uniqueRoutesDiscovered: 0,
      endpointsSeen: [],
      traceArchivesProcessed: 2,
      options: opts,
      rules: [],
    });

    reporter.onTestEnd(fakeTestCase(AUDIT_PROJECT_NAME), {
      status: 'passed',
      retry: 0,
      attachments: [
        {
          name: AUDIT_REPORT_ATTACHMENT_NAME,
          contentType: 'application/json',
          body: Buffer.from(JSON.stringify(sampleReport), 'utf8'),
        },
      ],
    } as unknown as TestResult);

    const endRes = await reporter.onEnd({ status: 'failed' } as FullResult);
    expect(endRes).toBeUndefined();
    expect(fs.existsSync(passTrace)).toBe(false);
    expect(fs.existsSync(failTrace)).toBe(true);

    const written = JSON.parse(
      fs.readFileSync(path.join(dir, 'out-report', 'report.json'), 'utf8'),
    ) as AuditReport;
    expect(written.coverage.traceArchivesProcessed).toBe(2);
    expect(written.tool.name).toBe('playwright-security-kit');
  });
});
