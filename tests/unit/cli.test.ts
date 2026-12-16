import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runGateCommand } from '../../src/cli/gate.js';
import { mergeReports, runMergeCommand } from '../../src/cli/merge.js';
import type { AuditReport } from '../../src/types.js';

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-cli-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeSampleReport(overrides: Partial<AuditReport> = {}): AuditReport {
  return {
    schemaVersion: '1.0.0',
    tool: { name: 'playwright-security-kit', version: '0.1.0' },
    generatedAt: '2026-12-13T00:00:00.000Z',
    environment: 'dev',
    summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 },
    findings: [
      {
        ruleId: 'PSA-AUTH-UNAUTH-BYPASS',
        title: 'Auth bypass',
        severity: 'high',
        confidence: 'high',
        category: 'auth',
        endpoint: 'http://localhost:3000/api/private',
        method: 'GET',
        evidence: 'HTTP 200',
        remediation: 'Fix auth',
        fingerprint: 'fp-shared',
      },
    ],
    coverage: {
      traceArchivesProcessed: 1,
      rawExchangesCaptured: 2,
      uniqueRoutesDiscovered: 1,
      endpointsSeen: ['GET http://localhost:3000/api/private'],
      rulesExecuted: [{ ruleId: 'auth-boundary', verifiedCount: 1, skippedCount: 0 }],
      skippedEndpoints: [],
    },
    timing: {
      startedAt: '2026-12-13T00:00:00.000Z',
      finishedAt: '2026-12-13T00:00:01.000Z',
      durationMs: 1000,
    },
    warnings: [],
    ...overrides,
  };
}

describe('gate CLI', () => {
  it('exits 1 when findings meet threshold and 0 when below threshold or none', () => {
    const dir = makeTmp();
    const reportPath = path.join(dir, 'report.json');
    fs.writeFileSync(reportPath, JSON.stringify(makeSampleReport()), 'utf8');

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    expect(runGateCommand(['--report', reportPath, '--fail-on', 'high'])).toBe(1);
    expect(runGateCommand(['--report', reportPath, '--fail-on', 'critical'])).toBe(0);
    expect(runGateCommand(['--report', reportPath, '--fail-on', 'none'])).toBe(0);
    expect(runGateCommand(['--report', path.join(dir, 'missing.json')])).toBe(1);

    logSpy.mockRestore();
    errSpy.mockRestore();
  });
});

describe('merge CLI', () => {
  it('merges shard reports without duplicate findings and writes json/sarif/html', () => {
    const dir = makeTmp();
    const shard1 = makeSampleReport();
    const shard2 = makeSampleReport({
      findings: [
        ...shard1.findings,
        {
          ruleId: 'PSA-COOKIE-HTTPONLY',
          title: 'Missing HttpOnly',
          severity: 'medium',
          confidence: 'high',
          category: 'cookies',
          endpoint: 'http://localhost:3000/',
          method: 'GET',
          evidence: 'Set-Cookie: a=[REDACTED]',
          remediation: 'Add HttpOnly',
          fingerprint: 'fp-cookie',
        },
      ],
      coverage: {
        traceArchivesProcessed: 2,
        rawExchangesCaptured: 3,
        uniqueRoutesDiscovered: 1,
        endpointsSeen: ['GET http://localhost:3000/'],
        rulesExecuted: [{ ruleId: 'auth-boundary', verifiedCount: 1, skippedCount: 1 }],
        skippedEndpoints: [],
      },
    });

    const merged = mergeReports([shard1, shard2]);
    expect(merged.findings).toHaveLength(2);
    expect(merged.summary).toEqual({ critical: 0, high: 1, medium: 1, low: 0, info: 0, total: 2 });
    expect(merged.coverage.traceArchivesProcessed).toBe(3);
    expect(merged.coverage.rawExchangesCaptured).toBe(5);
    expect(merged.coverage.endpointsSeen).toEqual([
      'GET http://localhost:3000/',
      'GET http://localhost:3000/api/private',
    ]);

    const s1Path = path.join(dir, 'shard1.json');
    const s2Path = path.join(dir, 'shard2.json');
    const outDir = path.join(dir, 'merged-out');
    fs.writeFileSync(s1Path, JSON.stringify(shard1), 'utf8');
    fs.writeFileSync(s2Path, JSON.stringify(shard2), 'utf8');

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    expect(runMergeCommand(['--output-dir', outDir, s1Path, s2Path])).toBe(0);
    logSpy.mockRestore();

    expect(fs.existsSync(path.join(outDir, 'report.json'))).toBe(true);
    expect(fs.existsSync(path.join(outDir, 'report.sarif'))).toBe(true);
    expect(fs.existsSync(path.join(outDir, 'index.html'))).toBe(true);
  });
});
