import { describe, expect, it } from 'vitest';
import { formatHtmlReport } from '../../src/reporter/formatters/html.js';
import { formatSarifReport } from '../../src/reporter/formatters/sarif.js';
import type { AuditReport } from '../../src/types.js';

const sampleReport: AuditReport = {
  schemaVersion: '1.0.0',
  tool: { name: 'playwright-security-kit', version: '0.1.0' },
  generatedAt: '2026-12-13T00:00:00.000Z',
  environment: 'dev',
  summary: { critical: 0, high: 1, medium: 1, low: 0, info: 0, total: 2 },
  findings: [
    {
      ruleId: 'PSA-COOKIE-HTTPONLY',
      title: 'Cookie missing HttpOnly',
      severity: 'high',
      confidence: 'high',
      category: 'cookies',
      endpoint: 'http://localhost:3000/',
      method: 'GET',
      evidence: 'Set-Cookie: sid=[REDACTED]',
      remediation: 'Add HttpOnly',
      cweId: 'CWE-1004',
      fingerprint: 'fp1',
      test: { file: '/repo/tests/auth.spec.ts', line: 12 },
    },
    {
      ruleId: 'PSA-HDR-CSP-MISSING',
      title: 'Missing <CSP>',
      severity: 'medium',
      confidence: 'high',
      category: 'headers',
      endpoint: 'http://localhost:3000/',
      method: 'GET',
      evidence: 'No CSP',
      remediation: 'Add CSP',
      fingerprint: 'fp2',
    },
  ],
  coverage: {
    traceArchivesProcessed: 1,
    rawExchangesCaptured: 3,
    uniqueRoutesDiscovered: 2,
    endpointsSeen: ['GET http://localhost:3000/'],
    rulesExecuted: [{ ruleId: 'passive-headers', verifiedCount: 1, skippedCount: 0 }],
    skippedEndpoints: [
      { method: 'GET', endpoint: 'https://cdn.example.com/a.js', reason: 'third-party' },
    ],
  },
  timing: {
    startedAt: '2026-12-13T00:00:00.000Z',
    finishedAt: '2026-12-13T00:00:01.000Z',
    durationMs: 1000,
  },
  warnings: [],
};

describe('formatSarifReport', () => {
  it('maps test location when present and falls back to configFile when absent', () => {
    const sarifText = formatSarifReport(sampleReport, {
      baseDir: '/repo',
      configFile: '/repo/playwright.config.ts',
    });
    const sarif = JSON.parse(sarifText) as {
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            rules: Array<{ id: string; properties: Record<string, unknown> }>;
          };
        };
        results: Array<{
          ruleId: string;
          level: string;
          locations: Array<{
            physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } };
          }>;
          partialFingerprints: Record<string, string>;
        }>;
        properties: { coverage: unknown };
      }>;
    };

    expect(sarif.version).toBe('2.1.0');
    const run = sarif.runs[0];
    expect(run?.tool.driver.name).toBe('playwright-security-kit');
    expect(run?.results[0]?.locations[0]?.physicalLocation).toEqual({
      artifactLocation: { uri: 'tests/auth.spec.ts', uriBaseId: '%SRCROOT%' },
      region: { startLine: 12 },
    });
    expect(run?.results[1]?.locations[0]?.physicalLocation).toEqual({
      artifactLocation: { uri: 'playwright.config.ts', uriBaseId: '%SRCROOT%' },
      region: { startLine: 1 },
    });
    expect(run?.results[0]?.partialFingerprints['playwrightSecurityKit/v1']).toBe('fp1');
    expect(run?.properties.coverage).toBeDefined();
  });
});

describe('formatHtmlReport', () => {
  it('escapes HTML in findings and renders the coverage section', () => {
    const html = formatHtmlReport(sampleReport);
    expect(html).toContain('Missing &lt;CSP&gt;');
    expect(html).toContain('third-party');
    expect(html).toContain('passive-headers');
    expect(html).toContain('Trace archives processed');
  });
});
