import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { AuditReport } from '../../src/types.js';
import { startCleanApp } from '../fixtures/clean-app/server.js';
import {
  startVulnerableApp,
  type StartedFixtureServer,
} from '../fixtures/vulnerable-app/server.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
const PW_BIN = path.join(
  REPO_ROOT,
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'playwright.cmd' : 'playwright',
);

let vulnServer: StartedFixtureServer;
let cleanServer: StartedFixtureServer;
const tempDirs: string[] = [];

function createFixtureProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-passive-'));
  tempDirs.push(dir);

  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'passive-fixture', private: true, type: 'module' }),
    'utf8',
  );
  const nmDir = path.join(dir, 'node_modules');
  fs.mkdirSync(nmDir, { recursive: true });
  fs.symlinkSync(REPO_ROOT, path.join(nmDir, 'playwright-security-kit'), 'junction');
  fs.symlinkSync(
    path.join(REPO_ROOT, 'node_modules', '@playwright'),
    path.join(nmDir, '@playwright'),
    'junction',
  );

  for (const [relPath, content] of Object.entries(files)) {
    const full = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

async function runPlaywright(
  cwd: string,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const cleanEnv = { ...process.env };
  delete cleanEnv.CI;
  const cmd = process.platform === 'win32' ? 'cmd.exe' : PW_BIN;
  const args = process.platform === 'win32' ? ['/c', PW_BIN, 'test'] : ['test'];
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString('utf8');
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timed out.\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
    }, 30_000);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });
}

beforeAll(async () => {
  vulnServer = await startVulnerableApp();
  cleanServer = await startCleanApp();
});

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(async () => {
  await vulnServer.close();
  await cleanServer.close();
});

describe('Phase 2 passive auditing integration', () => {
  it('detects header, cookie, and leakage flaws on vulnerable-app, redacts secrets, and gates failure', async () => {
    const hasEdge =
      process.platform === 'win32' &&
      fs.existsSync('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');

    const dir = createFixtureProject({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: {
              baseURL: '${vulnServer.baseUrl}',
              ${hasEdge ? "channel: 'msedge'," : ''}
              headless: true,
            },
          }),
          {
            environment: 'prod-like',
            formats: ['json', 'sarif', 'html'],
            failOnSeverity: 'high',
          }
        );
      `,
      'tests/vuln.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('exercises vulnerable endpoints', async ({ request${hasEdge ? ', page' : ''} }) => {
          ${hasEdge ? "await page.goto('/');" : "expect((await request.get('/')).status()).toBe(200);"}
          expect((await request.get('/api/error')).status()).toBe(500);
          expect((await request.get('/api/cors-bad')).status()).toBe(200);
        });
      `,
    });

    const res = await runPlaywright(dir);
    // failOnSeverity: 'high' should fail the run due to high-severity cookie/CORS/leakage findings
    expect(res.status).toBe(1);

    const outDir = path.join(dir, 'playwright-security-report');
    const jsonText = fs.readFileSync(path.join(outDir, 'report.json'), 'utf8');
    const sarifText = fs.readFileSync(path.join(outDir, 'report.sarif'), 'utf8');
    const htmlText = fs.readFileSync(path.join(outDir, 'index.html'), 'utf8');

    const report = JSON.parse(jsonText) as AuditReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has('PSA-HDR-CSP-MISSING')).toBe(true);
    expect(ruleIds.has('PSA-HDR-XCTO-MISSING')).toBe(true);
    expect(ruleIds.has('PSA-HDR-VERSION-DISCLOSURE')).toBe(true);
    expect(ruleIds.has('PSA-HDR-CORS-WILDCARD')).toBe(true);
    expect(ruleIds.has('PSA-COOKIE-HTTPONLY')).toBe(true);
    expect(ruleIds.has('PSA-LEAK-DB-ERROR')).toBe(true);
    expect(ruleIds.has('PSA-LEAK-STACK-TRACE')).toBe(true);
    if (hasEdge) {
      expect(ruleIds.has('PSA-LEAK-JWT-CONSOLE')).toBe(true);
    }

    // Seeded secrets must NEVER appear in any report output
    for (const artifact of [jsonText, sarifText, htmlText]) {
      expect(artifact).not.toContain('seeded_secret_cookie_999');
      expect(artifact).not.toContain('seeded_console_bearer_xyz123456789');
    }

    const sarif = JSON.parse(sarifText) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results.length).toBe(report.findings.length);
  });

  it('produces zero findings above info on clean-app', async () => {
    const hasEdge =
      process.platform === 'win32' &&
      fs.existsSync('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');

    const dir = createFixtureProject({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: {
              baseURL: '${cleanServer.baseUrl}',
              ${hasEdge ? "channel: 'msedge'," : ''}
              headless: true,
            },
          }),
          {
            environment: 'dev',
            formats: ['json', 'sarif', 'html'],
            failOnSeverity: 'low',
          }
        );
      `,
      'tests/clean.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('exercises clean endpoints', async ({ request${hasEdge ? ', page' : ''} }) => {
          ${hasEdge ? "await page.goto('/');" : "expect((await request.get('/')).status()).toBe(200);"}
          expect((await request.get('/api/data')).status()).toBe(200);
        });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(0);

    const report = JSON.parse(
      fs.readFileSync(path.join(dir, 'playwright-security-report', 'report.json'), 'utf8'),
    ) as AuditReport;
    const aboveInfo = report.findings.filter((f) => f.severity !== 'info');
    expect(aboveInfo).toEqual([]);
  });
});
