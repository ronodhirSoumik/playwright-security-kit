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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-active-'));
  tempDirs.push(dir);

  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'active-fixture', private: true, type: 'module' }),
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
    }, 35_000);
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

describe('Phase 3 active, read-only auditing & safety guard integration', () => {
  it('finds auth-boundary and input-encoding flaws while enforcing SafetyGuard (no non-GET, no destructive paths, no redirects)', async () => {
    const hasEdge =
      process.platform === 'win32' &&
      fs.existsSync('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');

    vulnServer.clearRecordedRequests();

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
            environment: 'dev',
            formats: ['json'],
            failOnSeverity: 'high',
            minConfidence: 'high',
            rules: {
              passiveHeaders: false,
              passiveCookies: false,
              passiveLeakage: false,
              authBoundary: true,
              inputEncoding: true,
            },
          }
        );
      `,
      'tests/active.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('drives authenticated, public, mutating, and reflection routes', async ({ request${hasEdge ? ', page' : ''} }) => {
          // Authenticated endpoints
          expect((await request.get('/api/private-profile', { headers: { Authorization: 'Bearer valid_token' } })).status()).toBe(200);
          expect((await request.get('/api/protected', { headers: { Authorization: 'Bearer valid_token' } })).status()).toBe(200);
          // Public endpoint (seen anonymously)
          expect((await request.get('/public')).status()).toBe(200);
          // Mutating endpoint (must never be replayed by active checks)
          expect((await request.post('/api/mutate', { headers: { Authorization: 'Bearer valid_token' }, data: { x: 1 } })).status()).toBe(201);
          // Redirect endpoint (must never follow redirect to external.example.com)
          expect((await request.get('/redirect-out', { maxRedirects: 0 })).status()).toBe(302);
          // Destructive built-in path (must never be replayed)
          expect((await request.get('/logout', { headers: { Authorization: 'Bearer valid_token' } })).status()).toBe(200);

          ${
            hasEdge
              ? `await page.goto('/search?q=hello');
                 await page.goto('/spa-xss?q=hello');
                 await page.goto('/spa-catchall?q=hello');`
              : `expect((await request.get('/search?q=hello')).status()).toBe(200);`
          }
        });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(1);

    const report = JSON.parse(
      fs.readFileSync(path.join(dir, 'playwright-security-report', 'report.json'), 'utf8'),
    ) as AuditReport;

    const authFindings = report.findings.filter((f) => f.ruleId === 'PSA-AUTH-UNAUTH-BYPASS');
    expect(authFindings).toHaveLength(1);
    expect(authFindings[0]?.endpoint).toContain('/api/private-profile');

    if (hasEdge) {
      const encFindings = report.findings.filter((f) => f.ruleId === 'PSA-ENC-REFLECTED-HTML');
      const encEndpoints = encFindings.map((f) => f.endpoint);
      expect(encEndpoints).toContain(`${vulnServer.baseUrl}/search`);
      expect(encEndpoints).toContain(`${vulnServer.baseUrl}/spa-xss`);
      expect(encEndpoints).not.toContain(`${vulnServer.baseUrl}/spa-catchall`);
    }

    // Coverage must list mutating and public skips
    expect(report.coverage.skippedEndpoints).toContainEqual({
      method: 'POST',
      endpoint: `${vulnServer.baseUrl}/api/mutate`,
      reason: 'mutating',
    });
    expect(report.coverage.skippedEndpoints).toContainEqual({
      method: 'GET',
      endpoint: `${vulnServer.baseUrl}/public`,
      reason: 'public',
    });

    // Recording server safety check:
    // Functional test sent 1 POST /api/mutate and 1 GET /logout.
    // Active audit must NEVER send a second POST /api/mutate or a second GET /logout!
    const postMutates = vulnServer.recordedRequests.filter(
      (r) => r.method === 'POST' && r.url === '/api/mutate',
    );
    const logoutReqs = vulnServer.recordedRequests.filter((r) => r.url === '/logout');
    const nonGetOrHead = vulnServer.recordedRequests.filter(
      (r) => r.method !== 'GET' && r.method !== 'HEAD',
    );
    expect(postMutates).toHaveLength(1);
    expect(logoutReqs).toHaveLength(1);
    expect(nonGetOrHead).toHaveLength(1);
  });

  it('produces zero high-confidence findings on clean-app including SPA catch-all and safe encoding', async () => {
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
            formats: ['json'],
            failOnSeverity: 'low',
            minConfidence: 'medium',
          }
        );
      `,
      'tests/clean.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('exercises clean protected, search, and SPA routes', async ({ request${hasEdge ? ', page' : ''} }) => {
          expect((await request.get('/api/protected', { headers: { Authorization: 'Bearer clean_token' } })).status()).toBe(200);
          ${
            hasEdge
              ? `await page.goto('/search?q=hello');
                 await page.goto('/spa-safe?q=hello');
                 await page.goto('/spa-catchall?q=hello');`
              : `expect((await request.get('/search?q=hello')).status()).toBe(200);`
          }
        });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(0);

    const report = JSON.parse(
      fs.readFileSync(path.join(dir, 'playwright-security-report', 'report.json'), 'utf8'),
    ) as AuditReport;
    const mediumOrHigher = report.findings.filter((f) => f.confidence !== 'low');
    expect(mediumOrHigher).toEqual([]);
  });
});
