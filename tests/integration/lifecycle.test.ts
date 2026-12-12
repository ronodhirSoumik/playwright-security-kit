import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { AuditReport } from '../../src/types.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
const PW_BIN = path.join(
  REPO_ROOT,
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'playwright.cmd' : 'playwright',
);

let server: http.Server;
let baseUrl: string;
const tempDirs: string[] = [];

function createScenarioDir(
  files: Record<string, string>,
  packageType: 'module' | 'commonjs' = 'module',
): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-lifecycle-'));
  tempDirs.push(dir);

  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'lifecycle-fixture', private: true, type: packageType }),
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
  args: string[] = [],
  env: Record<string, string> = {},
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const cleanEnv = { ...process.env };
  delete cleanEnv.CI;
  const cmd = process.platform === 'win32' ? 'cmd.exe' : PW_BIN;
  const finalArgs =
    process.platform === 'win32' ? ['/c', PW_BIN, 'test', ...args] : ['test', ...args];

  return new Promise((resolve, reject) => {
    const child = spawn(cmd, finalArgs, {
      cwd,
      env: { ...cleanEnv, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Playwright timed out after 25s.\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
    }, 25_000);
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

function findTraceZips(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...findTraceZips(full));
    } else if (entry.name.endsWith('.zip')) {
      results.push(full);
    }
  }
  return results;
}

beforeAll(async () => {
  if (!fs.existsSync(path.join(REPO_ROOT, 'dist', 'audit', 'audit.spec.js'))) {
    throw new Error(
      'Build artifacts missing in dist/. Run "npm run build" before integration tests.',
    );
  }

  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname.startsWith('/api/items/')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 42, name: 'widget' }));
      return;
    }
    if (url.pathname === '/public') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<html><body><script>console.log("public boot")</script><h1>Public</h1></body></html>',
      );
      return;
    }
    if (url.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  const addr = server.address();
  if (!addr || typeof addr !== 'object') {
    throw new Error('Failed to bind test server.');
  }
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(async () => {
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
});

describe('Phase 1 lifecycle integration matrix', () => {
  it('runs audit on a config with no projects array, produces report.json, and cleans up unrequested traces', async () => {
    const hasEdge =
      process.platform === 'win32' &&
      fs.existsSync('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe');

    const dir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: {
              baseURL: '${baseUrl}',
              ${hasEdge ? "channel: 'msedge'," : ''}
              headless: true,
            },
          }),
          { formats: ['json'], excludeRoutes: ['/healthz'], failOnSeverity: 'none' }
        );
      `,
      'tests/app.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('api and page traffic', async ({ request${hasEdge ? ', page' : ''} }) => {
          const r1 = await request.get('/api/items/42', { headers: { Authorization: 'Bearer tok' } });
          expect(r1.status()).toBe(200);
          const r2 = await request.get('/healthz');
          expect(r2.status()).toBe(200);
          ${hasEdge ? "await page.goto('/public');" : "const r3 = await request.get('/public'); expect(r3.status()).toBe(200);"}
        });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(0);

    const reportPath = path.join(dir, 'playwright-security-report', 'report.json');
    expect(fs.existsSync(reportPath)).toBe(true);

    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as AuditReport;
    expect(report.coverage.traceArchivesProcessed).toBeGreaterThanOrEqual(1);
    expect(report.coverage.endpointsSeen).toContain(`GET ${baseUrl}/api/items/{id}`);
    expect(report.coverage.endpointsSeen).toContain(`GET ${baseUrl}/public`);
    expect(report.coverage.skippedEndpoints).toContainEqual({
      method: 'GET',
      endpoint: `${baseUrl}/healthz`,
      reason: 'excluded',
    });

    // Default user trace mode was 'off', so trace zips must be cleaned up.
    expect(findTraceZips(path.join(dir, 'test-results'))).toEqual([]);
  });

  it('still runs audit when a functional test fails and respects retain-on-failure trace cleanup', async () => {
    const dir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: { baseURL: '${baseUrl}', trace: 'retain-on-failure' },
          }),
          { formats: ['json'] }
        );
      `,
      'tests/mixed.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('passing test', async ({ request }) => {
          const r = await request.get('/public');
          expect(r.status()).toBe(200);
        });

        test('failing test', async ({ request }) => {
          const r = await request.get('/api/items/99');
          expect(r.status()).toBe(500);
        });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(1);

    const reportPath = path.join(dir, 'playwright-security-report', 'report.json');
    expect(fs.existsSync(reportPath)).toBe(true);
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as AuditReport;
    expect(report.coverage.traceArchivesProcessed).toBe(2);

    const remainingTraces = findTraceZips(path.join(dir, 'test-results'));
    expect(remainingTraces).toHaveLength(1);
    expect(remainingTraces[0]).toContain('failing-test');
  });

  it('runs audit under --project filter, file filter, and -g grep', async () => {
    const dir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: { baseURL: '${baseUrl}' },
            projects: [{ name: 'api' }, { name: 'web' }],
          }),
          { formats: ['json'] }
        );
      `,
      'tests/a.spec.ts': `
        import { test, expect } from '@playwright/test';
        test('target-grep route', async ({ request }) => {
          expect((await request.get('/api/items/7')).status()).toBe(200);
        });
      `,
      'tests/b.spec.ts': `
        import { test, expect } from '@playwright/test';
        test('other route', async ({ request }) => {
          expect((await request.get('/public')).status()).toBe(200);
        });
      `,
    });

    const byProject = await runPlaywright(dir, ['--project=api']);
    expect(byProject.status).toBe(0);
    expect(fs.existsSync(path.join(dir, 'playwright-security-report', 'report.json'))).toBe(true);

    fs.rmSync(path.join(dir, 'playwright-security-report'), { recursive: true, force: true });
    const byFileAndGrep = await runPlaywright(dir, ['tests/a.spec.ts', '-g', 'target-grep']);
    expect(byFileAndGrep.status).toBe(0);
    const report = JSON.parse(
      fs.readFileSync(path.join(dir, 'playwright-security-report', 'report.json'), 'utf8'),
    ) as AuditReport;
    expect(report.coverage.endpointsSeen).toContain(`GET ${baseUrl}/api/items/{id}`);
  });

  it('runs audit after functional tests and before cleanup in setup -> app -> cleanup chain', async () => {
    const dir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: { baseURL: '${baseUrl}' },
            projects: [
              { name: 'setup', testMatch: /setup\\.spec\\.ts/, teardown: 'cleanup' },
              { name: 'cleanup', testMatch: /cleanup\\.spec\\.ts/ },
              { name: 'app', testMatch: /app\\.spec\\.ts/, dependencies: ['setup'] },
            ],
          }),
          { formats: ['json'] }
        );
      `,
      'tests/setup.spec.ts': `
        import { test } from '@playwright/test';
        test('setup', async () => { console.log('ORDER:setup'); });
      `,
      'tests/app.spec.ts': `
        import { test, expect } from '@playwright/test';
        test('app', async ({ request }) => {
          console.log('ORDER:app');
          expect((await request.get('/public')).status()).toBe(200);
        });
      `,
      'tests/cleanup.spec.ts': `
        import { test } from '@playwright/test';
        test('cleanup', async () => { console.log('ORDER:cleanup'); });
      `,
    });

    const res = await runPlaywright(dir);
    expect(res.status).toBe(0);
    expect(fs.existsSync(path.join(dir, 'playwright-security-report', 'report.json'))).toBe(true);

    const setupIdx = res.stdout.indexOf('ORDER:setup');
    const appIdx = res.stdout.indexOf('ORDER:app');
    const auditIdx = res.stdout.indexOf('security audit teardown');
    const cleanupIdx = res.stdout.indexOf('ORDER:cleanup');
    expect(setupIdx).toBeGreaterThanOrEqual(0);
    expect(appIdx).toBeGreaterThan(setupIdx);
    expect(auditIdx).toBeGreaterThan(appIdx);
    expect(cleanupIdx).toBeGreaterThan(auditIdx);
  });

  it('handles teardown conflicts, name collision, sharding, manual wiring, and CJS configs', async () => {
    // 1. Conflicting teardown with warn-skip + requireAuditRun: true fails loudly
    const warnDir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';
        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            projects: [
              { name: 'app', testMatch: /app\\.spec\\.ts/, teardown: 'user-teardown' },
              { name: 'user-teardown', testMatch: /td\\.spec\\.ts/ },
            ],
          }),
          { onTeardownConflict: 'warn-skip', requireAuditRun: true }
        );
      `,
      'tests/app.spec.ts': `import { test } from '@playwright/test'; test('a', async () => {});`,
      'tests/td.spec.ts': `import { test } from '@playwright/test'; test('td', async () => {});`,
    });
    const warnRes = await runPlaywright(warnDir);
    expect(warnRes.status).not.toBe(0);
    expect(warnRes.stdout + warnRes.stderr).toContain('Skipping automatic teardown wiring');
    expect(warnRes.stdout + warnRes.stderr).toContain('did not execute');

    // 2. Name collision throws SecurityAuditConfigError
    const collisionDir = createScenarioDir({
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';
        export default withSecurityAudit(
          defineConfig({ testDir: './tests', projects: [{ name: 'security-audit' }] })
        );
      `,
      'tests/a.spec.ts': `import { test } from '@playwright/test'; test('a', async () => {});`,
    });
    const colRes = await runPlaywright(collisionDir);
    expect(colRes.status).not.toBe(0);
    expect(colRes.stdout + colRes.stderr).toContain('name collision');

    // 3. Sharding + manual wiring + CJS config
    const cjsDir = createScenarioDir(
      {
        'playwright.config.cjs': `
          const { defineConfig } = require('@playwright/test');
          const { withSecurityAudit, securityAuditProject } = require('playwright-security-kit');
          module.exports = withSecurityAudit(
            defineConfig({
              testDir: './tests',
              use: { baseURL: '${baseUrl}' },
              projects: [
                { name: 'api', teardown: 'security-audit' },
                securityAuditProject(),
              ],
            }),
            { wiring: 'manual', formats: ['json'] }
          );
        `,
        'tests/one.spec.js': `
          const { test, expect } = require('@playwright/test');
          test('one', async ({ request }) => {
            expect((await request.get('/api/items/1')).status()).toBe(200);
          });
        `,
        'tests/two.spec.js': `
          const { test, expect } = require('@playwright/test');
          test('two', async ({ request }) => {
            expect((await request.get('/public')).status()).toBe(200);
          });
        `,
      },
      'commonjs',
    );
    const shardRes = await runPlaywright(cjsDir, ['--shard=1/2']);
    expect(shardRes.status).toBe(0);
    expect(fs.existsSync(path.join(cjsDir, 'playwright-security-report', 'report.json'))).toBe(
      true,
    );
  });
});
