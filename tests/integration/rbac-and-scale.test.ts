import { spawn, spawnSync } from 'node:child_process';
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
const CLI_BIN = path.join(REPO_ROOT, 'dist', 'cli', 'index.js');

let server: http.Server;
let baseUrl: string;
const tempDirs: string[] = [];

function createFixtureProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-p4-int-'));
  tempDirs.push(dir);

  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'p4-fixture', private: true, type: 'module' }),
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
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const cookie = req.headers['cookie'] ?? '';

    if (url.pathname === '/api/admin/settings') {
      if (!cookie.includes('sid=')) {
        res.writeHead(401);
        res.end('Unauthorized');
        return;
      }
      // Deliberate vertical RBAC flaw: accepts viewer_tok for admin endpoint
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ billingKey: 'secret_cfg', mode: 'live' }));
      return;
    }

    if (url.pathname === '/api/admin/strict') {
      if (!cookie.includes('sid=admin_tok')) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    res.writeHead(404);
    res.end('Not Found');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  const addr = server.address();
  if (!addr || typeof addr !== 'object') {
    throw new Error('Failed to bind Phase 4 test server.');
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

describe('Phase 4 RBAC, GitLab report-then-gate, and shard merge integration', () => {
  it('detects seeded vertical privilege escalation, exits 0 with failOnSeverity: none, and gates via CLI', async () => {
    const dir = createFixtureProject({
      'auth/admin.json': JSON.stringify({
        cookies: [{ name: 'sid', value: 'admin_tok', domain: '127.0.0.1', path: '/' }],
      }),
      'auth/viewer.json': JSON.stringify({
        cookies: [{ name: 'sid', value: 'viewer_tok', domain: '127.0.0.1', path: '/' }],
      }),
      'playwright.config.ts': `
        import { defineConfig } from '@playwright/test';
        import { withSecurityAudit } from 'playwright-security-kit';

        export default withSecurityAudit(
          defineConfig({
            testDir: './tests',
            use: { baseURL: '${baseUrl}' },
          }),
          {
            environment: 'dev',
            formats: ['json', 'sarif'],
            failOnSeverity: 'none',
            roles: [
              { name: 'admin', storageState: 'auth/admin.json', privilegeLevel: 10 },
              { name: 'viewer', storageState: 'auth/viewer.json', privilegeLevel: 1 },
            ],
            rules: {
              passiveHeaders: false,
              passiveCookies: false,
              passiveLeakage: false,
              authBoundary: false,
              inputEncoding: false,
              rbacMatrix: true,
            },
          }
        );
      `,
      'tests/rbac.spec.ts': `
        import { test, expect } from '@playwright/test';

        test('admin accesses admin routes', async ({ request }) => {
          const r1 = await request.get('/api/admin/settings', { headers: { Cookie: 'sid=admin_tok' } });
          expect(r1.status()).toBe(200);
          const r2 = await request.get('/api/admin/strict', { headers: { Cookie: 'sid=admin_tok' } });
          expect(r2.status()).toBe(200);
        });
      `,
    });

    // GitLab report-then-gate step 1: test job exits 0 even though high-severity RBAC flaw was found
    const pwRes = await runPlaywright(dir);
    expect(pwRes.status).toBe(0);

    const reportPath = path.join(dir, 'playwright-security-report', 'report.json');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as AuditReport;
    const rbacFindings = report.findings.filter((f) => f.ruleId === 'PSA-RBAC-VERTICAL');
    expect(rbacFindings).toHaveLength(1);
    expect(rbacFindings[0]?.endpoint).toContain('/api/admin/settings');

    // GitLab report-then-gate step 2: gate CLI reads report.json and exits 1
    const gateRes = spawnSync(
      process.execPath,
      [CLI_BIN, 'gate', '--report', reportPath, '--fail-on', 'high'],
      {
        cwd: dir,
        encoding: 'utf8',
      },
    );
    expect(gateRes.status).toBe(1);

    // Merge CLI deduplicates identical shard reports
    const mergedDir = path.join(dir, 'merged');
    const mergeRes = spawnSync(
      process.execPath,
      [CLI_BIN, 'merge', '--output-dir', mergedDir, reportPath, reportPath],
      { cwd: dir, encoding: 'utf8' },
    );
    expect(mergeRes.status).toBe(0);
    const merged = JSON.parse(
      fs.readFileSync(path.join(mergedDir, 'report.json'), 'utf8'),
    ) as AuditReport;
    expect(merged.findings).toHaveLength(1);
  });
});
