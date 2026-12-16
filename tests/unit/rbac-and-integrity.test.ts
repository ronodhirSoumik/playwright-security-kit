import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { extractFormsFromSnapshotAst } from '../../src/capture/trace-source.js';
import { getDefaultOptions } from '../../src/config/defaults.js';
import { clientIntegrityRule } from '../../src/engine/rules/client-integrity.js';
import { createRbacMatrixRule, loadRoleCredentials } from '../../src/engine/rules/rbac-matrix.js';
import { SafetyGuard } from '../../src/engine/safety-guard.js';
import type { CapturedExchange } from '../../src/types.js';

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-p4-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('rbacMatrixRule', () => {
  it('detects vertical privilege escalation (high confidence) and horizontal IDOR (medium confidence)', async () => {
    const dir = makeTmp();
    const adminPath = path.join(dir, 'admin.json');
    const viewer1Path = path.join(dir, 'viewer1.json');
    const viewer2Path = path.join(dir, 'viewer2.json');

    fs.writeFileSync(
      adminPath,
      JSON.stringify({
        cookies: [{ name: 'sid', value: 'admin_tok', domain: 'localhost' }],
      }),
    );
    fs.writeFileSync(
      viewer1Path,
      JSON.stringify({
        cookies: [{ name: 'sid', value: 'viewer1_tok', domain: 'localhost' }],
      }),
    );
    fs.writeFileSync(
      viewer2Path,
      JSON.stringify({
        cookies: [{ name: 'sid', value: 'viewer2_tok', domain: 'localhost' }],
      }),
    );

    const roles = [
      { name: 'admin', storageState: adminPath, privilegeLevel: 10 },
      { name: 'viewer1', storageState: viewer1Path, privilegeLevel: 1 },
      { name: 'viewer2', storageState: viewer2Path, privilegeLevel: 1 },
    ];
    expect(loadRoleCredentials(roles)).toHaveLength(3);

    const rule = createRbacMatrixRule(roles);
    const opts = getDefaultOptions({});

    const adminExchange: CapturedExchange = {
      id: 'ex-admin',
      method: 'GET',
      url: 'http://localhost:3000/api/admin/users',
      origin: 'http://localhost:3000',
      canonicalPath: '/api/admin/users',
      queryParams: [],
      requestHeaders: { cookie: 'sid=admin_tok' },
      statusCode: 200,
      responseHeaders: {},
      responseBodySnippet: '{"users":["alice","bob"]}',
      authFingerprint: 'auth:admin',
      isPublic: false,
    };

    const verticalFindings = await rule.execute(adminExchange, {
      options: opts,
      httpClient: {
        request: (_m, _u, headers) => {
          if (headers?.cookie === 'sid=viewer1_tok') {
            return Promise.resolve({
              status: 200,
              headers: {},
              body: '{"users":["alice","bob"]}',
            });
          }
          return Promise.resolve({ status: 403, headers: {}, body: 'Forbidden' });
        },
      },
    });
    expect(verticalFindings).toHaveLength(1);
    expect(verticalFindings[0]?.ruleId).toBe('PSA-RBAC-VERTICAL');
    expect(verticalFindings[0]?.confidence).toBe('high');

    const viewerExchange: CapturedExchange = {
      ...adminExchange,
      id: 'ex-viewer1',
      url: 'http://localhost:3000/api/notes/101',
      canonicalPath: '/api/notes/{id}',
      requestHeaders: { cookie: 'sid=viewer1_tok' },
      responseBodySnippet: '{"note":"private note"}',
      authFingerprint: 'auth:viewer1',
    };

    const horizontalFindings = await rule.execute(viewerExchange, {
      options: opts,
      httpClient: {
        request: (_m, _u, headers) => {
          if (headers?.cookie === 'sid=viewer2_tok') {
            return Promise.resolve({ status: 200, headers: {}, body: '{"note":"private note"}' });
          }
          return Promise.resolve({ status: 403, headers: {}, body: 'Forbidden' });
        },
      },
    });
    expect(horizontalFindings).toHaveLength(1);
    expect(horizontalFindings[0]?.ruleId).toBe('PSA-RBAC-HORIZONTAL');
    expect(horizontalFindings[0]?.confidence).toBe('medium');
  });
});

describe('extractFormsFromSnapshotAst & clientIntegrityRule', () => {
  it('extracts form constraints from trace frame-snapshot AST and detects server acceptance', async () => {
    const ast = [
      'HTML',
      {},
      [
        'BODY',
        {},
        [
          'FORM',
          { action: '/api/orders', method: 'POST' },
          ['INPUT', { name: 'price', type: 'number', readonly: '', min: '10', max: '100' }],
          ['INPUT', { name: 'code', type: 'text', required: '', maxlength: '5' }],
        ],
      ],
    ];
    const forms = extractFormsFromSnapshotAst(ast);
    expect(forms).toHaveLength(1);
    expect(forms[0]?.fields).toHaveLength(2);
    expect(forms[0]?.fields[0]?.readOnly).toBe(true);
    expect(forms[0]?.fields[1]?.required).toBe(true);
    expect(forms[0]?.fields[1]?.maxLength).toBe(5);

    const ex: CapturedExchange = {
      id: 'ex-form',
      method: 'GET',
      url: 'http://localhost:3000/checkout',
      origin: 'http://localhost:3000',
      canonicalPath: '/checkout',
      queryParams: [],
      requestHeaders: {},
      statusCode: 200,
      responseHeaders: {},
      authFingerprint: 'anonymous',
      isPublic: true,
      forms,
    };

    const opts = getDefaultOptions({});
    opts.mutationRoutes = [{ kind: 'glob', value: '/api/orders' }];
    const guard = new SafetyGuard({
      options: opts,
      dnsLookup: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
    });

    const findings = await clientIntegrityRule.execute(ex, {
      options: opts,
      httpClient: {
        request: async (method, url) => {
          await guard.assertRequestAllowed(method, url);
          return { status: 200, headers: {}, body: '{"ok":true}' };
        },
      },
    });
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0]?.ruleId).toBe('PSA-INTEGRITY-CLIENT-CONSTRAINT');

    // Without mutationRoutes, SafetyGuard blocks POST and rule emits 0 findings
    const optsNoMut = getDefaultOptions({});
    const guardNoMut = new SafetyGuard({
      options: optsNoMut,
      dnsLookup: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
    });
    const blockedFindings = await clientIntegrityRule.execute(ex, {
      options: optsNoMut,
      httpClient: {
        request: async (method, url) => {
          await guardNoMut.assertRequestAllowed(method, url);
          return { status: 200, headers: {}, body: '{"ok":true}' };
        },
      },
    });
    expect(blockedFindings).toEqual([]);
  });
});
