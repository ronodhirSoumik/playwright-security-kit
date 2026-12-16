import path from 'node:path';
import { chromium, test, type Browser, type BrowserContext } from '@playwright/test';
import { normalizeAndDeduplicateExchanges } from '../capture/normalizer.js';
import { TraceCaptureSource } from '../capture/trace-source.js';
import { AUDIT_PROJECT_NAME, AUDIT_REPORT_ATTACHMENT_NAME } from '../config/defaults.js';
import { createPlaywrightBrowserChecker, createPlaywrightHttpClient } from '../engine/context.js';
import { authBoundaryRule } from '../engine/rules/auth-boundary.js';
import { clientIntegrityRule } from '../engine/rules/client-integrity.js';
import { inputEncodingRule } from '../engine/rules/input-encoding.js';
import { passiveCookiesRule } from '../engine/rules/passive-cookies.js';
import { passiveHeadersRule } from '../engine/rules/passive-headers.js';
import { passiveLeakageRule } from '../engine/rules/passive-leakage.js';
import { createRbacMatrixRule } from '../engine/rules/rbac-matrix.js';
import { runAudit } from '../engine/runner.js';
import { SafetyGuard } from '../engine/safety-guard.js';
import type {
  ActiveBrowserChecker,
  AuditRuntimeConfig,
  CapturedExchange,
  VerificationRule,
} from '../types.js';

function readRuntimeConfig(metadata: unknown): AuditRuntimeConfig {
  if (typeof metadata !== 'object' || metadata === null || !('runtimeConfig' in metadata)) {
    throw new Error(
      '[playwright-security-kit] Missing runtimeConfig on security-audit project metadata. Ensure your Playwright config is wrapped with withSecurityAudit().',
    );
  }
  return (metadata as { runtimeConfig: AuditRuntimeConfig }).runtimeConfig;
}

test('security audit teardown', async ({ request }, testInfo) => {
  const runtimeConfig = readRuntimeConfig(testInfo.project.metadata);
  test.setTimeout(runtimeConfig.options.timeoutMs);

  const outputDirs = new Set<string>();
  let baseURL: string | undefined;
  let browserChannel: string | undefined;

  for (const project of testInfo.config.projects) {
    if (project.name === AUDIT_PROJECT_NAME) continue;
    if (project.outputDir) {
      outputDirs.add(project.outputDir);
    }
    if (!baseURL && typeof project.use.baseURL === 'string') {
      baseURL = project.use.baseURL;
    }
    if (!browserChannel && typeof project.use.channel === 'string') {
      browserChannel = project.use.channel;
    }
  }

  const traceSource = new TraceCaptureSource();
  const rawExchanges: CapturedExchange[] = [];
  for await (const exchange of traceSource.collect({ outputDirs: [...outputDirs] })) {
    rawExchanges.push(exchange);
  }

  const normalized = normalizeAndDeduplicateExchanges(rawExchanges);
  const guard = new SafetyGuard({ options: runtimeConfig.options });
  const httpClient = createPlaywrightHttpClient(request, guard);

  const enabledRules: VerificationRule[] = [];
  if (runtimeConfig.options.rules.passiveHeaders) {
    enabledRules.push(passiveHeadersRule);
  }
  if (runtimeConfig.options.rules.passiveCookies) {
    enabledRules.push(passiveCookiesRule);
  }
  if (runtimeConfig.options.rules.passiveLeakage) {
    enabledRules.push(passiveLeakageRule);
  }
  if (runtimeConfig.options.rules.authBoundary) {
    enabledRules.push(authBoundaryRule);
  }
  if (runtimeConfig.options.rules.inputEncoding) {
    enabledRules.push(inputEncodingRule);
  }
  if (runtimeConfig.options.rules.rbacMatrix && runtimeConfig.options.roles.length >= 2) {
    const configDir = testInfo.config.configFile
      ? path.dirname(testInfo.config.configFile)
      : process.cwd();
    enabledRules.push(createRbacMatrixRule(runtimeConfig.options.roles, configDir));
  }
  if (runtimeConfig.options.rules.clientIntegrity) {
    enabledRules.push(clientIntegrityRule);
  }

  const needsBrowser =
    runtimeConfig.options.rules.inputEncoding &&
    normalized.exchanges.some((ex) => inputEncodingRule.appliesTo(ex));

  let browser: Browser | undefined;
  let browserContext: BrowserContext | undefined;
  let browserChecker: ActiveBrowserChecker | undefined;

  try {
    if (needsBrowser) {
      browser = await chromium.launch({
        headless: true,
        ...(browserChannel ? { channel: browserChannel } : {}),
      });
      browserContext = await browser.newContext();
      browserChecker = createPlaywrightBrowserChecker(browserContext, guard);
    }

    const report = await runAudit({
      exchanges: normalized.exchanges,
      rawExchangesCaptured: normalized.rawExchangesCaptured,
      uniqueRoutesDiscovered: normalized.uniqueRoutesDiscovered,
      endpointsSeen: normalized.endpointsSeen,
      traceArchivesProcessed: traceSource.archivesProcessed,
      options: runtimeConfig.options,
      rules: enabledRules,
      httpClient,
      ...(browserChecker !== undefined ? { browserChecker } : {}),
      ...(baseURL !== undefined ? { baseURL } : {}),
    });

    await testInfo.attach(AUDIT_REPORT_ATTACHMENT_NAME, {
      body: Buffer.from(JSON.stringify(report), 'utf8'),
      contentType: 'application/json',
    });
  } finally {
    await browserContext?.close();
    await browser?.close();
  }
});
