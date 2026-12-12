import { test } from '@playwright/test';
import { normalizeAndDeduplicateExchanges } from '../capture/normalizer.js';
import { TraceCaptureSource } from '../capture/trace-source.js';
import { AUDIT_PROJECT_NAME, AUDIT_REPORT_ATTACHMENT_NAME } from '../config/defaults.js';
import { runAudit } from '../engine/runner.js';
import type { AuditRuntimeConfig, CapturedExchange } from '../types.js';

function readRuntimeConfig(metadata: unknown): AuditRuntimeConfig {
  if (typeof metadata !== 'object' || metadata === null || !('runtimeConfig' in metadata)) {
    throw new Error(
      '[playwright-security-kit] Missing runtimeConfig on security-audit project metadata. Ensure your Playwright config is wrapped with withSecurityAudit().',
    );
  }
  return (metadata as { runtimeConfig: AuditRuntimeConfig }).runtimeConfig;
}

// eslint-disable-next-line no-empty-pattern -- Playwright statically inspects the first arg for fixture names
test('security audit teardown', async ({}, testInfo) => {
  const runtimeConfig = readRuntimeConfig(testInfo.project.metadata);
  test.setTimeout(runtimeConfig.options.timeoutMs);

  const outputDirs = new Set<string>();
  let baseURL: string | undefined;

  for (const project of testInfo.config.projects) {
    if (project.name === AUDIT_PROJECT_NAME) continue;
    if (project.outputDir) {
      outputDirs.add(project.outputDir);
    }
    if (!baseURL && typeof project.use.baseURL === 'string') {
      baseURL = project.use.baseURL;
    }
  }

  const traceSource = new TraceCaptureSource();
  const rawExchanges: CapturedExchange[] = [];
  for await (const exchange of traceSource.collect({ outputDirs: [...outputDirs] })) {
    rawExchanges.push(exchange);
  }

  const normalized = normalizeAndDeduplicateExchanges(rawExchanges);
  const report = await runAudit({
    exchanges: normalized.exchanges,
    rawExchangesCaptured: normalized.rawExchangesCaptured,
    uniqueRoutesDiscovered: normalized.uniqueRoutesDiscovered,
    endpointsSeen: normalized.endpointsSeen,
    traceArchivesProcessed: traceSource.archivesProcessed,
    options: runtimeConfig.options,
    rules: [],
    ...(baseURL !== undefined ? { baseURL } : {}),
  });

  await testInfo.attach(AUDIT_REPORT_ATTACHMENT_NAME, {
    body: Buffer.from(JSON.stringify(report), 'utf8'),
    contentType: 'application/json',
  });
});
