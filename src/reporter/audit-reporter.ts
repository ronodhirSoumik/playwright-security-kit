import fs from 'node:fs';
import path from 'node:path';
import type {
  FullConfig,
  FullResult,
  Reporter,
  Suite,
  TestCase,
  TestResult,
} from '@playwright/test/reporter';
import {
  AUDIT_PROJECT_NAME,
  AUDIT_REPORT_ATTACHMENT_NAME,
  CONFIDENCE_ORDER,
  SEVERITY_ORDER,
  getDefaultOptions,
} from '../config/defaults.js';
import type {
  AuditFinding,
  AuditReport,
  AuditRuntimeConfig,
  AuditSeverity,
  Confidence,
  NormalizedTraceMode,
} from '../types.js';
import { formatHtmlReport } from './formatters/html.js';
import { formatJsonReport } from './formatters/json.js';
import { formatSarifReport } from './formatters/sarif.js';

interface RecordedTraceAttachment {
  projectName: string;
  testStatus: TestResult['status'];
  retry: number;
  tracePath: string;
}

/**
 * Determines whether Playwright's original trace mode would have retained a trace file
 * for a test with the given status and retry index.
 */
export function shouldRetainTraceForUserMode(
  mode: NormalizedTraceMode,
  status: TestResult['status'],
  retry: number,
): boolean {
  switch (mode) {
    case 'on':
      return true;
    case 'off':
      return false;
    case 'retain-on-failure':
      return status !== 'passed' && status !== 'skipped';
    case 'retain-on-first-failure':
      return retry === 0 && status !== 'passed' && status !== 'skipped';
    case 'on-first-retry':
      return retry === 1;
    case 'on-all-retries':
      return retry >= 1;
  }
}

function getProjectNameForTest(test: TestCase): string {
  let current: Suite | undefined = test.parent;
  while (current) {
    const project = current.project();
    if (project) {
      return project.name;
    }
    current = current.parent;
  }
  return 'default';
}

export interface ReporterConstructorOptions extends Partial<AuditRuntimeConfig> {
  /** Directory containing `playwright.config.*`, injected by Playwright's runner. */
  configDir?: string;
}

export function meetsGatingThreshold(
  finding: AuditFinding,
  failOnSeverity: AuditSeverity | 'none',
  minConfidence: Confidence,
): boolean {
  if (failOnSeverity === 'none') {
    return false;
  }
  const sevIdx = SEVERITY_ORDER.indexOf(finding.severity);
  const thresholdIdx = SEVERITY_ORDER.indexOf(failOnSeverity);
  const confIdx = CONFIDENCE_ORDER.indexOf(finding.confidence);
  const minConfIdx = CONFIDENCE_ORDER.indexOf(minConfidence);
  return sevIdx <= thresholdIdx && confIdx <= minConfIdx;
}

/**
 * Playwright reporter that verifies the `security-audit` teardown ran, writes configured
 * report formats, cleans up traces not requested by the user's original trace mode,
 * and enforces failure gating.
 */
export class AuditReporter implements Reporter {
  private readonly runtimeConfig: AuditRuntimeConfig;
  private readonly configDir: string | undefined;
  private fullConfig: FullConfig | undefined;
  private auditExecuted = false;
  private report: AuditReport | undefined;
  private readonly recordedTraces: RecordedTraceAttachment[] = [];

  constructor(runtimeConfig?: ReporterConstructorOptions) {
    this.configDir = runtimeConfig?.configDir;
    this.runtimeConfig = {
      options: runtimeConfig?.options ?? getDefaultOptions(),
      originalTraceModes: runtimeConfig?.originalTraceModes ?? {},
      defaultTraceMode: runtimeConfig?.defaultTraceMode ?? 'off',
      ...(runtimeConfig?.configFile !== undefined ? { configFile: runtimeConfig.configFile } : {}),
    };
  }

  onBegin(config: FullConfig, _suite: Suite): void {
    this.fullConfig = config;
  }

  onTestEnd(test: TestCase, result: TestResult): void {
    const projectName = getProjectNameForTest(test);
    if (projectName === AUDIT_PROJECT_NAME) {
      if (result.status !== 'skipped') {
        this.auditExecuted = true;
      }
      const attachment = result.attachments.find((a) => a.name === AUDIT_REPORT_ATTACHMENT_NAME);
      if (attachment?.body) {
        try {
          this.report = JSON.parse(attachment.body.toString('utf8')) as AuditReport;
        } catch {
          console.error('[playwright-security-kit] Failed to parse audit report attachment.');
        }
      } else if (attachment?.path && fs.existsSync(attachment.path)) {
        try {
          this.report = JSON.parse(fs.readFileSync(attachment.path, 'utf8')) as AuditReport;
        } catch {
          console.error('[playwright-security-kit] Failed to read audit report attachment file.');
        }
      }
      return;
    }

    for (const attachment of result.attachments) {
      if (attachment.name === 'trace' && attachment.path) {
        this.recordedTraces.push({
          projectName,
          testStatus: result.status,
          retry: result.retry,
          tracePath: attachment.path,
        });
      }
    }
  }

  onEnd(_result: FullResult): Promise<{ status?: FullResult['status'] } | undefined> {
    this.cleanupUnrequestedTraces();

    const { options } = this.runtimeConfig;
    if (!this.auditExecuted) {
      if (options.requireAuditRun) {
        console.error(
          '[playwright-security-kit] ERROR: The "security-audit" teardown did not execute. ' +
            'Failing run because requireAuditRun is enabled (check teardown conflicts or filters).',
        );
        return Promise.resolve({ status: 'failed' });
      }
      console.warn(
        '[playwright-security-kit] WARNING: The "security-audit" teardown did not execute; no security report was written.',
      );
      return Promise.resolve(undefined);
    }

    if (this.report) {
      const baseDir =
        this.configDir ??
        (this.fullConfig?.configFile ? path.dirname(this.fullConfig.configFile) : undefined) ??
        process.cwd();
      const outDir = path.resolve(baseDir, options.outputDir);
      fs.mkdirSync(outDir, { recursive: true });

      if (options.formats.includes('json')) {
        fs.writeFileSync(path.join(outDir, 'report.json'), formatJsonReport(this.report), 'utf8');
      }
      if (options.formats.includes('sarif')) {
        fs.writeFileSync(
          path.join(outDir, 'report.sarif'),
          formatSarifReport(this.report, {
            baseDir,
            ...(this.fullConfig?.configFile !== undefined
              ? { configFile: this.fullConfig.configFile }
              : {}),
          }),
          'utf8',
        );
      }
      if (options.formats.includes('html')) {
        fs.writeFileSync(path.join(outDir, 'index.html'), formatHtmlReport(this.report), 'utf8');
      }

      const gatedFindings = this.report.findings.filter((f) =>
        meetsGatingThreshold(f, options.failOnSeverity, options.minConfidence),
      );
      if (gatedFindings.length > 0) {
        console.error(
          `[playwright-security-kit] Gating failed: ${gatedFindings.length} finding(s) met ` +
            `failOnSeverity="${options.failOnSeverity}" and minConfidence="${options.minConfidence}".`,
        );
        return Promise.resolve({ status: 'failed' });
      }
    }

    return Promise.resolve(undefined);
  }

  private cleanupUnrequestedTraces(): void {
    const { originalTraceModes, defaultTraceMode } = this.runtimeConfig;
    for (const record of this.recordedTraces) {
      const userMode = originalTraceModes[record.projectName] ?? defaultTraceMode;
      if (!shouldRetainTraceForUserMode(userMode, record.testStatus, record.retry)) {
        try {
          fs.rmSync(record.tracePath, { force: true });
        } catch {
          // Best-effort cleanup; ignore locked or already-removed trace files.
        }
      }
    }
  }
}

export default AuditReporter;
