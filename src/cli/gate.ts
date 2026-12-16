import fs from 'node:fs';
import path from 'node:path';
import { CONFIDENCE_ORDER, SEVERITY_ORDER } from '../config/defaults.js';
import { meetsGatingThreshold } from '../reporter/audit-reporter.js';
import type { AuditReport, AuditSeverity, Confidence } from '../types.js';

export interface GateCliOptions {
  reportPath: string;
  failOn: AuditSeverity | 'none';
  minConfidence: Confidence;
}

export function parseGateArgs(argv: readonly string[]): GateCliOptions {
  let reportPath = path.join('playwright-security-report', 'report.json');
  let failOn: AuditSeverity | 'none' = 'high';
  let minConfidence: Confidence = 'medium';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--report' && i + 1 < argv.length) {
      reportPath = argv[++i] ?? reportPath;
    } else if (arg === '--fail-on' && i + 1 < argv.length) {
      const val = argv[++i];
      if (val !== 'none' && !SEVERITY_ORDER.includes(val as AuditSeverity)) {
        throw new Error(
          `Invalid --fail-on value "${val ?? ''}". Expected one of: ${[...SEVERITY_ORDER, 'none'].join(', ')}.`,
        );
      }
      failOn = val as AuditSeverity | 'none';
    } else if (arg === '--min-confidence' && i + 1 < argv.length) {
      const val = argv[++i];
      if (!CONFIDENCE_ORDER.includes(val as Confidence)) {
        throw new Error(
          `Invalid --min-confidence value "${val ?? ''}". Expected one of: ${CONFIDENCE_ORDER.join(', ')}.`,
        );
      }
      minConfidence = val as Confidence;
    }
  }

  return { reportPath, failOn, minConfidence };
}

/**
 * Evaluates a `report.json` file against `--fail-on` and `--min-confidence` thresholds.
 * Returns process exit code `0` on pass or `1` on threshold breach / invalid input.
 */
export function runGateCommand(argv: readonly string[]): number {
  let opts: GateCliOptions;
  try {
    opts = parseGateArgs(argv);
  } catch (err) {
    console.error(
      `[playwright-security-kit gate] ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const fullPath = path.resolve(opts.reportPath);
  if (!fs.existsSync(fullPath)) {
    console.error(`[playwright-security-kit gate] Report file not found: "${fullPath}".`);
    return 1;
  }

  let report: AuditReport;
  try {
    report = JSON.parse(fs.readFileSync(fullPath, 'utf8')) as AuditReport;
  } catch (err) {
    console.error(
      `[playwright-security-kit gate] Failed to parse report JSON "${fullPath}": ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const matching = (Array.isArray(report.findings) ? report.findings : []).filter((f) =>
    meetsGatingThreshold(f, opts.failOn, opts.minConfidence),
  );

  if (matching.length > 0) {
    console.error(
      `[playwright-security-kit gate] FAILED: ${matching.length} finding(s) met ` +
        `--fail-on=${opts.failOn} and --min-confidence=${opts.minConfidence}.`,
    );
    return 1;
  }

  console.log(
    `[playwright-security-kit gate] PASSED: 0 findings met ` +
      `--fail-on=${opts.failOn} and --min-confidence=${opts.minConfidence} ` +
      `(${report.findings.length} total finding(s)).`,
  );
  return 0;
}
