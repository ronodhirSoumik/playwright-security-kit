import fs from 'node:fs';
import path from 'node:path';
import { PACKAGE_VERSION, VALID_FORMATS } from '../config/defaults.js';
import { computeFindingFingerprint } from '../engine/fingerprint.js';
import { formatHtmlReport } from '../reporter/formatters/html.js';
import { formatJsonReport } from '../reporter/formatters/json.js';
import { formatSarifReport } from '../reporter/formatters/sarif.js';
import type {
  AuditFinding,
  AuditReport,
  AuditSeveritySummary,
  ReportFormat,
  RuleCoverageSummary,
  SkippedEndpointRecord,
} from '../types.js';

/**
 * Merges multiple shard {@link AuditReport} objects into one deduplicated report.
 */
export function mergeReports(reports: readonly AuditReport[]): AuditReport {
  if (reports.length === 0) {
    throw new Error('mergeReports requires at least one AuditReport.');
  }

  const findingsByFp = new Map<string, AuditFinding>();
  const endpointsSeen = new Set<string>();
  const skippedByKey = new Map<string, SkippedEndpointRecord>();
  const rulesById = new Map<string, RuleCoverageSummary>();
  const warnings = new Set<string>();

  let traceArchivesProcessed = 0;
  let rawExchangesCaptured = 0;
  let durationMs = 0;

  for (const r of reports) {
    traceArchivesProcessed += r.coverage.traceArchivesProcessed;
    rawExchangesCaptured += r.coverage.rawExchangesCaptured;
    durationMs += r.timing.durationMs;

    for (const ep of r.coverage.endpointsSeen) {
      endpointsSeen.add(ep);
    }

    for (const s of r.coverage.skippedEndpoints) {
      const key = `${s.method}|${s.endpoint}|${s.reason}`;
      if (!skippedByKey.has(key)) {
        skippedByKey.set(key, s);
      }
    }

    for (const rc of r.coverage.rulesExecuted) {
      const existing = rulesById.get(rc.ruleId);
      if (existing) {
        existing.verifiedCount += rc.verifiedCount;
        existing.skippedCount += rc.skippedCount;
      } else {
        rulesById.set(rc.ruleId, { ...rc });
      }
    }

    for (const w of r.warnings) {
      warnings.add(w);
    }

    for (const f of r.findings) {
      const fp =
        f.fingerprint ?? computeFindingFingerprint(f.ruleId, f.method, f.endpoint, f.parameter);
      if (!findingsByFp.has(fp)) {
        findingsByFp.set(fp, { ...f, fingerprint: fp });
      }
    }
  }

  const findings = [...findingsByFp.values()].sort((a, b) =>
    `${a.ruleId}|${a.endpoint}|${a.method}`.localeCompare(`${b.ruleId}|${b.endpoint}|${b.method}`),
  );

  const summary: AuditSeveritySummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length,
  };
  for (const f of findings) {
    summary[f.severity]++;
  }

  const sortedEndpoints = [...endpointsSeen].sort();
  const now = new Date().toISOString();
  const first = reports[0];

  return {
    schemaVersion: '1.0.0',
    tool: {
      name: 'playwright-security-kit',
      version: PACKAGE_VERSION,
    },
    generatedAt: now,
    environment: first?.environment ?? 'dev',
    summary,
    findings,
    coverage: {
      traceArchivesProcessed,
      rawExchangesCaptured,
      uniqueRoutesDiscovered: sortedEndpoints.length,
      endpointsSeen: sortedEndpoints,
      rulesExecuted: [...rulesById.values()],
      skippedEndpoints: [...skippedByKey.values()],
    },
    timing: {
      startedAt: first?.timing.startedAt ?? now,
      finishedAt: now,
      durationMs,
    },
    warnings: [...warnings],
  };
}

export interface MergeCliOptions {
  inputs: string[];
  outputDir: string;
  formats: ReportFormat[];
}

export function parseMergeArgs(argv: readonly string[]): MergeCliOptions {
  const inputs: string[] = [];
  let outputDir = 'playwright-security-report';
  let formats: ReportFormat[] = ['json', 'html', 'sarif'];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg === '--output-dir' && i + 1 < argv.length) {
      outputDir = argv[++i] ?? outputDir;
    } else if (arg === '--formats' && i + 1 < argv.length) {
      const raw = (argv[++i] ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const valid = raw.filter((f): f is ReportFormat => VALID_FORMATS.includes(f as ReportFormat));
      if (valid.length === 0) {
        throw new Error(`Invalid --formats value. Expected any of: ${VALID_FORMATS.join(', ')}.`);
      }
      formats = [...new Set(valid)];
    } else if (arg === '--input' && i + 1 < argv.length) {
      const p = argv[++i];
      if (p) inputs.push(p);
    } else if (!arg.startsWith('-')) {
      inputs.push(arg);
    }
  }

  return { inputs, outputDir, formats };
}

/**
 * Merges shard `report.json` files and writes combined reports to `--output-dir`.
 */
export function runMergeCommand(argv: readonly string[]): number {
  let opts: MergeCliOptions;
  try {
    opts = parseMergeArgs(argv);
  } catch (err) {
    console.error(
      `[playwright-security-kit merge] ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  if (opts.inputs.length === 0) {
    console.error('[playwright-security-kit merge] No input report files provided.');
    return 1;
  }

  const reports: AuditReport[] = [];
  for (const inputPath of opts.inputs) {
    const resolved = path.resolve(inputPath);
    if (!fs.existsSync(resolved)) {
      console.error(`[playwright-security-kit merge] Input file not found: "${resolved}".`);
      return 1;
    }
    try {
      reports.push(JSON.parse(fs.readFileSync(resolved, 'utf8')) as AuditReport);
    } catch (err) {
      console.error(
        `[playwright-security-kit merge] Failed to parse "${resolved}": ${err instanceof Error ? err.message : String(err)}`,
      );
      return 1;
    }
  }

  const merged = mergeReports(reports);
  const outDir = path.resolve(opts.outputDir);
  fs.mkdirSync(outDir, { recursive: true });

  if (opts.formats.includes('json')) {
    fs.writeFileSync(path.join(outDir, 'report.json'), formatJsonReport(merged), 'utf8');
  }
  if (opts.formats.includes('sarif')) {
    fs.writeFileSync(
      path.join(outDir, 'report.sarif'),
      formatSarifReport(merged, { baseDir: process.cwd() }),
      'utf8',
    );
  }
  if (opts.formats.includes('html')) {
    fs.writeFileSync(path.join(outDir, 'index.html'), formatHtmlReport(merged), 'utf8');
  }

  console.log(
    `[playwright-security-kit merge] Merged ${reports.length} report(s) into "${outDir}" ` +
      `(${merged.findings.length} deduplicated finding(s)).`,
  );
  return 0;
}
