import { createHash } from 'node:crypto';
import path from 'node:path';
import type { AuditFinding, AuditReport, AuditSeverity } from '../../types.js';

export interface SarifFormatOptions {
  /** Base directory used to compute `%SRCROOT%`-relative artifact URIs. */
  baseDir?: string;
  /** Fallback Playwright config file path when a finding lacks test attribution. */
  configFile?: string;
}

function severityToSarifLevel(severity: AuditSeverity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
  }
}

function severityToSecurityScore(severity: AuditSeverity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '3.0';
    case 'info':
      return '1.0';
  }
}

function toRelativePosixUri(filePath: string, baseDir?: string): string {
  const rel = baseDir ? path.relative(baseDir, filePath) : filePath;
  const normalized = (rel && !rel.startsWith('..') ? rel : filePath).replace(/\\/g, '/');
  return normalized.replace(/^\/+/, '');
}

function resolvePhysicalLocation(
  finding: AuditFinding,
  opts: SarifFormatOptions,
): { uri: string; startLine: number } {
  if (finding.test?.file) {
    return {
      uri: toRelativePosixUri(finding.test.file, opts.baseDir),
      startLine: Math.max(1, finding.test.line),
    };
  }
  if (opts.configFile) {
    return {
      uri: toRelativePosixUri(opts.configFile, opts.baseDir),
      startLine: 1,
    };
  }
  return {
    uri: 'playwright.config.ts',
    startLine: 1,
  };
}

function cweHelpUri(cweId: string | undefined): string | undefined {
  if (!cweId) return undefined;
  const num = cweId.replace(/^CWE-/i, '');
  return /^\d+$/.test(num) ? `https://cwe.mitre.org/data/definitions/${num}.html` : undefined;
}

/**
 * Formats an {@link AuditReport} as a SARIF 2.1.0 JSON document with physical test/config
 * locations, logical endpoint locations, `security-severity` scores, and coverage metadata.
 */
export function formatSarifReport(report: AuditReport, opts: SarifFormatOptions = {}): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help?: { text: string };
      helpUri?: string;
      defaultConfiguration: { level: 'error' | 'warning' | 'note' };
      properties: {
        tags: string[];
        'security-severity': string;
        precision: string;
      };
    }
  >();

  for (const finding of report.findings) {
    if (rulesMap.has(finding.ruleId)) continue;
    const tags = ['security'];
    if (finding.cweId) {
      tags.push(`external/cwe/${finding.cweId.toLowerCase()}`);
    }
    const helpUri = cweHelpUri(finding.cweId);
    rulesMap.set(finding.ruleId, {
      id: finding.ruleId,
      name: finding.ruleId,
      shortDescription: { text: finding.title },
      help: { text: finding.remediation },
      ...(helpUri !== undefined ? { helpUri } : {}),
      defaultConfiguration: { level: severityToSarifLevel(finding.severity) },
      properties: {
        tags,
        'security-severity': severityToSecurityScore(finding.severity),
        precision: finding.confidence,
      },
    });
  }

  const results = report.findings.map((finding) => {
    const physical = resolvePhysicalLocation(finding, opts);
    const fingerprint =
      finding.fingerprint ??
      createHash('sha256')
        .update(
          `${finding.ruleId}|${finding.method}|${finding.endpoint}|${finding.parameter ?? ''}`,
        )
        .digest('hex')
        .slice(0, 32);

    return {
      ruleId: finding.ruleId,
      level: severityToSarifLevel(finding.severity),
      message: {
        text: `${finding.method} ${finding.endpoint} — ${finding.title}. Evidence: ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: physical.uri,
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: physical.startLine,
            },
          },
          logicalLocations: [
            {
              name: `${finding.method} ${finding.endpoint}`,
              fullyQualifiedName: `${finding.method} ${finding.endpoint}`,
              kind: 'endpoint',
            },
          ],
        },
      ],
      partialFingerprints: {
        'playwrightSecurityKit/v1': fingerprint,
      },
    };
  });

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: 'https://github.com/ronodhirSoumik/playwright-security-kit',
            rules: [...rulesMap.values()],
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
          },
        ],
        properties: {
          environment: report.environment,
          coverage: report.coverage,
        },
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
