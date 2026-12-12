import type { AuditReport } from '../../types.js';

/**
 * Formats an {@link AuditReport} as deterministic indented JSON.
 */
export function formatJsonReport(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
