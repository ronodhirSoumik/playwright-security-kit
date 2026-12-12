import { createHash } from 'node:crypto';
import type { AuditFinding, CapturedExchange } from '../types.js';

/**
 * Computes a deterministic 32-char hex fingerprint for an {@link AuditFinding}
 * from rule ID, HTTP method, canonical endpoint, and optional parameter name.
 */
export function computeFindingFingerprint(
  ruleId: string,
  method: string,
  endpoint: string,
  parameter?: string,
): string {
  const key = `${ruleId}|${method.toUpperCase()}|${endpoint}|${parameter ?? ''}`;
  return createHash('sha256').update(key).digest('hex').slice(0, 32);
}

/**
 * Extracts `{ file, line }` test location from a {@link CapturedExchange} when available.
 */
export function extractTestLocation(exchange: CapturedExchange): AuditFinding['test'] | undefined {
  if (!exchange.test?.file) {
    return undefined;
  }
  return {
    file: exchange.test.file,
    line: exchange.test.line,
  };
}
