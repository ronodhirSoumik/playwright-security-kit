/**
 * Passive Leakage Rule (`passive-leakage`)
 *
 * Detects:
 * - Stack traces in HTTP response bodies or browser console output (CWE-209)
 * - Database/ORM error signatures in HTTP response bodies or console output (CWE-209)
 * - Secret-shaped tokens (private keys, AWS keys, GitHub/Stripe tokens, leaked JWTs/Bearer tokens)
 *   in response bodies or browser console output (CWE-200 / CWE-312)
 *
 * Known false-positive sources:
 * - Login/token-issuing 200 JSON responses legitimately return a JWT; therefore JWT matches in
 *   HTTP responses are only flagged on error responses (>= 400) or in browser console output.
 *
 * Deliberately does not test:
 * - Binary responses or bodies exceeding the 256 KB trace resource cap.
 */

import type {
  AuditExecutionContext,
  AuditFinding,
  AuditSeverity,
  CapturedExchange,
  VerificationRule,
} from '../../types.js';
import { computeFindingFingerprint, extractTestLocation } from '../fingerprint.js';
import { redactEvidence } from '../redact.js';

interface LeakageSignature {
  ruleId: string;
  title: string;
  severity: AuditSeverity;
  cweId: string;
  pattern: RegExp;
  onlyInErrorOrConsole?: boolean;
}

const LEAKAGE_SIGNATURES: readonly LeakageSignature[] = [
  {
    ruleId: 'PSA-LEAK-PRIVATE-KEY',
    title: 'Private key material exposed in response or console output',
    severity: 'critical',
    cweId: 'CWE-312',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
  },
  {
    ruleId: 'PSA-LEAK-CLOUD-SECRET',
    title: 'Cloud or API secret token exposed in response or console output',
    severity: 'high',
    cweId: 'CWE-200',
    pattern:
      /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|(?:sk_live|rk_live)_[A-Za-z0-9]{16,})\b/,
  },
  {
    ruleId: 'PSA-LEAK-JWT-CONSOLE',
    title: 'JWT or Bearer credential leaked in browser console or error payload',
    severity: 'high',
    cweId: 'CWE-532',
    pattern:
      /(?:\bBearer\s+[A-Za-z0-9\-._~+/=]{16,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)/,
    onlyInErrorOrConsole: true,
  },
  {
    ruleId: 'PSA-LEAK-DB-ERROR',
    title: 'Database error signature exposed in response or console output',
    severity: 'high',
    cweId: 'CWE-209',
    pattern:
      /(?:SQL syntax.*MySQL|pg_query\(\):|ORA-\d{5}|SQLite3::|MongoServerError|unterminated quoted string at or near|SQLSTATE\[[0-9A-Z]+\])/i,
  },
  {
    ruleId: 'PSA-LEAK-STACK-TRACE',
    title: 'Application stack trace exposed in response or console output',
    severity: 'medium',
    cweId: 'CWE-209',
    pattern:
      /(?:\bat\s+[^\s(]+\s+\([^)]+:\d+:\d+\)|Traceback \(most recent call last\):|System\.\w+Exception:|Fatal error:.*on line \d+)/,
  },
];

function extractSnippetAround(text: string, matchIndex: number): string {
  const start = Math.max(0, matchIndex - 40);
  const end = Math.min(text.length, matchIndex + 160);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

export const passiveLeakageRule: VerificationRule = {
  id: 'passive-leakage',
  mode: 'passive',

  appliesTo(exchange: CapturedExchange): boolean {
    const hasBody =
      typeof exchange.responseBodySnippet === 'string' && exchange.responseBodySnippet.length > 0;
    const hasConsole = Array.isArray(exchange.console) && exchange.console.length > 0;
    return hasBody || hasConsole;
  },

  execute(exchange: CapturedExchange, _ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    const findings: AuditFinding[] = [];
    const seenRuleIds = new Set<string>();
    const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
    const testLoc = extractTestLocation(exchange);
    const isErrorStatus = exchange.statusCode >= 400;

    const sources: Array<{ sourceLabel: string; text: string; isConsoleOrError: boolean }> = [];
    if (exchange.responseBodySnippet) {
      sources.push({
        sourceLabel: 'response body',
        text: exchange.responseBodySnippet,
        isConsoleOrError: isErrorStatus,
      });
    }
    if (exchange.console) {
      for (const msg of exchange.console) {
        if (msg.text) {
          sources.push({
            sourceLabel: `console.${msg.level}`,
            text: msg.text,
            isConsoleOrError: true,
          });
        }
      }
    }

    for (const src of sources) {
      for (const sig of LEAKAGE_SIGNATURES) {
        if (seenRuleIds.has(sig.ruleId)) continue;
        if (sig.onlyInErrorOrConsole && !src.isConsoleOrError) continue;

        const match = sig.pattern.exec(src.text);
        if (!match) continue;

        seenRuleIds.add(sig.ruleId);
        const rawSnippet = extractSnippetAround(src.text, match.index);
        findings.push({
          ruleId: sig.ruleId,
          title: sig.title,
          severity: sig.severity,
          confidence: 'high',
          category: 'leakage',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(`Detected in ${src.sourceLabel}: ${rawSnippet}`),
          remediation:
            'Remove stack traces, database error details, and credentials from client responses and browser console logs.',
          cweId: sig.cweId,
          fingerprint: computeFindingFingerprint(sig.ruleId, exchange.method, endpoint),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      }
    }

    return Promise.resolve(findings);
  },
};
