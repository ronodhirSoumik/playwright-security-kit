/**
 * Passive Cookies Rule (`passive-cookies`)
 *
 * Detects:
 * - `Set-Cookie` headers missing `HttpOnly` (CWE-1004)
 * - `Set-Cookie` headers missing `Secure` on HTTPS origins (CWE-614)
 * - `Set-Cookie` headers missing `SameSite` or using `SameSite=None` without `Secure` (CWE-1275)
 *
 * Known false-positive sources:
 * - Intentional client-readable cookies (for example CSRF double-submit cookies or UI preference cookies).
 *   Cookies matching session/auth naming patterns are flagged at `high` severity; others at `medium`.
 *
 * Deliberately does not test:
 * - Missing `Secure` flag on plain `http://` origins (evaluated only on HTTPS origins).
 */

import type {
  AuditExecutionContext,
  AuditFinding,
  CapturedExchange,
  VerificationRule,
} from '../../types.js';
import { computeFindingFingerprint, extractTestLocation } from '../fingerprint.js';
import { redactEvidence, redactSetCookieHeader } from '../redact.js';

const SESSION_COOKIE_NAME_RE = /(?:sess|sid|auth|token|jwt|connect\.sid|phpsessid|jsessionid)/i;

interface ParsedCookie {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | undefined;
  redacted: string;
}

function parseSetCookie(raw: string): ParsedCookie | undefined {
  const parts = raw.split(';').map((p) => p.trim());
  const first = parts[0];
  if (!first) return undefined;
  const eqIdx = first.indexOf('=');
  if (eqIdx <= 0) return undefined;

  const name = first.slice(0, eqIdx).trim();
  let httpOnly = false;
  let secure = false;
  let sameSite: string | undefined;

  for (const attr of parts.slice(1)) {
    const lower = attr.toLowerCase();
    if (lower === 'httponly') {
      httpOnly = true;
    } else if (lower === 'secure') {
      secure = true;
    } else if (lower.startsWith('samesite=')) {
      sameSite = attr.slice('samesite='.length).trim().toLowerCase();
    }
  }

  return {
    name,
    httpOnly,
    secure,
    sameSite,
    redacted: redactSetCookieHeader(raw),
  };
}

export const passiveCookiesRule: VerificationRule = {
  id: 'passive-cookies',
  mode: 'passive',

  appliesTo(exchange: CapturedExchange): boolean {
    const raw = exchange.responseHeaders['set-cookie'];
    return typeof raw === 'string' && raw.trim().length > 0;
  },

  execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    const rawHeader = exchange.responseHeaders['set-cookie'];
    if (!rawHeader) {
      return Promise.resolve([]);
    }

    const findings: AuditFinding[] = [];
    const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
    const testLoc = extractTestLocation(exchange);
    const isHttps = exchange.origin.startsWith('https://');
    const isDev = ctx.options.environment === 'dev';

    for (const line of rawHeader.split('\n')) {
      const parsed = parseSetCookie(line);
      if (!parsed) continue;
      const isSessionLike = SESSION_COOKIE_NAME_RE.test(parsed.name);

      if (!parsed.httpOnly) {
        const ruleId = 'PSA-COOKIE-HTTPONLY';
        findings.push({
          ruleId,
          title: `Cookie "${parsed.name}" set without HttpOnly attribute`,
          severity: isSessionLike ? 'high' : 'medium',
          confidence: 'high',
          category: 'cookies',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(`Set-Cookie: ${parsed.redacted}`),
          remediation: `Add the HttpOnly attribute to cookie "${parsed.name}" so it cannot be read via document.cookie.`,
          cweId: 'CWE-1004',
          parameter: parsed.name,
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint, parsed.name),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      }

      if (isHttps && !parsed.secure) {
        const ruleId = 'PSA-COOKIE-SECURE';
        findings.push({
          ruleId,
          title: `Cookie "${parsed.name}" set on HTTPS origin without Secure attribute`,
          severity: isDev ? 'info' : isSessionLike ? 'high' : 'medium',
          confidence: 'high',
          category: 'cookies',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(`Set-Cookie: ${parsed.redacted}`),
          remediation: `Add the Secure attribute to cookie "${parsed.name}" so it is only transmitted over HTTPS.`,
          cweId: 'CWE-614',
          parameter: parsed.name,
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint, parsed.name),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      }

      if (!parsed.sameSite) {
        const ruleId = 'PSA-COOKIE-SAMESITE';
        findings.push({
          ruleId,
          title: `Cookie "${parsed.name}" set without SameSite attribute`,
          severity: 'low',
          confidence: 'high',
          category: 'cookies',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(`Set-Cookie: ${parsed.redacted}`),
          remediation: `Set SameSite=Lax or SameSite=Strict on cookie "${parsed.name}" to mitigate CSRF.`,
          cweId: 'CWE-1275',
          parameter: parsed.name,
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint, parsed.name),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      } else if (parsed.sameSite === 'none' && !parsed.secure) {
        const ruleId = 'PSA-COOKIE-SAMESITE-NONE-INSECURE';
        findings.push({
          ruleId,
          title: `Cookie "${parsed.name}" uses SameSite=None without Secure attribute`,
          severity: isDev && !isHttps ? 'info' : 'medium',
          confidence: 'high',
          category: 'cookies',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(`Set-Cookie: ${parsed.redacted}`),
          remediation: 'Pair SameSite=None with the Secure attribute over HTTPS.',
          cweId: 'CWE-1275',
          parameter: parsed.name,
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint, parsed.name),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      }
    }

    return Promise.resolve(findings);
  },
};
