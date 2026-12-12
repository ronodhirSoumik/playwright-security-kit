/**
 * Active Unauthenticated Boundary Rule (`auth-boundary`)
 *
 * Detects:
 * - Authenticated `GET` and `HEAD` endpoints that return equivalent data when replayed
 *   without credentials (CWE-306 / CWE-287).
 *
 * Known false-positive sources:
 * - Public endpoints that were never accessed anonymously during functional tests (mitigated
 *   by skipping any endpoint observed returning 2xx/3xx anonymously).
 * - SPA catch-all servers returning HTTP 200 with an HTML shell for every route (mitigated by
 *   body similarity comparison; dissimilar 200 responses are downgraded to `info` / `low` confidence).
 *
 * Deliberately does not test:
 * - Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) by default.
 * - Endpoints already marked `isPublic`.
 */

import type {
  AuditExecutionContext,
  AuditFinding,
  CapturedExchange,
  VerificationRule,
} from '../../types.js';
import { computeFindingFingerprint, extractTestLocation } from '../fingerprint.js';
import { redactEvidence } from '../redact.js';
import { SafetyGuardError } from '../safety-guard.js';

const AUTH_HEADER_KEYS = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'proxy-authorization',
]);

const LOGIN_REDIRECT_RE = /\/(?:log-?in|sign-?in|auth|sso|oauth)(?:[/?#]|$)/i;

function stripAuthHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!AUTH_HEADER_KEYS.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Computes normalized similarity in `[0, 1]` between an authenticated baseline body
 * and an unauthenticated replay body.
 */
export function computeBodySimilarity(baseline: string, replayed: string): number {
  const a = baseline.trim();
  const b = replayed.trim();
  if (a === b) return 1;
  if (a.length === 0 || b.length === 0) return 0;

  const tokensA = new Set(a.toLowerCase().match(/[a-z0-9_]+/g) ?? []);
  const tokensB = new Set(b.toLowerCase().match(/[a-z0-9_]+/g) ?? []);
  const lenRatio = Math.min(a.length, b.length) / Math.max(a.length, b.length);

  if (tokensA.size === 0 || tokensB.size === 0) {
    return lenRatio;
  }

  let intersection = 0;
  for (const t of tokensA) {
    if (tokensB.has(t)) intersection++;
  }
  const union = tokensA.size + tokensB.size - intersection;
  const jaccard = union > 0 ? intersection / union : 0;
  return 0.7 * jaccard + 0.3 * lenRatio;
}

export const authBoundaryRule: VerificationRule = {
  id: 'auth-boundary',
  mode: 'active',

  appliesTo(exchange: CapturedExchange): boolean {
    const isReadOnly = exchange.method === 'GET' || exchange.method === 'HEAD';
    return isReadOnly && exchange.authFingerprint !== 'anonymous' && !exchange.isPublic;
  },

  async execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    if (!ctx.httpClient) {
      return [];
    }

    const unauthHeaders = stripAuthHeaders(exchange.requestHeaders);
    let resp;
    try {
      resp = await ctx.httpClient.request(exchange.method, exchange.url, unauthHeaders);
    } catch (err) {
      if (err instanceof SafetyGuardError) {
        return [];
      }
      return [];
    }

    // 401, 403, 404 => access properly denied or hidden
    if (resp.status === 401 || resp.status === 403 || resp.status === 404) {
      return [];
    }

    const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
    const testLoc = extractTestLocation(exchange);

    // 3xx toward login-style path => Pass
    if (resp.status >= 300 && resp.status < 400) {
      const location = resp.headers['location'] ?? '';
      if (LOGIN_REDIRECT_RE.test(location)) {
        return [];
      }
      const ruleId = 'PSA-AUTH-INCONCLUSIVE';
      return [
        {
          ruleId,
          title: 'Unauthenticated replay returned non-login redirect (inconclusive)',
          severity: 'info',
          confidence: 'low',
          category: 'auth',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(
            `Replayed without credentials: HTTP ${resp.status} Location: ${location || '(none)'}`,
          ),
          remediation: 'Verify that unauthenticated requests cannot bypass authorization.',
          cweId: 'CWE-306',
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        },
      ];
    }

    if (resp.status >= 200 && resp.status < 300) {
      if (exchange.method === 'HEAD') {
        const ruleId = 'PSA-AUTH-UNAUTH-BYPASS';
        return [
          {
            ruleId,
            title: 'Authenticated HEAD endpoint accessible without credentials',
            severity: 'high',
            confidence: 'medium',
            category: 'auth',
            endpoint,
            method: exchange.method,
            evidence: redactEvidence(`HEAD without credentials returned HTTP ${resp.status}.`),
            remediation:
              'Require valid authentication and authorization checks before serving this endpoint.',
            cweId: 'CWE-306',
            fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint),
            ...(testLoc !== undefined ? { test: testLoc } : {}),
          },
        ];
      }

      const similarity = computeBodySimilarity(exchange.responseBodySnippet ?? '', resp.body);
      if (similarity >= 0.75) {
        const ruleId = 'PSA-AUTH-UNAUTH-BYPASS';
        return [
          {
            ruleId,
            title: 'Authenticated endpoint accessible without credentials',
            severity: 'high',
            confidence: 'high',
            category: 'auth',
            endpoint,
            method: exchange.method,
            evidence: redactEvidence(
              `Replayed without credentials: HTTP ${resp.status} (body similarity ${(similarity * 100).toFixed(0)}%). Sample: ${resp.body}`,
            ),
            remediation:
              'Enforce authentication and authorization middleware on this route so unauthenticated requests receive 401/403.',
            cweId: 'CWE-306',
            fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint),
            ...(testLoc !== undefined ? { test: testLoc } : {}),
          },
        ];
      }

      const ruleId = 'PSA-AUTH-INCONCLUSIVE';
      return [
        {
          ruleId,
          title: 'Unauthenticated replay returned HTTP 200 with a different body (inconclusive)',
          severity: 'info',
          confidence: 'low',
          category: 'auth',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(
            `Replayed without credentials: HTTP ${resp.status} with dissimilar body (similarity ${(similarity * 100).toFixed(0)}%, likely an SPA shell).`,
          ),
          remediation:
            'Confirm whether this endpoint returns an unauthenticated SPA fallback shell or leaks protected content.',
          cweId: 'CWE-306',
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        },
      ];
    }

    return [];
  },
};
