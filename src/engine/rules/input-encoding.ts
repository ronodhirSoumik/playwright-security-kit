/**
 * Active Reflected-Output Encoding Rule (`input-encoding`)
 *
 * Detects:
 * - Unencoded reflection of query parameter input in raw HTML responses or injected DOM elements
 *   in client-rendered SPAs using a benign, non-executing canary (`pwa7k2"><i data-pwa=pwa7k2>`) (CWE-79).
 *
 * Known false-positive sources:
 * - Applications that intentionally render user-supplied HTML through a strict sanitizer that
 *   preserves `<i>` tags with `data-*` attributes (rare).
 *
 * Deliberately does not test:
 * - Non-HTML API responses (for example `application/json`).
 * - `POST`/`PUT`/`PATCH`/`DELETE` request bodies without `mutationRoutes`.
 * - Executing JavaScript payloads (`<script>`, `onerror=`, etc.).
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

export const CANARY_TOKEN = 'pwa7k2';
export const CANARY_PAYLOAD = `${CANARY_TOKEN}"><i data-pwa=${CANARY_TOKEN}>`;

const MAX_PARAMS_PER_EXCHANGE = 5;

function isHtmlContentType(headers: Record<string, string>): boolean {
  const ct = (headers['content-type'] ?? '').toLowerCase();
  return ct.includes('text/html') || ct.includes('application/xhtml+xml');
}

export const inputEncodingRule: VerificationRule = {
  id: 'input-encoding',
  mode: 'active',

  appliesTo(exchange: CapturedExchange): boolean {
    return (
      exchange.method === 'GET' &&
      exchange.queryParams.length > 0 &&
      isHtmlContentType(exchange.responseHeaders)
    );
  },

  async execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    if (!ctx.browserChecker) {
      return [];
    }

    const findings: AuditFinding[] = [];
    const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
    const testLoc = extractTestLocation(exchange);
    const paramsToTest = exchange.queryParams.slice(0, MAX_PARAMS_PER_EXCHANGE);

    for (const param of paramsToTest) {
      const target = new URL(exchange.url);
      target.searchParams.set(param, CANARY_PAYLOAD);

      let result;
      try {
        result = await ctx.browserChecker.checkCanaryReflection(
          target.href,
          CANARY_TOKEN,
          CANARY_PAYLOAD,
        );
      } catch (err) {
        if (err instanceof SafetyGuardError) {
          continue;
        }
        continue;
      }

      if (result.rawHtmlUnencoded || result.domElementInjected) {
        const ruleId = 'PSA-ENC-REFLECTED-HTML';
        const reflectionSurface =
          result.rawHtmlUnencoded && result.domElementInjected
            ? 'raw HTML and rendered DOM'
            : result.domElementInjected
              ? 'rendered DOM (client-side innerHTML/sink)'
              : 'raw HTML response';

        findings.push({
          ruleId,
          title: `Unencoded reflection of query parameter "${param}" in ${reflectionSurface}`,
          severity: 'high',
          confidence: 'high',
          category: 'encoding',
          endpoint,
          method: exchange.method,
          evidence: redactEvidence(
            `Query parameter "${param}" reflected unencoded in ${reflectionSurface} (HTTP ${result.statusCode}).`,
          ),
          remediation:
            'HTML-encode untrusted query parameters on the server and use safe DOM APIs (such as textContent) instead of innerHTML.',
          cweId: 'CWE-79',
          parameter: param,
          fingerprint: computeFindingFingerprint(ruleId, exchange.method, endpoint, param),
          ...(testLoc !== undefined ? { test: testLoc } : {}),
        });
      }
    }

    return findings;
  },
};
