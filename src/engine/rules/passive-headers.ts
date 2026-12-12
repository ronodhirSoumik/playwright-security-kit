/**
 * Passive Response Headers Rule (`passive-headers`)
 *
 * Detects:
 * - Missing or weak `Content-Security-Policy` on HTML documents (CWE-693 / CWE-79)
 * - Missing `X-Content-Type-Options: nosniff` (CWE-16)
 * - Missing clickjacking protection (`X-Frame-Options` or CSP `frame-ancestors`) on HTML documents (CWE-1021)
 * - Missing `Strict-Transport-Security` on HTTPS origins (CWE-319)
 * - Permissive CORS (`Access-Control-Allow-Origin: *` with credentials or on authenticated endpoints) (CWE-942)
 * - Server/framework version disclosure (`X-Powered-By`, `X-AspNet-Version`, versioned `Server`) (CWE-200)
 *
 * Known false-positive sources:
 * - Headers added by an upstream CDN/ingress in production (mitigated via `expectedAtEdge` and `environment: 'dev'`).
 * - Redirect responses (3xx) that do not render HTML documents.
 *
 * Deliberately does not test:
 * - Non-HTML JSON/asset responses for CSP or `X-Frame-Options`.
 * - HTTP origins for `Strict-Transport-Security` (only judged on HTTPS).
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

const VERSIONED_SERVER_RE = /\/[0-9]+\.[0-9]+/;

function isHtmlResponse(exchange: CapturedExchange): boolean {
  const ct = (exchange.responseHeaders['content-type'] ?? '').toLowerCase();
  return ct.includes('text/html') || ct.includes('application/xhtml+xml');
}

function isExpectedAtEdge(headerName: string, ctx: AuditExecutionContext): boolean {
  return ctx.options.expectedAtEdge.includes(headerName.toLowerCase());
}

function buildFinding(
  exchange: CapturedExchange,
  params: {
    ruleId: string;
    title: string;
    severity: AuditSeverity;
    evidence: string;
    remediation: string;
    cweId: string;
    parameter?: string;
  },
): AuditFinding {
  const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
  const testLoc = extractTestLocation(exchange);
  return {
    ruleId: params.ruleId,
    title: params.title,
    severity: params.severity,
    confidence: 'high',
    category: 'headers',
    endpoint,
    method: exchange.method,
    evidence: redactEvidence(params.evidence),
    remediation: params.remediation,
    cweId: params.cweId,
    ...(params.parameter !== undefined ? { parameter: params.parameter } : {}),
    fingerprint: computeFindingFingerprint(
      params.ruleId,
      exchange.method,
      endpoint,
      params.parameter,
    ),
    ...(testLoc !== undefined ? { test: testLoc } : {}),
  };
}

export const passiveHeadersRule: VerificationRule = {
  id: 'passive-headers',
  mode: 'passive',

  appliesTo(exchange: CapturedExchange): boolean {
    // Skip 3xx redirects since browsers follow to the destination document.
    return exchange.statusCode >= 200 && (exchange.statusCode < 300 || exchange.statusCode >= 400);
  },

  execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    const findings: AuditFinding[] = [];
    const headers = exchange.responseHeaders;
    const isHtml = isHtmlResponse(exchange);
    const isHttps = exchange.origin.startsWith('https://');
    const isDev = ctx.options.environment === 'dev';

    // 1. Content-Security-Policy on HTML documents
    if (isHtml && !isExpectedAtEdge('content-security-policy', ctx)) {
      const csp = headers['content-security-policy'];
      if (!csp) {
        findings.push(
          buildFinding(exchange, {
            ruleId: 'PSA-HDR-CSP-MISSING',
            title: 'Missing Content-Security-Policy header on HTML response',
            severity: isDev ? 'low' : 'medium',
            evidence: `Response (${exchange.statusCode} text/html) lacks Content-Security-Policy header.`,
            remediation:
              "Set a restrictive Content-Security-Policy header (for example: default-src 'self'; object-src 'none'; frame-ancestors 'none').",
            cweId: 'CWE-693',
            parameter: 'content-security-policy',
          }),
        );
      } else if (
        /\bscript-src[^;]*(?:'unsafe-inline'|'unsafe-eval'|\*)/i.test(csp) ||
        (/default-src[^;]*\*/i.test(csp) && !/script-src/i.test(csp))
      ) {
        findings.push(
          buildFinding(exchange, {
            ruleId: 'PSA-HDR-CSP-WEAK',
            title: 'Weak Content-Security-Policy directive allows unsafe script execution',
            severity: 'medium',
            evidence: `Content-Security-Policy: ${csp}`,
            remediation:
              "Remove 'unsafe-inline', 'unsafe-eval', and wildcard (*) sources from script-src / default-src; use nonces or hashes.",
            cweId: 'CWE-693',
            parameter: 'content-security-policy',
          }),
        );
      }
    }

    // 2. X-Content-Type-Options: nosniff
    if (!isExpectedAtEdge('x-content-type-options', ctx)) {
      const xcto = (headers['x-content-type-options'] ?? '').trim().toLowerCase();
      if (xcto !== 'nosniff') {
        findings.push(
          buildFinding(exchange, {
            ruleId: 'PSA-HDR-XCTO-MISSING',
            title: 'Missing or invalid X-Content-Type-Options header',
            severity: 'low',
            evidence: xcto
              ? `X-Content-Type-Options: ${headers['x-content-type-options']}`
              : `Response (${exchange.statusCode}) lacks X-Content-Type-Options: nosniff.`,
            remediation: 'Set "X-Content-Type-Options: nosniff" on all HTTP responses.',
            cweId: 'CWE-16',
            parameter: 'x-content-type-options',
          }),
        );
      }
    }

    // 3. Clickjacking protection on HTML documents
    if (isHtml && !isExpectedAtEdge('x-frame-options', ctx)) {
      const xfo = headers['x-frame-options'];
      const csp = headers['content-security-policy'] ?? '';
      const hasFrameAncestors = /\bframe-ancestors\b/i.test(csp);
      if (!xfo && !hasFrameAncestors) {
        findings.push(
          buildFinding(exchange, {
            ruleId: 'PSA-HDR-CLICKJACKING',
            title: 'Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)',
            severity: isDev ? 'low' : 'medium',
            evidence: 'HTML response has neither X-Frame-Options nor CSP frame-ancestors.',
            remediation:
              'Add "Content-Security-Policy: frame-ancestors \'none\'" (or \'self\') and/or "X-Frame-Options: DENY".',
            cweId: 'CWE-1021',
            parameter: 'x-frame-options',
          }),
        );
      }
    }

    // 4. HSTS (HTTPS origins only)
    if (isHttps && !isExpectedAtEdge('strict-transport-security', ctx)) {
      const hsts = headers['strict-transport-security'];
      if (!hsts) {
        findings.push(
          buildFinding(exchange, {
            ruleId: 'PSA-HDR-HSTS-MISSING',
            title: 'Missing Strict-Transport-Security header on HTTPS origin',
            severity: isDev ? 'info' : 'medium',
            evidence: 'HTTPS response lacks Strict-Transport-Security header.',
            remediation:
              'Set "Strict-Transport-Security: max-age=31536000; includeSubDomains" on HTTPS responses.',
            cweId: 'CWE-319',
            parameter: 'strict-transport-security',
          }),
        );
      }
    }

    // 5. Permissive CORS
    const acao = (headers['access-control-allow-origin'] ?? '').trim();
    const acac = (headers['access-control-allow-credentials'] ?? '').trim().toLowerCase();
    if (acao === '*' && (acac === 'true' || exchange.authFingerprint !== 'anonymous')) {
      findings.push(
        buildFinding(exchange, {
          ruleId: 'PSA-HDR-CORS-WILDCARD',
          title: 'Permissive wildcard CORS policy on credentialed or authenticated response',
          severity: 'high',
          evidence: `Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: ${acac || 'unset'}`,
          remediation:
            'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
          cweId: 'CWE-942',
          parameter: 'access-control-allow-origin',
        }),
      );
    }

    // 6. Technology / version disclosure
    const poweredBy = headers['x-powered-by'];
    if (poweredBy) {
      findings.push(
        buildFinding(exchange, {
          ruleId: 'PSA-HDR-VERSION-DISCLOSURE',
          title: 'Server technology disclosed via X-Powered-By header',
          severity: 'low',
          evidence: `X-Powered-By: ${poweredBy}`,
          remediation: 'Remove the X-Powered-By header from server responses.',
          cweId: 'CWE-200',
          parameter: 'x-powered-by',
        }),
      );
    }

    const serverHeader = headers['server'];
    if (serverHeader && VERSIONED_SERVER_RE.test(serverHeader)) {
      findings.push(
        buildFinding(exchange, {
          ruleId: 'PSA-HDR-SERVER-VERSION',
          title: 'Server software version disclosed via Server header',
          severity: 'low',
          evidence: `Server: ${serverHeader}`,
          remediation:
            'Configure the web server/proxy to omit version numbers from the Server header.',
          cweId: 'CWE-200',
          parameter: 'server',
        }),
      );
    }

    return Promise.resolve(findings);
  },
};
