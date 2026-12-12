/**
 * Evidence redaction and truncation utilities ensuring secrets and credentials
 * never leak into findings, reports, or logs.
 */

const MAX_EVIDENCE_LENGTH = 300;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
]);

const SECRET_VALUE_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  {
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|$)/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: 'Bearer [REDACTED]',
  },
  {
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
  },
  {
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]',
  },
  {
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    pattern: /\b(?:sk_live|rk_live|pk_live)_[A-Za-z0-9]{16,}\b/g,
    replacement: '[REDACTED:STRIPE_KEY]',
  },
  {
    pattern:
      /(\b(?:password|passwd|secret|api_?key|access_?token|auth_?token|token)\s*[:=]\s*["']?)([^\s"',;}{]{4,})(["']?)/gi,
    replacement: '$1[REDACTED]$3',
  },
];

/**
 * Redacts secret-shaped values and truncates long evidence strings to a safe cap.
 */
export function redactEvidence(input: string, maxLength = MAX_EVIDENCE_LENGTH): string {
  let output = input;
  for (const { pattern, replacement } of SECRET_VALUE_PATTERNS) {
    output = output.replace(pattern, replacement);
  }
  if (output.length > maxLength) {
    return `${output.slice(0, maxLength)}...[truncated]`;
  }
  return output;
}

/**
 * Redacts a header value when the header name carries credentials or session cookies.
 */
export function redactHeaderValue(headerName: string, value: string): string {
  if (SENSITIVE_HEADER_NAMES.has(headerName.trim().toLowerCase())) {
    return '[REDACTED]';
  }
  return redactEvidence(value);
}

/**
 * Redacts the cookie value from a `Set-Cookie` header while preserving the cookie name
 * and security attributes (`HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`).
 */
export function redactSetCookieHeader(rawSetCookie: string): string {
  const parts = rawSetCookie.split(';').map((p) => p.trim());
  const first = parts[0] ?? '';
  const eqIdx = first.indexOf('=');
  const namePart = eqIdx >= 0 ? `${first.slice(0, eqIdx)}=[REDACTED]` : '[REDACTED]';
  const attrs = parts.slice(1).filter((p) => p.length > 0);
  return attrs.length > 0 ? `${namePart}; ${attrs.join('; ')}` : namePart;
}
