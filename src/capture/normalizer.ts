import { createHash } from 'node:crypto';
import type { CapturedExchange } from '../types.js';

const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC_SEGMENT_RE = /^\d+$/;
const LONG_HEX_SEGMENT_RE = /^[0-9a-f]{16,}$/i;

const AUTH_HEADER_NAMES = ['authorization', 'cookie', 'x-api-key', 'x-auth-token'] as const;

/**
 * Collapses dynamic path parameters (numeric IDs, UUIDs, and long hex hashes)
 * into deterministic template placeholders.
 */
export function normalizeRoutePath(pathname: string): string {
  if (!pathname || pathname === '/') {
    return '/';
  }
  const hasTrailingSlash = pathname.length > 1 && pathname.endsWith('/');
  const segments = pathname.split('/').filter((s) => s.length > 0);
  const normalized = segments.map((segment) => {
    if (UUID_SEGMENT_RE.test(segment)) {
      return '{uuid}';
    }
    if (NUMERIC_SEGMENT_RE.test(segment)) {
      return '{id}';
    }
    if (LONG_HEX_SEGMENT_RE.test(segment)) {
      return '{hex}';
    }
    return segment;
  });
  return '/' + normalized.join('/') + (hasTrailingSlash ? '/' : '');
}

function isHeaderList(
  headers: ReadonlyArray<{ name: string; value: string }> | Record<string, string>,
): headers is ReadonlyArray<{ name: string; value: string }> {
  return Array.isArray(headers);
}

/**
 * Normalizes HTTP headers into lowercase keys.
 * Repeated `set-cookie` headers are joined with `\n` (because cookie dates contain commas);
 * other repeated headers are joined with `, `.
 */
export function normalizeHeaders(
  headers: ReadonlyArray<{ name: string; value: string }> | Record<string, string>,
): Record<string, string> {
  const result: Record<string, string> = {};
  const entries: Array<[string, string]> = isHeaderList(headers)
    ? headers.map((h) => [h.name, h.value])
    : Object.entries(headers);

  for (const [rawName, rawValue] of entries) {
    const key = rawName.trim().toLowerCase();
    if (!key) continue;
    const existing = result[key];
    if (existing === undefined) {
      result[key] = rawValue;
    } else if (key === 'set-cookie') {
      result[key] = `${existing}\n${rawValue}`;
    } else {
      result[key] = `${existing}, ${rawValue}`;
    }
  }
  return result;
}

/**
 * Computes a one-way credential fingerprint from request headers without retaining secrets.
 * Returns `'anonymous'` when no authentication headers or cookies are present.
 */
export function computeAuthFingerprint(requestHeaders: Record<string, string>): string {
  const material: string[] = [];
  for (const headerName of AUTH_HEADER_NAMES) {
    const value = requestHeaders[headerName];
    if (typeof value === 'string' && value.trim().length > 0) {
      material.push(`${headerName}=${value.trim()}`);
    }
  }
  if (material.length === 0) {
    return 'anonymous';
  }
  const digest = createHash('sha256').update(material.join('\n')).digest('hex').slice(0, 16);
  return `auth:${digest}`;
}

/**
 * Marks exchanges whose `(method, origin, canonicalPath)` was also observed returning
 * a 2xx/3xx response without credentials as `isPublic = true`.
 */
export function markPublicEndpoints(exchanges: CapturedExchange[]): CapturedExchange[] {
  const publicKeys = new Set<string>();
  for (const ex of exchanges) {
    if (ex.authFingerprint === 'anonymous' && ex.statusCode >= 200 && ex.statusCode < 400) {
      publicKeys.add(`${ex.method}|${ex.origin}|${ex.canonicalPath}`);
    }
  }

  return exchanges.map((ex) => ({
    ...ex,
    isPublic: publicKeys.has(`${ex.method}|${ex.origin}|${ex.canonicalPath}`),
  }));
}

/**
 * Result of normalizing and deduplicating captured exchanges.
 */
export interface NormalizationResult {
  exchanges: CapturedExchange[];
  rawExchangesCaptured: number;
  uniqueRoutesDiscovered: number;
  endpointsSeen: string[];
}

/**
 * Marks public endpoints and collapses duplicate exchanges by method, origin,
 * canonical route path, sorted query parameter names, and auth fingerprint.
 */
export function normalizeAndDeduplicateExchanges(
  rawExchanges: CapturedExchange[],
): NormalizationResult {
  const marked = markPublicEndpoints(rawExchanges);
  const byKey = new Map<string, CapturedExchange>();
  const uniqueRoutes = new Set<string>();

  for (const ex of marked) {
    const routeKey = `${ex.method} ${ex.origin}${ex.canonicalPath}`;
    uniqueRoutes.add(routeKey);

    const dedupKey = `${ex.method}|${ex.origin}|${ex.canonicalPath}|${ex.queryParams.join(',')}|${ex.authFingerprint}`;
    const existing = byKey.get(dedupKey);
    if (!existing) {
      byKey.set(dedupKey, ex);
    } else if (!existing.console?.length && ex.console?.length) {
      byKey.set(dedupKey, { ...existing, console: ex.console });
    }
  }

  const deduped = [...byKey.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, ex]) => ex);

  return {
    exchanges: deduped,
    rawExchangesCaptured: rawExchanges.length,
    uniqueRoutesDiscovered: uniqueRoutes.size,
    endpointsSeen: [...uniqueRoutes].sort(),
  };
}
