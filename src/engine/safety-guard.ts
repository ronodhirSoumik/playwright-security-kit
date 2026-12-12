import dns from 'node:dns/promises';
import net from 'node:net';
import type { ResolvedSecurityAuditOptions, SerializedRoutePattern } from '../types.js';
import { compileRouteMatchers } from './runner.js';

const BUILTIN_DESTRUCTIVE_PATH_PATTERNS: readonly RegExp[] = [
  /\/log-?out(?:\/|$)/i,
  /\/sign-?out(?:\/|$)/i,
  /\/delete(?:\/|$)/i,
  /\/billing(?:\/|$)/i,
  /\/charge(?:\/|$)/i,
  /\/payment(?:\/|$)/i,
  /\/checkout(?:\/|$)/i,
  /\/send-?email(?:\/|$)/i,
];

const SAFE_DEFAULT_METHODS = new Set(['GET', 'HEAD']);

/**
 * Error thrown when {@link SafetyGuard} blocks an unsafe active request or navigation.
 */
export class SafetyGuardError extends Error {
  readonly reason: string;

  constructor(reason: string, detail: string) {
    super(`[playwright-security-kit] SafetyGuard blocked (${reason}): ${detail}`);
    this.name = 'SafetyGuardError';
    this.reason = reason;
  }
}

/**
 * DNS lookup function signature for testing and dependency injection.
 */
export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = (hostname: string) => dns.lookup(hostname, { all: true });

/**
 * Checks whether an IPv4 or IPv6 address belongs to the loopback range.
 */
export function isLoopbackIp(address: string): boolean {
  const cleaned = address.trim().toLowerCase();
  if (cleaned === '::1') {
    return true;
  }
  if (cleaned.startsWith('::ffff:')) {
    const v4 = cleaned.slice('::ffff:'.length);
    return isLoopbackIp(v4);
  }
  if (net.isIPv4(cleaned)) {
    return cleaned.startsWith('127.');
  }
  return false;
}

/**
 * Checks whether a hostname syntactically represents a loopback target.
 */
export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower.endsWith('.localhost')) {
    return true;
  }
  return isLoopbackIp(lower);
}

/**
 * Checks whether an HTTP/HTTPS origin is in scope for passive auditing:
 * matches `baseURL`'s origin, is listed in `allowedOrigins`, or is a loopback origin
 * when `baseURL` is unset or also loopback.
 */
export function isOriginInPassiveScope(
  origin: string,
  options: ResolvedSecurityAuditOptions,
  baseURL?: string,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  if (options.allowedOrigins.includes(parsed.origin)) {
    return true;
  }
  if (baseURL) {
    try {
      const baseOrigin = new URL(baseURL).origin;
      if (parsed.origin === baseOrigin) {
        return true;
      }
      if (isLoopbackHostname(new URL(baseURL).hostname) && isLoopbackHostname(parsed.hostname)) {
        return true;
      }
      return false;
    } catch {
      return isLoopbackHostname(parsed.hostname);
    }
  }
  return isLoopbackHostname(parsed.hostname);
}

export interface SafetyGuardConfig {
  options: ResolvedSecurityAuditOptions;
  concurrency?: number;
  maxRequestsPerEndpoint?: number;
  requestTimeoutMs?: number;
  dnsLookup?: DnsLookupFn;
}

/**
 * Enforces target origin, DNS loopback, redirect refusal, HTTP method policy,
 * destructive route exclusions, concurrency, rate caps, and timeouts for active checks.
 */
export class SafetyGuard {
  private readonly options: ResolvedSecurityAuditOptions;
  private readonly concurrency: number;
  private readonly maxRequestsPerEndpoint: number;
  readonly requestTimeoutMs: number;
  private readonly dnsLookup: DnsLookupFn;
  private readonly isExcluded: (target: string) => boolean;
  private readonly isMutationAllowed: (target: string) => boolean;
  private readonly endpointCounts = new Map<string, number>();
  private activeCount = 0;
  private readonly waitQueue: Array<() => void> = [];

  constructor(config: SafetyGuardConfig) {
    this.options = config.options;
    this.concurrency = config.concurrency ?? 4;
    this.maxRequestsPerEndpoint = config.maxRequestsPerEndpoint ?? 20;
    this.requestTimeoutMs = config.requestTimeoutMs ?? 5000;
    this.dnsLookup = config.dnsLookup ?? defaultDnsLookup;
    this.isExcluded = compileMatcher(config.options.excludeRoutes);
    this.isMutationAllowed = compileMatcher(config.options.mutationRoutes);
  }

  /**
   * Validates that `targetUrl` and `method` satisfy all safety policies before sending traffic.
   */
  async assertRequestAllowed(method: string, targetUrl: string): Promise<URL> {
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      throw new SafetyGuardError('invalid-url', targetUrl);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new SafetyGuardError('unsupported-protocol', parsed.protocol);
    }

    const upperMethod = method.toUpperCase();
    if (!SAFE_DEFAULT_METHODS.has(upperMethod)) {
      if (!this.isMutationAllowed(parsed.pathname) && !this.isMutationAllowed(parsed.href)) {
        throw new SafetyGuardError(
          'mutating-method',
          `${upperMethod} ${parsed.pathname} requires matching mutationRoutes allowlist.`,
        );
      }
    }

    if (this.isExcluded(parsed.pathname) || this.isExcluded(parsed.href)) {
      throw new SafetyGuardError('excluded-route', parsed.pathname);
    }

    if (BUILTIN_DESTRUCTIVE_PATH_PATTERNS.some((re) => re.test(parsed.pathname))) {
      throw new SafetyGuardError('destructive-route', parsed.pathname);
    }

    const isExplicitRemote =
      this.options.allowRemote && this.options.allowedOrigins.includes(parsed.origin);

    if (!isExplicitRemote) {
      if (!isLoopbackHostname(parsed.hostname)) {
        throw new SafetyGuardError(
          'non-loopback-origin',
          `${parsed.origin} is not loopback and not in allowedOrigins.`,
        );
      }
      await this.assertResolvesToLoopback(parsed.hostname);
    }

    const endpointKey = `${upperMethod} ${parsed.origin}${parsed.pathname}`;
    const count = this.endpointCounts.get(endpointKey) ?? 0;
    if (count >= this.maxRequestsPerEndpoint) {
      throw new SafetyGuardError(
        'rate-cap',
        `Endpoint ${endpointKey} exceeded max ${this.maxRequestsPerEndpoint} active requests.`,
      );
    }
    this.endpointCounts.set(endpointKey, count + 1);

    return parsed;
  }

  /**
   * Validates a redirect `Location` header against the same origin, DNS, and path gates
   * without automatically following redirects (`maxRedirects: 0`).
   */
  async assertRedirectTargetAllowed(location: string, baseUrl: string): Promise<URL> {
    let resolved: URL;
    try {
      resolved = new URL(location, baseUrl);
    } catch {
      throw new SafetyGuardError('invalid-redirect', location);
    }
    return this.assertRequestAllowed('GET', resolved.href);
  }

  /**
   * Runs an active task within the bounded concurrency pool.
   */
  async runBounded<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquireSlot();
    try {
      return await fn();
    } finally {
      this.releaseSlot();
    }
  }

  private async assertResolvesToLoopback(hostname: string): Promise<void> {
    const cleanHost = hostname.trim().replace(/^\[|\]$/g, '');
    if (net.isIP(cleanHost)) {
      if (!isLoopbackIp(cleanHost)) {
        throw new SafetyGuardError('dns-non-loopback', `${cleanHost} is not a loopback IP.`);
      }
      return;
    }

    let records: Array<{ address: string; family: number }>;
    try {
      records = await this.dnsLookup(cleanHost);
    } catch (err) {
      throw new SafetyGuardError(
        'dns-lookup-failed',
        `Failed to resolve "${cleanHost}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (records.length === 0) {
      throw new SafetyGuardError('dns-empty', `No DNS records returned for "${cleanHost}".`);
    }
    for (const rec of records) {
      if (!isLoopbackIp(rec.address)) {
        throw new SafetyGuardError(
          'dns-non-loopback',
          `Hostname "${cleanHost}" resolved to non-loopback address ${rec.address}.`,
        );
      }
    }
  }

  private acquireSlot(): Promise<void> {
    if (this.activeCount < this.concurrency) {
      this.activeCount++;
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      this.waitQueue.push(() => {
        this.activeCount++;
        resolve();
      });
    });
  }

  private releaseSlot(): void {
    this.activeCount = Math.max(0, this.activeCount - 1);
    const next = this.waitQueue.shift();
    if (next) {
      next();
    }
  }
}

function compileMatcher(patterns: readonly SerializedRoutePattern[]): (target: string) => boolean {
  return compileRouteMatchers(patterns);
}
