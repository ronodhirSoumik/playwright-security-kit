import picomatch from 'picomatch';
import { PACKAGE_VERSION } from '../config/defaults.js';
import type {
  ActiveBrowserChecker,
  ActiveHttpClient,
  AuditCoverage,
  AuditExecutionContext,
  AuditFinding,
  AuditReport,
  AuditSeveritySummary,
  CapturedExchange,
  ResolvedSecurityAuditOptions,
  RuleCoverageSummary,
  SerializedRoutePattern,
  SkipReason,
  SkippedEndpointRecord,
  VerificationRule,
} from '../types.js';
import { isOriginInPassiveScope } from './safety-guard.js';

export type RouteMatcher = (targetPathOrUrl: string) => boolean;

/**
 * Compiles serialized glob and regular-expression route patterns into a matcher predicate.
 */
export function compileRouteMatchers(patterns: readonly SerializedRoutePattern[]): RouteMatcher {
  if (patterns.length === 0) {
    return () => false;
  }
  const matchers = patterns.map((p): RouteMatcher => {
    if (p.kind === 'regex') {
      const re = new RegExp(p.source, p.flags);
      return (input: string) => re.test(input);
    }
    const isMatch = picomatch(p.value, { dot: true });
    return (input: string) => isMatch(input);
  });

  return (targetPathOrUrl: string) => {
    let pathname = targetPathOrUrl;
    try {
      const parsed = new URL(targetPathOrUrl);
      pathname = parsed.pathname;
    } catch {
      // Treat as a relative route path.
    }
    return matchers.some((fn) => fn(pathname) || fn(targetPathOrUrl));
  };
}

/**
 * Input parameters for executing the verification engine over captured exchanges.
 */
export interface RunAuditInput {
  exchanges: CapturedExchange[];
  rawExchangesCaptured: number;
  uniqueRoutesDiscovered: number;
  endpointsSeen: string[];
  traceArchivesProcessed: number;
  options: ResolvedSecurityAuditOptions;
  rules: readonly VerificationRule[];
  baseURL?: string;
  warnings?: string[];
  httpClient?: ActiveHttpClient;
  browserChecker?: ActiveBrowserChecker;
}

function summarizeSeverities(findings: readonly AuditFinding[]): AuditSeveritySummary {
  const summary: AuditSeveritySummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length,
  };
  for (const finding of findings) {
    summary[finding.severity]++;
  }
  return summary;
}

/**
 * Executes enabled verification rules against deduplicated exchanges and builds
 * a deterministic {@link AuditReport} including coverage data.
 */
export async function runAudit(input: RunAuditInput): Promise<AuditReport> {
  const startedAt = new Date();
  const isExcluded = compileRouteMatchers(input.options.excludeRoutes);
  const ctx: AuditExecutionContext = {
    options: input.options,
    ...(input.baseURL !== undefined ? { baseURL: input.baseURL } : {}),
    ...(input.httpClient !== undefined ? { httpClient: input.httpClient } : {}),
    ...(input.browserChecker !== undefined ? { browserChecker: input.browserChecker } : {}),
  };

  const isMutationAllowed = compileRouteMatchers(input.options.mutationRoutes);
  const skippedEndpoints: SkippedEndpointRecord[] = [];
  const seenSkipped = new Set<string>();
  const addSkipped = (method: string, endpoint: string, reason: SkipReason) => {
    const key = `${method}|${endpoint}|${reason}`;
    if (!seenSkipped.has(key)) {
      seenSkipped.add(key);
      skippedEndpoints.push({ method, endpoint, reason });
    }
  };

  const eligibleExchanges: CapturedExchange[] = [];

  for (const exchange of input.exchanges) {
    const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
    if (isExcluded(exchange.url) || isExcluded(exchange.canonicalPath)) {
      addSkipped(exchange.method, endpoint, 'excluded');
      continue;
    }
    if (!isOriginInPassiveScope(exchange.origin, input.options, input.baseURL)) {
      addSkipped(exchange.method, endpoint, 'third-party');
      continue;
    }
    if (
      exchange.method !== 'GET' &&
      exchange.method !== 'HEAD' &&
      !isMutationAllowed(exchange.canonicalPath) &&
      !isMutationAllowed(exchange.url)
    ) {
      addSkipped(exchange.method, endpoint, 'mutating');
    }
    if (exchange.isPublic && input.options.rules.authBoundary) {
      addSkipped(exchange.method, endpoint, 'public');
    }
    eligibleExchanges.push(exchange);
  }

  const findings: AuditFinding[] = [];
  const rulesExecuted: RuleCoverageSummary[] = [];

  for (const rule of input.rules) {
    let verifiedCount = 0;
    let skippedCount = 0;

    for (const exchange of eligibleExchanges) {
      if (!rule.appliesTo(exchange)) {
        skippedCount++;
        continue;
      }
      verifiedCount++;
      const ruleFindings = await rule.execute(exchange, ctx);
      for (const f of ruleFindings) {
        if (f.ruleId === 'PSA-AUTH-INCONCLUSIVE') {
          addSkipped(f.method, f.endpoint, 'inconclusive');
        }
      }
      findings.push(...ruleFindings);
    }

    rulesExecuted.push({
      ruleId: rule.id,
      verifiedCount,
      skippedCount,
    });
  }

  const finishedAt = new Date();
  const coverage: AuditCoverage = {
    traceArchivesProcessed: input.traceArchivesProcessed,
    rawExchangesCaptured: input.rawExchangesCaptured,
    uniqueRoutesDiscovered: input.uniqueRoutesDiscovered,
    endpointsSeen: input.endpointsSeen,
    rulesExecuted,
    skippedEndpoints,
  };

  return {
    schemaVersion: '1.0.0',
    tool: {
      name: 'playwright-security-kit',
      version: PACKAGE_VERSION,
    },
    generatedAt: finishedAt.toISOString(),
    environment: input.options.environment,
    summary: summarizeSeverities(findings),
    findings,
    coverage,
    timing: {
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: Math.max(0, finishedAt.getTime() - startedAt.getTime()),
    },
    warnings: input.warnings ? [...input.warnings] : [],
  };
}
