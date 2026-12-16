/**
 * Severity levels reported for audit findings.
 */
export type AuditSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * Confidence levels indicating how certain a finding is.
 */
export type Confidence = 'high' | 'medium' | 'low';

/**
 * Target environment profile controlling local-server severity tuning.
 */
export type AuditEnvironment = 'dev' | 'prod-like';

/**
 * Supported report output formats.
 */
export type ReportFormat = 'html' | 'json' | 'sarif';

/**
 * Strategy used to attach the `security-audit` teardown project.
 */
export type WiringMode = 'auto' | 'manual';

/**
 * Behavior when a leaf functional project already defines its own `teardown`.
 */
export type TeardownConflictPolicy = 'warn-skip' | 'error';

/**
 * Role entry mapping a Playwright `storageState` file to a privilege tier.
 *
 * @example
 * ```ts
 * const role: RoleDefinition = {
 *   name: 'viewer',
 *   storageState: 'auth/viewer.json',
 *   privilegeLevel: 1,
 * };
 * ```
 */
export interface RoleDefinition {
  /** Human-readable role identifier. */
  name: string;
  /** Path to a Playwright `storageState` JSON file for this role. */
  storageState: string;
  /** Numeric privilege level; higher numbers represent higher privilege. */
  privilegeLevel: number;
}

/**
 * Per-rule enablement flags.
 */
export interface RulesOptions {
  /** Enable passive response header checks. Default: `true`. */
  passiveHeaders?: boolean;
  /** Enable passive `Set-Cookie` attribute checks. Default: `true`. */
  passiveCookies?: boolean;
  /** Enable passive response body and console leakage checks. Default: `true`. */
  passiveLeakage?: boolean;
  /** Enable unauthenticated boundary replay checks on GET/HEAD endpoints. Default: `true`. */
  authBoundary?: boolean;
  /** Enable browser-based reflected-output encoding checks. Default: `true`. */
  inputEncoding?: boolean;
  /** Enable RBAC/IDOR matrix checks. Default: `true` when `roles` is non-empty. */
  rbacMatrix?: boolean;
  /** Enable opt-in DOM constraint vs server validation checks. Default: `false`. */
  clientIntegrity?: boolean;
}

/**
 * User-facing configuration options for {@link withSecurityAudit}.
 *
 * @example
 * ```ts
 * withSecurityAudit(config, {
 *   environment: 'dev',
 *   failOnSeverity: 'high',
 *   formats: ['html', 'json', 'sarif'],
 * });
 * ```
 */
export interface SecurityAuditOptions {
  /**
   * Enable or disable the security audit wrapper.
   * Automatically disabled when `SECURITY_AUDIT=false` or under `--ui` / `--debug` / `PWDEBUG`.
   * Default: `true`.
   *
   * @example `enabled: process.env.CI === 'true'`
   */
  enabled?: boolean;

  /**
   * Directory where audit reports (`report.json`, `report.sarif`, `index.html`) are written.
   * Default: `'playwright-security-report'`.
   *
   * @example `outputDir: 'artifacts/security'`
   */
  outputDir?: string;

  /**
   * Report formats to generate.
   * Default: `['html', 'json']`.
   *
   * @example `formats: ['json', 'sarif']`
   */
  formats?: ReportFormat[];

  /**
   * Environment profile (`'dev'` downgrades HSTS/local-only findings to `'info'`;
   * `'prod-like'` keeps full severity).
   * Default: `'dev'`.
   *
   * @example `environment: 'prod-like'`
   */
  environment?: AuditEnvironment;

  /**
   * Header names expected to be injected by an upstream CDN or reverse proxy.
   * Default: `[]`.
   *
   * @example `expectedAtEdge: ['Strict-Transport-Security', 'Content-Security-Policy']`
   */
  expectedAtEdge?: string[];

  /**
   * Minimum severity that causes the audit run to exit non-zero (`'none'` never fails the run).
   * Default: `'high'`.
   *
   * @example `failOnSeverity: 'none'`
   */
  failOnSeverity?: AuditSeverity | 'none';

  /**
   * Minimum confidence required for a finding to trigger gating failure.
   * Default: `'medium'`.
   *
   * @example `minConfidence: 'high'`
   */
  minConfidence?: Confidence;

  /**
   * Fail the run if the `security-audit` teardown project never executed.
   * Default: `true` when `CI` is set, otherwise `false`.
   *
   * @example `requireAuditRun: true`
   */
  requireAuditRun?: boolean;

  /**
   * How `security-audit` is wired into the Playwright project graph.
   * Default: `'auto'`.
   *
   * @example `wiring: 'manual'`
   */
  wiring?: WiringMode;

  /**
   * Policy when a leaf functional project already specifies its own `teardown`.
   * Default: `'warn-skip'`.
   *
   * @example `onTeardownConflict: 'error'`
   */
  onTeardownConflict?: TeardownConflictPolicy;

  /**
   * Allow active verification requests to non-loopback origins listed in `allowedOrigins`.
   * Default: `false`.
   *
   * @example `allowRemote: true`
   */
  allowRemote?: boolean;

  /**
   * Explicit origin allowlist required when `allowRemote` is `true` (for example `http://app:8080`).
   * Default: `[]`.
   *
   * @example `allowedOrigins: ['http://app:8080']`
   */
  allowedOrigins?: string[];

  /**
   * Route globs or regular expressions excluded from active and passive checks.
   * Default: `[]`.
   *
   * @example `excludeRoutes: ['/healthz', /^\/internal\//]`
   */
  excludeRoutes?: Array<string | RegExp>;

  /**
   * Route globs or regular expressions explicitly opted in for mutating (non-GET/HEAD) replay.
   * Default: `[]`.
   *
   * @example `mutationRoutes: ['/api/cart/items']`
   */
  mutationRoutes?: Array<string | RegExp>;

  /**
   * Role definitions for RBAC/IDOR checks.
   * Default: `[]`.
   *
   * @example `roles: [{ name: 'user', storageState: 'auth/user.json', privilegeLevel: 1 }]`
   */
  roles?: RoleDefinition[];

  /**
   * Timeout in milliseconds applied to the `security-audit` teardown test.
   * Default: `120000`.
   *
   * @example `timeoutMs: 180000`
   */
  timeoutMs?: number;

  /**
   * Per-rule enablement overrides.
   * Default: passive + read-only active rules enabled; `clientIntegrity` disabled.
   *
   * @example `rules: { clientIntegrity: true }`
   */
  rules?: RulesOptions;
}

/**
 * JSON-safe representation of a user-supplied glob string or `RegExp`.
 */
export type SerializedRoutePattern =
  { kind: 'glob'; value: string } | { kind: 'regex'; source: string; flags: string };

/**
 * Normalized, validated security audit options with all defaults resolved.
 */
export interface ResolvedSecurityAuditOptions {
  enabled: boolean;
  outputDir: string;
  formats: ReportFormat[];
  environment: AuditEnvironment;
  expectedAtEdge: string[];
  failOnSeverity: AuditSeverity | 'none';
  minConfidence: Confidence;
  requireAuditRun: boolean;
  wiring: WiringMode;
  onTeardownConflict: TeardownConflictPolicy;
  allowRemote: boolean;
  allowedOrigins: string[];
  excludeRoutes: SerializedRoutePattern[];
  mutationRoutes: SerializedRoutePattern[];
  roles: RoleDefinition[];
  timeoutMs: number;
  rules: Required<RulesOptions>;
}

/**
 * Normalized trace retention mode captured from a user's Playwright project config.
 */
export type NormalizedTraceMode =
  | 'off'
  | 'on'
  | 'retain-on-failure'
  | 'on-first-retry'
  | 'on-all-retries'
  | 'retain-on-first-failure';

/**
 * Serializable runtime configuration passed between `withSecurityAudit`,
 * the `security-audit` spec, and `AuditReporter`.
 */
export interface AuditRuntimeConfig {
  options: ResolvedSecurityAuditOptions;
  /** Original user trace retention mode per functional project name. */
  originalTraceModes: Record<string, NormalizedTraceMode>;
  /** Fallback trace mode from top-level `config.use?.trace`. */
  defaultTraceMode: NormalizedTraceMode;
  /** Path to the user's Playwright config file when known. */
  configFile?: string;
}

/**
 * Browser console message captured from a Playwright trace.
 */
export interface ConsoleMessageRecord {
  level: string;
  text: string;
}

/**
 * HTML form and input constraint metadata extracted for client-integrity verification.
 */
export interface FormConstraint {
  action: string;
  method: string;
  fields: Array<{
    name: string;
    type: string;
    required: boolean;
    disabled: boolean;
    readOnly: boolean;
    min?: string;
    max?: string;
    maxLength?: number;
  }>;
}

/**
 * Originating Playwright test attribution for a captured exchange.
 */
export interface TestAttribution {
  title: string;
  file: string;
  line: number;
  tracePath: string;
}

/**
 * Normalized HTTP exchange extracted from a capture source.
 */
export interface CapturedExchange {
  id: string;
  method: string;
  url: string;
  origin: string;
  canonicalPath: string;
  queryParams: string[];
  requestHeaders: Record<string, string>;
  requestBody?: string;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBodySnippet?: string;
  authFingerprint: string;
  isPublic: boolean;
  test?: TestAttribution;
  console?: ConsoleMessageRecord[];
  forms?: FormConstraint[];
}

/**
 * Security finding emitted by a {@link VerificationRule}.
 */
export interface AuditFinding {
  ruleId: string;
  title: string;
  severity: AuditSeverity;
  confidence: Confidence;
  category: 'headers' | 'cookies' | 'leakage' | 'auth' | 'rbac' | 'encoding' | 'integrity';
  endpoint: string;
  method: string;
  evidence: string;
  remediation: string;
  cweId?: string;
  parameter?: string;
  fingerprint?: string;
  test?: { file: string; line: number };
}

/**
 * HTTP response returned by {@link ActiveHttpClient}.
 */
export interface ActiveHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/**
 * Guarded HTTP client for active read-only verification rules.
 */
export interface ActiveHttpClient {
  request(
    method: string,
    url: string,
    headers?: Record<string, string>,
    body?: string,
  ): Promise<ActiveHttpResponse>;
}

/**
 * Result of navigating a headless browser page with a canary payload.
 */
export interface BrowserCanaryResult {
  rawHtmlUnencoded: boolean;
  domElementInjected: boolean;
  domTextContainsToken: boolean;
  statusCode: number;
}

/**
 * Guarded headless browser helper for active encoding checks.
 */
export interface ActiveBrowserChecker {
  checkCanaryReflection(
    url: string,
    canaryToken: string,
    canaryPayload: string,
  ): Promise<BrowserCanaryResult>;
}

/**
 * Execution context passed to verification rules.
 */
export interface AuditExecutionContext {
  options: ResolvedSecurityAuditOptions;
  baseURL?: string;
  httpClient?: ActiveHttpClient;
  browserChecker?: ActiveBrowserChecker;
}

/**
 * Contract implemented by every passive and active verification rule.
 */
export interface VerificationRule {
  id: string;
  mode: 'passive' | 'active';
  appliesTo(exchange: CapturedExchange): boolean;
  execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]>;
}

/**
 * Reason an endpoint or exchange was skipped during audit verification.
 */
export type SkipReason = 'mutating' | 'excluded' | 'third-party' | 'public' | 'inconclusive';

/**
 * Record of an endpoint skipped during verification, included in report coverage.
 */
export interface SkippedEndpointRecord {
  method: string;
  endpoint: string;
  reason: SkipReason;
}

/**
 * Per-rule endpoint verification counts.
 */
export interface RuleCoverageSummary {
  ruleId: string;
  verifiedCount: number;
  skippedCount: number;
}

/**
 * Coverage metadata describing what the audit observed, verified, and skipped.
 */
export interface AuditCoverage {
  traceArchivesProcessed: number;
  rawExchangesCaptured: number;
  uniqueRoutesDiscovered: number;
  endpointsSeen: string[];
  rulesExecuted: RuleCoverageSummary[];
  skippedEndpoints: SkippedEndpointRecord[];
}

/**
 * Severity counts summary in a generated audit report.
 */
export interface AuditSeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

/**
 * Complete audit report produced by the teardown runner and formatted by the reporter.
 */
export interface AuditReport {
  schemaVersion: '1.0.0';
  tool: {
    name: 'playwright-security-kit';
    version: string;
  };
  generatedAt: string;
  environment: AuditEnvironment;
  summary: AuditSeveritySummary;
  findings: AuditFinding[];
  coverage: AuditCoverage;
  timing: {
    startedAt: string;
    finishedAt: string;
    durationMs: number;
  };
  warnings: string[];
}
