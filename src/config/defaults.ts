import type {
  AuditEnvironment,
  AuditSeverity,
  Confidence,
  ReportFormat,
  ResolvedSecurityAuditOptions,
  RulesOptions,
  TeardownConflictPolicy,
  WiringMode,
} from '../types.js';

/** Canonical name of the injected Playwright teardown project. */
export const AUDIT_PROJECT_NAME = 'security-audit';

/** Attachment name used by `audit.spec.ts` to hand the report to `AuditReporter`. */
export const AUDIT_REPORT_ATTACHMENT_NAME = 'playwright-security-kit-report';

/** Metadata marker identifying projects created by `playwright-security-kit`. */
export const AUDIT_PROJECT_METADATA_KEY = '__playwrightSecurityKitAudit';

/** Maximum response/request body bytes retained from trace resources (256 KB). */
export const DEFAULT_MAX_BODY_BYTES = 256 * 1024;

/** Trace format versions verified in Phase 0 across Playwright 1.60, 1.63, and 1.66. */
export const SUPPORTED_TRACE_VERSIONS: ReadonlySet<number> = new Set([8, 9, 10]);

/** Package version embedded in reports. */
export const PACKAGE_VERSION = '0.1.0';

/** Valid audit severity values in descending order of impact. */
export const SEVERITY_ORDER: readonly AuditSeverity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

/** Valid confidence levels in descending order. */
export const CONFIDENCE_ORDER: readonly Confidence[] = ['high', 'medium', 'low'];

export const VALID_ENVIRONMENTS: readonly AuditEnvironment[] = ['dev', 'prod-like'];
export const VALID_FORMATS: readonly ReportFormat[] = ['html', 'json', 'sarif'];
export const VALID_WIRING_MODES: readonly WiringMode[] = ['auto', 'manual'];
export const VALID_CONFLICT_POLICIES: readonly TeardownConflictPolicy[] = ['warn-skip', 'error'];

export const DEFAULT_RULES: Required<RulesOptions> = {
  passiveHeaders: true,
  passiveCookies: true,
  passiveLeakage: true,
  authBoundary: true,
  inputEncoding: true,
  rbacMatrix: false,
  clientIntegrity: false,
};

/**
 * Returns default resolved options given optional environment variables.
 */
export function getDefaultOptions(
  env: NodeJS.ProcessEnv = process.env,
): ResolvedSecurityAuditOptions {
  const isCi = Boolean(env.CI && env.CI !== '0' && env.CI !== 'false');
  return {
    enabled: true,
    outputDir: 'playwright-security-report',
    formats: ['html', 'json'],
    environment: 'dev',
    expectedAtEdge: [],
    failOnSeverity: 'high',
    minConfidence: 'medium',
    requireAuditRun: isCi,
    wiring: 'auto',
    onTeardownConflict: 'warn-skip',
    allowRemote: false,
    allowedOrigins: [],
    excludeRoutes: [],
    mutationRoutes: [],
    roles: [],
    timeoutMs: 120_000,
    rules: { ...DEFAULT_RULES },
  };
}
