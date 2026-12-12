import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PlaywrightTestConfig, Project } from '@playwright/test';
import type { AuditRuntimeConfig, NormalizedTraceMode, SecurityAuditOptions } from '../types.js';
import { AUDIT_PROJECT_METADATA_KEY, AUDIT_PROJECT_NAME } from './defaults.js';
import { SecurityAuditConfigError, validateAndResolveOptions } from './schema.js';

/**
 * Minimal trace configuration keeping HAR network snapshots and console events
 * while omitting screenshots and source files (see ADR 001).
 */
export const AUDIT_TRACE_CONFIG = {
  mode: 'on',
  snapshots: true,
  screenshots: false,
  sources: false,
} as const;

const PACKAGE_NAME = 'playwright-security-kit';

function findPackageRoot(startDir: string): string {
  let current = path.resolve(startDir);
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(current, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { name?: unknown };
        if (parsed.name === PACKAGE_NAME) {
          return current;
        }
      } catch {
        // Continue walking up if package.json is unreadable.
      }
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new SecurityAuditConfigError(
    `Unable to locate ${PACKAGE_NAME} package root from "${startDir}".`,
  );
}

function getCurrentModuleDir(): string {
  return path.dirname(fileURLToPath(import.meta.url));
}

/**
 * Resolves the compiled `dist/audit` directory containing `audit.spec.js`.
 */
export function resolveAuditSpecDir(): string {
  const root = findPackageRoot(getCurrentModuleDir());
  return path.join(root, 'dist', 'audit');
}

/**
 * Resolves the compiled `AuditReporter` entrypoint path.
 */
export function resolveReporterPath(): string {
  const root = findPackageRoot(getCurrentModuleDir());
  return path.join(root, 'dist', 'reporter', 'audit-reporter.js');
}

/**
 * Returns `true` when the security audit wrapper should be skipped for interactive
 * debugging or explicit opt-out.
 */
export function shouldBypassAudit(
  options: SecurityAuditOptions | undefined,
  env: NodeJS.ProcessEnv = process.env,
  argv: readonly string[] = process.argv,
): boolean {
  if (options?.enabled === false) {
    return true;
  }
  if (env.SECURITY_AUDIT === 'false' || env.SECURITY_AUDIT === '0') {
    return true;
  }
  if (env.PWDEBUG && env.PWDEBUG !== '0' && env.PWDEBUG !== 'false') {
    return true;
  }
  return argv.some((arg) => arg === '--ui' || arg.startsWith('--ui-') || arg === '--debug');
}

/**
 * Normalizes a Playwright `use.trace` setting into its canonical retention mode string.
 */
export function normalizeTraceMode(traceOption: unknown): NormalizedTraceMode {
  if (typeof traceOption === 'string') {
    switch (traceOption) {
      case 'off':
      case 'on':
      case 'retain-on-failure':
      case 'on-first-retry':
      case 'on-all-retries':
      case 'retain-on-first-failure':
        return traceOption;
      default:
        return 'off';
    }
  }
  if (typeof traceOption === 'object' && traceOption !== null && 'mode' in traceOption) {
    return normalizeTraceMode(traceOption.mode);
  }
  return 'off';
}

function isInjectedAuditProject(project: Project): boolean {
  const meta = project.metadata;
  return Boolean(meta && meta[AUDIT_PROJECT_METADATA_KEY] === true);
}

function isAuditReporterEntry(entry: unknown): boolean {
  if (!Array.isArray(entry) || typeof entry[0] !== 'string') {
    return false;
  }
  const normalized = entry[0].replace(/\\/g, '/');
  return (
    normalized.endsWith('/reporter/audit-reporter.js') ||
    normalized.endsWith('/reporter/audit-reporter.cjs') ||
    normalized === `${PACKAGE_NAME}/reporter`
  );
}

function buildReporterConfig(
  existing: PlaywrightTestConfig['reporter'],
  runtimeConfig: AuditRuntimeConfig,
  env: NodeJS.ProcessEnv,
): PlaywrightTestConfig['reporter'] {
  const reporterTuple: [string, AuditRuntimeConfig] = [resolveReporterPath(), runtimeConfig];
  if (existing === undefined) {
    const defaultConsole = env.CI && env.CI !== '0' && env.CI !== 'false' ? 'dot' : 'list';
    return [[defaultConsole], reporterTuple];
  }
  if (typeof existing === 'string') {
    return [[existing], reporterTuple];
  }
  const filtered = existing.filter((item) => !isAuditReporterEntry(item));
  return [...filtered, reporterTuple];
}

/**
 * Creates the `security-audit` Playwright project definition for manual wiring
 * (`wiring: 'manual'`).
 *
 * @example
 * ```ts
 * export default withSecurityAudit(
 *   defineConfig({
 *     projects: [
 *       { name: 'web', teardown: 'security-audit' },
 *       securityAuditProject({ environment: 'dev' }),
 *     ],
 *   }),
 *   { wiring: 'manual', environment: 'dev' },
 * );
 * ```
 */
export function securityAuditProject(
  options?: SecurityAuditOptions,
  runtimeConfig?: AuditRuntimeConfig,
): Project {
  const resolvedOptions = runtimeConfig?.options ?? validateAndResolveOptions(options);
  const effectiveRuntime: AuditRuntimeConfig = runtimeConfig ?? {
    options: resolvedOptions,
    originalTraceModes: {},
    defaultTraceMode: 'off',
  };

  return {
    name: AUDIT_PROJECT_NAME,
    testDir: resolveAuditSpecDir(),
    testMatch: ['audit.spec.js'],
    fullyParallel: false,
    use: {
      trace: 'off',
      proxy: undefined,
    },
    metadata: {
      [AUDIT_PROJECT_METADATA_KEY]: true,
      runtimeConfig: effectiveRuntime,
    },
  };
}

/**
 * Wraps a Playwright test configuration to capture traces from functional projects,
 * wire the `security-audit` teardown project, and register the security audit reporter.
 *
 * Pure and idempotent: never mutates the input `config`, starts servers, or writes files.
 *
 * @example
 * ```ts
 * import { defineConfig } from '@playwright/test';
 * import { withSecurityAudit } from 'playwright-security-kit';
 *
 * export default withSecurityAudit(
 *   defineConfig({ use: { baseURL: 'http://localhost:8080' } }),
 *   { environment: 'dev', failOnSeverity: 'high' },
 * );
 * ```
 */
export function withSecurityAudit(
  config: PlaywrightTestConfig,
  options?: SecurityAuditOptions,
  runtimeEnv: { env?: NodeJS.ProcessEnv; argv?: readonly string[] } = {},
): PlaywrightTestConfig {
  const env = runtimeEnv.env ?? process.env;
  const argv = runtimeEnv.argv ?? process.argv;

  if (shouldBypassAudit(options, env, argv)) {
    return config;
  }

  const resolvedOptions = validateAndResolveOptions(options, env);
  const defaultTraceMode = normalizeTraceMode(config.use?.trace);
  const originalTraceModes: Record<string, NormalizedTraceMode> = {};
  const runtimeConfig: AuditRuntimeConfig = {
    options: resolvedOptions,
    originalTraceModes,
    defaultTraceMode,
  };

  const existingProjects = config.projects;
  let nextProjects: Project[];

  if (!existingProjects || existingProjects.length === 0) {
    originalTraceModes['default'] = defaultTraceMode;
    const baseUse = config.use ? { ...config.use } : {};
    if (resolvedOptions.wiring === 'auto') {
      nextProjects = [
        {
          name: 'default',
          teardown: AUDIT_PROJECT_NAME,
          use: { ...baseUse, trace: AUDIT_TRACE_CONFIG },
        },
        securityAuditProject(options, runtimeConfig),
      ];
    } else {
      nextProjects = [
        {
          name: 'default',
          use: { ...baseUse, trace: AUDIT_TRACE_CONFIG },
        },
      ];
    }
  } else {
    const userNamedCollision = existingProjects.find(
      (p) => p.name === AUDIT_PROJECT_NAME && !isInjectedAuditProject(p),
    );
    if (userNamedCollision) {
      throw new SecurityAuditConfigError(
        `A project named "${AUDIT_PROJECT_NAME}" already exists in your Playwright config. Rename it to avoid a name collision.`,
      );
    }

    const functionalInputProjects = existingProjects.filter((p) => !isInjectedAuditProject(p));
    const teardownTargets = new Set(
      functionalInputProjects
        .map((p) => p.teardown)
        .filter(
          (t): t is string => typeof t === 'string' && t.length > 0 && t !== AUDIT_PROJECT_NAME,
        ),
    );
    const dependencyTargets = new Set(functionalInputProjects.flatMap((p) => p.dependencies ?? []));

    let wiredCount = 0;
    const updatedProjects: Project[] = [];
    for (const project of existingProjects) {
      if (isInjectedAuditProject(project)) {
        continue;
      }

      const projectName = project.name ?? 'default';
      const isTeardownTarget = teardownTargets.has(projectName);
      if (isTeardownTarget) {
        updatedProjects.push({ ...project });
        continue;
      }

      originalTraceModes[projectName] = normalizeTraceMode(project.use?.trace ?? config.use?.trace);
      const nextUse = { ...(project.use ?? {}), trace: AUDIT_TRACE_CONFIG };

      if (resolvedOptions.wiring === 'manual') {
        updatedProjects.push({ ...project, use: nextUse });
        continue;
      }

      const existingTeardown = project.teardown;
      if (existingTeardown && existingTeardown !== AUDIT_PROJECT_NAME) {
        if (dependencyTargets.has(projectName)) {
          // Setup projects with their own cleanup teardown keep that cleanup teardown;
          // downstream functional projects that depend on them receive the audit teardown.
          updatedProjects.push({ ...project, use: nextUse });
          continue;
        }
        const message = `Project "${projectName}" already has teardown "${existingTeardown}". Cannot attach "${AUDIT_PROJECT_NAME}" automatically.`;
        if (resolvedOptions.onTeardownConflict === 'error') {
          throw new SecurityAuditConfigError(
            `${message} Set wiring: "manual" and wire securityAuditProject() manually, or use onTeardownConflict: "warn-skip".`,
          );
        }
        if (!env.TEST_WORKER_INDEX) {
          console.warn(
            `[playwright-security-kit] WARNING: ${message} Skipping automatic teardown wiring for "${projectName}".`,
          );
        }
        updatedProjects.push({ ...project, use: nextUse });
        continue;
      }

      wiredCount++;
      updatedProjects.push({
        ...project,
        teardown: AUDIT_PROJECT_NAME,
        use: nextUse,
      });
    }

    if (resolvedOptions.wiring === 'auto') {
      if (wiredCount > 0) {
        updatedProjects.push(securityAuditProject(options, runtimeConfig));
      }
    } else {
      const existingManualAudit = existingProjects.find((p) => isInjectedAuditProject(p));
      if (existingManualAudit) {
        updatedProjects.push(securityAuditProject(options, runtimeConfig));
      }
    }

    nextProjects = updatedProjects;
  }

  return {
    ...config,
    projects: nextProjects,
    reporter: buildReporterConfig(config.reporter, runtimeConfig, env),
  };
}
