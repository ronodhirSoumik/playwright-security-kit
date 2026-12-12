import type {
  ResolvedSecurityAuditOptions,
  RoleDefinition,
  SecurityAuditOptions,
  SerializedRoutePattern,
} from '../types.js';
import {
  CONFIDENCE_ORDER,
  DEFAULT_RULES,
  SEVERITY_ORDER,
  VALID_CONFLICT_POLICIES,
  VALID_ENVIRONMENTS,
  VALID_FORMATS,
  VALID_WIRING_MODES,
  getDefaultOptions,
} from './defaults.js';

/**
 * Error thrown when {@link withSecurityAudit} or {@link securityAuditProject} receives invalid options
 * or encounters an unsupported Playwright project configuration.
 */
export class SecurityAuditConfigError extends Error {
  constructor(message: string) {
    super(`[playwright-security-kit] Configuration error: ${message}`);
    this.name = 'SecurityAuditConfigError';
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertOneOf<T extends string>(
  value: unknown,
  allowed: readonly T[],
  optionName: string,
): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) {
    throw new SecurityAuditConfigError(
      `Invalid "${optionName}" value ${JSON.stringify(value)}. Expected one of: ${allowed.join(', ')}.`,
    );
  }
  return value as T;
}

function serializeRoutePatterns(patterns: unknown, optionName: string): SerializedRoutePattern[] {
  if (!Array.isArray(patterns)) {
    throw new SecurityAuditConfigError(`"${optionName}" must be an array of strings or RegExps.`);
  }
  return patterns.map((entry, idx) => {
    if (typeof entry === 'string') {
      if (entry.trim().length === 0) {
        throw new SecurityAuditConfigError(`"${optionName}[${idx}]" cannot be an empty string.`);
      }
      return { kind: 'glob', value: entry };
    }
    if (entry instanceof RegExp) {
      return { kind: 'regex', source: entry.source, flags: entry.flags };
    }
    throw new SecurityAuditConfigError(
      `"${optionName}[${idx}]" must be a non-empty string or RegExp.`,
    );
  });
}

function validateAllowedOrigins(origins: unknown): string[] {
  if (!Array.isArray(origins)) {
    throw new SecurityAuditConfigError('"allowedOrigins" must be an array of origin strings.');
  }
  const originList: unknown[] = origins;
  const normalized: string[] = [];
  for (let i = 0; i < originList.length; i++) {
    const raw = originList[i];
    if (typeof raw !== 'string' || raw.trim().length === 0) {
      throw new SecurityAuditConfigError(`"allowedOrigins[${i}]" must be a non-empty origin URL.`);
    }
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      throw new SecurityAuditConfigError(
        `"allowedOrigins[${i}]" (${JSON.stringify(raw)}) is not a valid URL.`,
      );
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new SecurityAuditConfigError(
        `"allowedOrigins[${i}]" must use http: or https: protocol.`,
      );
    }
    normalized.push(parsed.origin);
  }
  return normalized;
}

function validateRoles(roles: unknown): RoleDefinition[] {
  if (!Array.isArray(roles)) {
    throw new SecurityAuditConfigError('"roles" must be an array of RoleDefinition objects.');
  }
  return roles.map((role, idx) => {
    if (!isPlainRecord(role)) {
      throw new SecurityAuditConfigError(`"roles[${idx}]" must be an object.`);
    }
    if (typeof role.name !== 'string' || role.name.trim().length === 0) {
      throw new SecurityAuditConfigError(`"roles[${idx}].name" must be a non-empty string.`);
    }
    if (typeof role.storageState !== 'string' || role.storageState.trim().length === 0) {
      throw new SecurityAuditConfigError(
        `"roles[${idx}].storageState" must be a non-empty file path.`,
      );
    }
    if (typeof role.privilegeLevel !== 'number' || !Number.isFinite(role.privilegeLevel)) {
      throw new SecurityAuditConfigError(`"roles[${idx}].privilegeLevel" must be a finite number.`);
    }
    return {
      name: role.name.trim(),
      storageState: role.storageState,
      privilegeLevel: role.privilegeLevel,
    };
  });
}

/**
 * Validates and resolves user-supplied {@link SecurityAuditOptions} against defaults.
 */
export function validateAndResolveOptions(
  rawOptions: SecurityAuditOptions = {},
  env: NodeJS.ProcessEnv = process.env,
): ResolvedSecurityAuditOptions {
  if (!isPlainRecord(rawOptions)) {
    throw new SecurityAuditConfigError('Options must be a plain object.');
  }

  const defaults = getDefaultOptions(env);
  const raw: Record<string, unknown> = rawOptions;

  let enabled = defaults.enabled;
  if (raw.enabled !== undefined) {
    if (typeof raw.enabled !== 'boolean') {
      throw new SecurityAuditConfigError('"enabled" must be a boolean.');
    }
    enabled = raw.enabled;
  }

  let outputDir = defaults.outputDir;
  if (raw.outputDir !== undefined) {
    if (typeof raw.outputDir !== 'string' || raw.outputDir.trim().length === 0) {
      throw new SecurityAuditConfigError('"outputDir" must be a non-empty string.');
    }
    outputDir = raw.outputDir.trim();
  }

  let formats = defaults.formats;
  if (raw.formats !== undefined) {
    if (!Array.isArray(raw.formats) || raw.formats.length === 0) {
      throw new SecurityAuditConfigError(
        `"formats" must be a non-empty array containing any of: ${VALID_FORMATS.join(', ')}.`,
      );
    }
    const deduped = new Set(
      raw.formats.map((f, idx) => assertOneOf(f, VALID_FORMATS, `formats[${idx}]`)),
    );
    formats = [...deduped];
  }

  const environment =
    raw.environment !== undefined
      ? assertOneOf(raw.environment, VALID_ENVIRONMENTS, 'environment')
      : defaults.environment;

  let expectedAtEdge = defaults.expectedAtEdge;
  if (raw.expectedAtEdge !== undefined) {
    if (!Array.isArray(raw.expectedAtEdge)) {
      throw new SecurityAuditConfigError('"expectedAtEdge" must be an array of header names.');
    }
    expectedAtEdge = raw.expectedAtEdge.map((h, idx) => {
      if (typeof h !== 'string' || h.trim().length === 0) {
        throw new SecurityAuditConfigError(
          `"expectedAtEdge[${idx}]" must be a non-empty header name.`,
        );
      }
      return h.trim().toLowerCase();
    });
  }

  const failOnSeverity =
    raw.failOnSeverity !== undefined
      ? assertOneOf(raw.failOnSeverity, [...SEVERITY_ORDER, 'none'] as const, 'failOnSeverity')
      : defaults.failOnSeverity;

  const minConfidence =
    raw.minConfidence !== undefined
      ? assertOneOf(raw.minConfidence, CONFIDENCE_ORDER, 'minConfidence')
      : defaults.minConfidence;

  let requireAuditRun = defaults.requireAuditRun;
  if (raw.requireAuditRun !== undefined) {
    if (typeof raw.requireAuditRun !== 'boolean') {
      throw new SecurityAuditConfigError('"requireAuditRun" must be a boolean.');
    }
    requireAuditRun = raw.requireAuditRun;
  }

  const wiring =
    raw.wiring !== undefined
      ? assertOneOf(raw.wiring, VALID_WIRING_MODES, 'wiring')
      : defaults.wiring;

  const onTeardownConflict =
    raw.onTeardownConflict !== undefined
      ? assertOneOf(raw.onTeardownConflict, VALID_CONFLICT_POLICIES, 'onTeardownConflict')
      : defaults.onTeardownConflict;

  let allowRemote = defaults.allowRemote;
  if (raw.allowRemote !== undefined) {
    if (typeof raw.allowRemote !== 'boolean') {
      throw new SecurityAuditConfigError('"allowRemote" must be a boolean.');
    }
    allowRemote = raw.allowRemote;
  }

  const allowedOrigins =
    raw.allowedOrigins !== undefined
      ? validateAllowedOrigins(raw.allowedOrigins)
      : defaults.allowedOrigins;

  if (allowRemote && allowedOrigins.length === 0) {
    throw new SecurityAuditConfigError(
      '"allowedOrigins" must include at least one origin when "allowRemote" is true.',
    );
  }

  const excludeRoutes =
    raw.excludeRoutes !== undefined
      ? serializeRoutePatterns(raw.excludeRoutes, 'excludeRoutes')
      : defaults.excludeRoutes;

  const mutationRoutes =
    raw.mutationRoutes !== undefined
      ? serializeRoutePatterns(raw.mutationRoutes, 'mutationRoutes')
      : defaults.mutationRoutes;

  const roles = raw.roles !== undefined ? validateRoles(raw.roles) : defaults.roles;

  let timeoutMs = defaults.timeoutMs;
  if (raw.timeoutMs !== undefined) {
    if (
      typeof raw.timeoutMs !== 'number' ||
      !Number.isFinite(raw.timeoutMs) ||
      raw.timeoutMs <= 0
    ) {
      throw new SecurityAuditConfigError('"timeoutMs" must be a positive finite number.');
    }
    timeoutMs = Math.floor(raw.timeoutMs);
  }

  const rules = { ...DEFAULT_RULES };
  if (roles.length > 0) {
    rules.rbacMatrix = true;
  }
  if (raw.rules !== undefined) {
    if (!isPlainRecord(raw.rules)) {
      throw new SecurityAuditConfigError('"rules" must be a plain object.');
    }
    for (const key of Object.keys(DEFAULT_RULES) as Array<keyof typeof DEFAULT_RULES>) {
      const val = raw.rules[key];
      if (val !== undefined) {
        if (typeof val !== 'boolean') {
          throw new SecurityAuditConfigError(`"rules.${key}" must be a boolean.`);
        }
        rules[key] = val;
      }
    }
  }

  return {
    enabled,
    outputDir,
    formats,
    environment,
    expectedAtEdge,
    failOnSeverity,
    minConfidence,
    requireAuditRun,
    wiring,
    onTeardownConflict,
    allowRemote,
    allowedOrigins,
    excludeRoutes,
    mutationRoutes,
    roles,
    timeoutMs,
    rules,
  };
}
