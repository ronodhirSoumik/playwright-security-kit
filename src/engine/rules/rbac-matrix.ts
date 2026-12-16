/**
 * Active RBAC & IDOR Matrix Rule (`rbac-matrix`)
 *
 * Detects:
 * - Vertical privilege escalation: a lower-privilege role successfully accesses an endpoint
 *   captured by a higher-privilege role (CWE-862), reported at `high` confidence.
 * - Horizontal access control gaps (IDOR): an equal-privilege peer role successfully accesses
 *   another role's resource (CWE-639), reported at `medium` confidence.
 *
 * Known false-positive sources:
 * - Shared or multi-tenant-public resources intentionally readable by multiple roles at the
 *   same privilege level (mitigated by reporting horizontal checks at `medium` confidence).
 *
 * Deliberately does not test:
 * - Endpoints marked `isPublic` or captured without credentials (`anonymous`).
 * - Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) unless matched by `mutationRoutes`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { computeAuthFingerprint } from '../../capture/normalizer.js';
import type {
  AuditExecutionContext,
  AuditFinding,
  CapturedExchange,
  RoleDefinition,
  VerificationRule,
} from '../../types.js';
import { computeFindingFingerprint, extractTestLocation } from '../fingerprint.js';
import { redactEvidence } from '../redact.js';
import { SafetyGuardError } from '../safety-guard.js';
import { computeBodySimilarity } from './auth-boundary.js';

interface StorageStateCookie {
  name?: string;
  value?: string;
  domain?: string;
}

interface StorageStateOrigin {
  origin?: string;
  localStorage?: Array<{ name?: string; value?: string }>;
}

interface StorageStateFile {
  cookies?: StorageStateCookie[];
  origins?: StorageStateOrigin[];
}

export interface LoadedRole {
  name: string;
  privilegeLevel: number;
  cookies: Array<{ name: string; value: string; domain: string }>;
  bearerToken?: string;
}

function cookieHeaderForHostname(role: LoadedRole, hostname: string): string {
  const lowerHost = hostname.toLowerCase();
  const pairs: string[] = [];
  for (const c of role.cookies) {
    const domain = c.domain.replace(/^\./, '').toLowerCase();
    if (!domain || lowerHost === domain || lowerHost.endsWith(`.${domain}`)) {
      pairs.push(`${c.name}=${c.value}`);
    }
  }
  return pairs.join('; ');
}

/**
 * Loads Playwright `storageState` JSON files for configured {@link RoleDefinition} entries.
 */
export function loadRoleCredentials(
  roles: readonly RoleDefinition[],
  baseDir: string = process.cwd(),
): LoadedRole[] {
  const loaded: LoadedRole[] = [];
  for (const role of roles) {
    const fullPath = path.isAbsolute(role.storageState)
      ? role.storageState
      : path.resolve(baseDir, role.storageState);
    if (!fs.existsSync(fullPath)) {
      continue;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8')) as StorageStateFile;
      const cookies = (parsed.cookies ?? [])
        .filter(
          (c): c is { name: string; value: string; domain: string } =>
            typeof c.name === 'string' && typeof c.value === 'string',
        )
        .map((c) => ({
          name: c.name,
          value: c.value,
          domain: typeof c.domain === 'string' ? c.domain : '',
        }));

      let bearerToken: string | undefined;
      for (const originEntry of parsed.origins ?? []) {
        for (const item of originEntry.localStorage ?? []) {
          if (
            typeof item.name === 'string' &&
            typeof item.value === 'string' &&
            /^(?:token|access_?token|auth_?token|jwt)$/i.test(item.name)
          ) {
            bearerToken = item.value;
            break;
          }
        }
        if (bearerToken) break;
      }

      loaded.push({
        name: role.name,
        privilegeLevel: role.privilegeLevel,
        cookies,
        ...(bearerToken !== undefined ? { bearerToken } : {}),
      });
    } catch {
      // Ignore unreadable storageState files.
    }
  }
  return loaded;
}

function identifySourceRole(
  exchange: CapturedExchange,
  roles: readonly LoadedRole[],
): LoadedRole | undefined {
  let hostname: string;
  try {
    hostname = new URL(exchange.url).hostname;
  } catch {
    return undefined;
  }

  const reqCookie = exchange.requestHeaders['cookie'] ?? '';
  const reqAuth = exchange.requestHeaders['authorization'] ?? '';

  for (const role of roles) {
    const roleCookieHeader = cookieHeaderForHostname(role, hostname);
    if (roleCookieHeader) {
      const roleFp = computeAuthFingerprint({ cookie: roleCookieHeader });
      if (roleFp === exchange.authFingerprint) {
        return role;
      }
      // Fallback: check if all role cookies appear in the request cookie header
      const matchedAll = role.cookies.every((c) => reqCookie.includes(`${c.name}=${c.value}`));
      if (matchedAll && role.cookies.length > 0) {
        return role;
      }
    }
    if (role.bearerToken && reqAuth.includes(role.bearerToken)) {
      return role;
    }
  }
  return undefined;
}

function buildRoleHeaders(
  baseHeaders: Record<string, string>,
  role: LoadedRole,
  hostname: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseHeaders)) {
    const lower = k.toLowerCase();
    if (lower === 'cookie' || lower === 'authorization' || lower === 'content-length') {
      continue;
    }
    out[k] = v;
  }
  const cookieHeader = cookieHeaderForHostname(role, hostname);
  if (cookieHeader) {
    out['cookie'] = cookieHeader;
  }
  if (role.bearerToken) {
    out['authorization'] = `Bearer ${role.bearerToken}`;
  }
  return out;
}

/**
 * Creates the `rbac-matrix` {@link VerificationRule} using loaded role credentials.
 */
export function createRbacMatrixRule(
  roles: readonly RoleDefinition[],
  baseDir?: string,
): VerificationRule {
  const loadedRoles = loadRoleCredentials(roles, baseDir);

  return {
    id: 'rbac-matrix',
    mode: 'active',

    appliesTo(exchange: CapturedExchange): boolean {
      if (loadedRoles.length < 2) return false;
      return exchange.authFingerprint !== 'anonymous' && !exchange.isPublic;
    },

    async execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
      if (!ctx.httpClient || loadedRoles.length < 2) {
        return [];
      }

      const sourceRole = identifySourceRole(exchange, loadedRoles);
      if (!sourceRole) {
        return [];
      }

      const hostname = new URL(exchange.url).hostname;
      const endpoint = `${exchange.origin}${exchange.canonicalPath}`;
      const testLoc = extractTestLocation(exchange);
      const findings: AuditFinding[] = [];

      // Vertical first (lower privilege accessing higher privilege), then horizontal (equal privilege)
      const verticalTargets = loadedRoles.filter(
        (r) => r.privilegeLevel < sourceRole.privilegeLevel,
      );
      const horizontalTargets = loadedRoles.filter(
        (r) => r.privilegeLevel === sourceRole.privilegeLevel && r.name !== sourceRole.name,
      );

      for (const targetRole of [...verticalTargets, ...horizontalTargets]) {
        const isVertical = targetRole.privilegeLevel < sourceRole.privilegeLevel;
        const headers = buildRoleHeaders(exchange.requestHeaders, targetRole, hostname);

        let resp;
        try {
          resp = await ctx.httpClient.request(
            exchange.method,
            exchange.url,
            headers,
            exchange.requestBody,
          );
        } catch (err) {
          if (err instanceof SafetyGuardError) {
            continue;
          }
          continue;
        }

        if (resp.status >= 200 && resp.status < 300) {
          const similarity = computeBodySimilarity(exchange.responseBodySnippet ?? '', resp.body);
          if (similarity >= 0.75) {
            const ruleId = isVertical ? 'PSA-RBAC-VERTICAL' : 'PSA-RBAC-HORIZONTAL';
            findings.push({
              ruleId,
              title: isVertical
                ? `Vertical privilege escalation: role "${targetRole.name}" accessed "${sourceRole.name}" resource`
                : `Potential horizontal IDOR: peer role "${targetRole.name}" accessed "${sourceRole.name}" resource`,
              severity: 'high',
              confidence: isVertical ? 'high' : 'medium',
              category: 'rbac',
              endpoint,
              method: exchange.method,
              evidence: redactEvidence(
                `Role "${targetRole.name}" (level ${targetRole.privilegeLevel}) replayed "${sourceRole.name}" (level ${sourceRole.privilegeLevel}) request -> HTTP ${resp.status} (similarity ${(similarity * 100).toFixed(0)}%).`,
              ),
              remediation: isVertical
                ? 'Enforce role-based authorization checks on the server for this route.'
                : 'Verify object-level ownership checks so peer users cannot access each other’s resources.',
              cweId: isVertical ? 'CWE-862' : 'CWE-639',
              parameter: targetRole.name,
              fingerprint: computeFindingFingerprint(
                ruleId,
                exchange.method,
                endpoint,
                targetRole.name,
              ),
              ...(testLoc !== undefined ? { test: testLoc } : {}),
            });
          }
        }
      }

      return findings;
    },
  };
}
