/**
 * Active Client-Constraint Integrity Rule (`client-integrity`, opt-in)
 *
 * Detects:
 * - Server endpoints that trust client-side HTML form constraints (`disabled`, `readonly`,
 *   `hidden`, `required`, `min`, `max`, `maxlength`) without re-validating on the server (CWE-602).
 *
 * Known false-positive sources:
 * - Endpoints that accept a form submission with HTTP 200 while silently ignoring tampered
 *   `disabled`/`readonly` fields on the server.
 *
 * Deliberately does not test:
 * - Non-GET form targets not matched by `mutationRoutes` (enforced by `SafetyGuard`).
 */

import type {
  AuditExecutionContext,
  AuditFinding,
  CapturedExchange,
  FormConstraint,
  VerificationRule,
} from '../../types.js';
import { computeFindingFingerprint, extractTestLocation } from '../fingerprint.js';
import { redactEvidence } from '../redact.js';
import { SafetyGuardError } from '../safety-guard.js';

function buildBaselineParams(form: FormConstraint): Record<string, string> {
  const params: Record<string, string> = {};
  for (const field of form.fields) {
    if (field.type === 'number' || field.type === 'range') {
      const minVal = field.min !== undefined ? Number(field.min) : 1;
      params[field.name] = Number.isFinite(minVal) ? String(minVal) : '1';
    } else if (field.type === 'email') {
      params[field.name] = 'user@example.com';
    } else if (field.type === 'hidden') {
      params[field.name] = '1';
    } else {
      params[field.name] = 'valid';
    }
  }
  return params;
}

async function submitForm(
  ctx: AuditExecutionContext,
  method: string,
  targetUrl: string,
  baseHeaders: Record<string, string>,
  params: Record<string, string>,
): Promise<number | undefined> {
  if (!ctx.httpClient) return undefined;

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseHeaders)) {
    const lower = k.toLowerCase();
    if (lower === 'cookie' || lower === 'authorization') {
      headers[k] = v;
    }
  }

  try {
    if (method === 'GET' || method === 'HEAD') {
      const u = new URL(targetUrl);
      for (const [k, v] of Object.entries(params)) {
        u.searchParams.set(k, v);
      }
      const res = await ctx.httpClient.request(method, u.href, headers);
      return res.status;
    }

    headers['content-type'] = 'application/x-www-form-urlencoded';
    const body = new URLSearchParams(params).toString();
    const res = await ctx.httpClient.request(method, targetUrl, headers, body);
    return res.status;
  } catch (err) {
    if (err instanceof SafetyGuardError) {
      return undefined;
    }
    return undefined;
  }
}

export const clientIntegrityRule: VerificationRule = {
  id: 'client-integrity',
  mode: 'active',

  appliesTo(exchange: CapturedExchange): boolean {
    return Array.isArray(exchange.forms) && exchange.forms.length > 0;
  },

  async execute(exchange: CapturedExchange, ctx: AuditExecutionContext): Promise<AuditFinding[]> {
    if (!ctx.httpClient || !exchange.forms?.length) {
      return [];
    }

    const findings: AuditFinding[] = [];
    const testLoc = extractTestLocation(exchange);

    for (const form of exchange.forms) {
      let targetUrl: URL;
      try {
        targetUrl = new URL(form.action || exchange.url, exchange.url);
      } catch {
        continue;
      }

      const method = (form.method || 'POST').toUpperCase();
      const endpoint = `${targetUrl.origin}${targetUrl.pathname}`;
      const baseline = buildBaselineParams(form);

      for (const field of form.fields) {
        const probes: Array<{ constraint: string; mutated: Record<string, string> }> = [];

        if (field.disabled || field.readOnly || field.type === 'hidden') {
          probes.push({
            constraint: field.disabled ? 'disabled' : field.readOnly ? 'readonly' : 'hidden',
            mutated: { ...baseline, [field.name]: 'tampered_0' },
          });
        }

        if (field.required) {
          const omitted = Object.fromEntries(
            Object.entries(baseline).filter(([k]) => k !== field.name),
          );
          probes.push({
            constraint: 'required',
            mutated: omitted,
          });
        }

        if (field.min !== undefined && Number.isFinite(Number(field.min))) {
          probes.push({
            constraint: `min=${field.min}`,
            mutated: { ...baseline, [field.name]: String(Number(field.min) - 1) },
          });
        }

        if (field.max !== undefined && Number.isFinite(Number(field.max))) {
          probes.push({
            constraint: `max=${field.max}`,
            mutated: { ...baseline, [field.name]: String(Number(field.max) + 1) },
          });
        }

        if (field.maxLength !== undefined && field.maxLength > 0) {
          probes.push({
            constraint: `maxlength=${field.maxLength}`,
            mutated: { ...baseline, [field.name]: 'A'.repeat(field.maxLength + 10) },
          });
        }

        for (const probe of probes) {
          const status = await submitForm(
            ctx,
            method,
            targetUrl.href,
            exchange.requestHeaders,
            probe.mutated,
          );
          if (status !== undefined && status >= 200 && status < 300) {
            const ruleId = 'PSA-INTEGRITY-CLIENT-CONSTRAINT';
            findings.push({
              ruleId,
              title: `Server accepted form submission violating client constraint (${probe.constraint}) on "${field.name}"`,
              severity: 'medium',
              confidence: 'medium',
              category: 'integrity',
              endpoint,
              method,
              evidence: redactEvidence(
                `${method} ${targetUrl.pathname} returned HTTP ${status} when "${field.name}" violated "${probe.constraint}".`,
              ),
              remediation: `Enforce validation for "${field.name}" (${probe.constraint}) on the server regardless of client-side HTML attributes.`,
              cweId: 'CWE-602',
              parameter: `${field.name}:${probe.constraint}`,
              fingerprint: computeFindingFingerprint(
                ruleId,
                method,
                endpoint,
                `${field.name}:${probe.constraint}`,
              ),
              ...(testLoc !== undefined ? { test: testLoc } : {}),
            });
            break;
          }
        }
      }
    }

    return findings;
  },
};
