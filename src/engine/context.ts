import type { APIRequestContext, BrowserContext } from '@playwright/test';
import { normalizeHeaders } from '../capture/normalizer.js';
import type {
  ActiveBrowserChecker,
  ActiveHttpClient,
  ActiveHttpResponse,
  BrowserCanaryResult,
} from '../types.js';
import type { SafetyGuard } from './safety-guard.js';

/**
 * Creates a {@link SafetyGuard}-enforced {@link ActiveHttpClient} backed by Playwright's
 * `APIRequestContext` with `maxRedirects: 0` so redirects are never followed automatically.
 */
export function createPlaywrightHttpClient(
  requestContext: APIRequestContext,
  guard: SafetyGuard,
): ActiveHttpClient {
  return {
    async request(
      method: string,
      url: string,
      headers: Record<string, string> = {},
      reqBody?: string,
    ): Promise<ActiveHttpResponse> {
      const parsed = await guard.assertRequestAllowed(method, url);
      return guard.runBounded(async () => {
        const response = await requestContext.fetch(parsed.href, {
          method: method.toUpperCase(),
          headers,
          ...(reqBody !== undefined ? { data: reqBody } : {}),
          maxRedirects: 0,
          timeout: guard.requestTimeoutMs,
        });
        const body = await response.text();
        return {
          status: response.status(),
          headers: normalizeHeaders(response.headers()),
          body,
        };
      });
    },
  };
}

/**
 * Creates a {@link SafetyGuard}-enforced {@link ActiveBrowserChecker} that reuses
 * a single headless `BrowserContext`, blocks redirects, and blocks off-allowlist origins.
 */
export function createPlaywrightBrowserChecker(
  browserContext: BrowserContext,
  guard: SafetyGuard,
): ActiveBrowserChecker {
  return {
    async checkCanaryReflection(
      url: string,
      canaryToken: string,
      canaryPayload: string,
    ): Promise<BrowserCanaryResult> {
      const parsed = await guard.assertRequestAllowed('GET', url);
      return guard.runBounded(async () => {
        const page = await browserContext.newPage();
        let rawHtml = '';
        let statusCode = 0;

        await page.route('**/*', async (route) => {
          const req = route.request();
          if (req.redirectedFrom() !== null) {
            await route.abort('blockedbyclient');
            return;
          }
          try {
            await guard.assertRequestAllowed(req.method(), req.url());
            await route.continue();
          } catch {
            await route.abort('blockedbyclient');
          }
        });

        page.on('response', (resp) => {
          if (resp.request().resourceType() === 'document' && resp.url() === parsed.href) {
            statusCode = resp.status();
            void resp
              .text()
              .then((text) => {
                rawHtml = text;
              })
              .catch(() => {
                // Ignore body read errors on aborted/redirected documents.
              });
          }
        });

        try {
          await page.goto(parsed.href, {
            waitUntil: 'networkidle',
            timeout: guard.requestTimeoutMs,
          });
          // Allow async client-side SPA renders a short settle window (see Phase 0 S4).
          await page.waitForTimeout(80);

          const rawHtmlUnencoded = rawHtml.includes(canaryPayload);
          const domElementInjected =
            (await page.locator(`[data-pwa="${canaryToken}"]`).count()) > 0;
          const bodyText = await page
            .locator('body')
            .innerText()
            .catch(() => '');
          const domTextContainsToken = bodyText.includes(canaryToken);

          return {
            rawHtmlUnencoded,
            domElementInjected,
            domTextContainsToken,
            statusCode,
          };
        } finally {
          await page.close();
        }
      });
    },
  };
}
