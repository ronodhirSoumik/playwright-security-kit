import type { CapturedExchange } from '../types.js';

/**
 * Context passed to {@link CaptureSource.collect}.
 */
export interface CaptureCollectContext {
  /** Playwright project `outputDir` directories to scan for capture artifacts. */
  outputDirs: string[];
  /** Maximum request/response body bytes retained per exchange. */
  maxBodyBytes?: number;
}

/**
 * Abstraction over capture backends (Playwright trace archives by default).
 */
export interface CaptureSource {
  /** Stable identifier for this capture source (e.g. `'playwright-trace'`). */
  readonly id: string;
  /** Streams captured HTTP exchanges from the provided output directories. */
  collect(ctx: CaptureCollectContext): AsyncIterable<CapturedExchange>;
}
