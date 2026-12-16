import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import yauzl from 'yauzl';
import { DEFAULT_MAX_BODY_BYTES, SUPPORTED_TRACE_VERSIONS } from '../config/defaults.js';
import type {
  CapturedExchange,
  ConsoleMessageRecord,
  FormConstraint,
  TestAttribution,
} from '../types.js';
import { computeAuthFingerprint, normalizeHeaders, normalizeRoutePath } from './normalizer.js';
import type { CaptureCollectContext, CaptureSource } from './source.interface.js';

/**
 * Error thrown when a Playwright trace archive reports an unrecognized format version
 * or lacks the required `context-options` version header.
 */
export class UnsupportedTraceVersionError extends Error {
  readonly tracePath: string;
  readonly observedVersion: unknown;

  constructor(tracePath: string, observedVersion: unknown) {
    const supported = [...SUPPORTED_TRACE_VERSIONS].join(', ');
    super(
      `[playwright-security-kit] Unsupported Playwright trace format version ${JSON.stringify(observedVersion)} in "${tracePath}". Supported trace versions: [${supported}]. Upgrade or pin @playwright/test to a supported release.`,
    );
    this.name = 'UnsupportedTraceVersionError';
    this.tracePath = tracePath;
    this.observedVersion = observedVersion;
  }
}

interface RawHeader {
  name: string;
  value: string;
}

interface ResourceSnapshotEvent {
  type: 'resource-snapshot';
  snapshot?: {
    request?: {
      method?: string;
      url?: string;
      headers?: RawHeader[];
      postData?: {
        text?: string;
        _file?: string;
        _sha1?: string;
      };
    };
    response?: {
      status?: number;
      headers?: RawHeader[];
      content?: {
        text?: string;
        _file?: string;
        _sha1?: string;
      };
    };
  };
}

interface ParsedTraceContext {
  version: number | undefined;
  title: string | undefined;
  testFile: string | undefined;
  consoleMessages: ConsoleMessageRecord[];
  forms: FormConstraint[];
  snapshots: Array<NonNullable<ResourceSnapshotEvent['snapshot']>>;
}

function collectFormFieldsFromAst(node: unknown, fields: FormConstraint['fields']): void {
  if (!Array.isArray(node) || node.length === 0) return;
  const tag = typeof node[0] === 'string' ? node[0].toUpperCase() : '';
  const attrs =
    node.length > 1 && typeof node[1] === 'object' && node[1] !== null && !Array.isArray(node[1])
      ? (node[1] as Record<string, unknown>)
      : {};

  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
    const name = typeof attrs.name === 'string' ? attrs.name.trim() : '';
    if (name) {
      const maxLenRaw = attrs.maxlength;
      const parsedMaxLen =
        typeof maxLenRaw === 'number'
          ? maxLenRaw
          : typeof maxLenRaw === 'string'
            ? Number.parseInt(maxLenRaw, 10)
            : Number.NaN;
      fields.push({
        name,
        type: typeof attrs.type === 'string' ? attrs.type.toLowerCase() : tag.toLowerCase(),
        required: 'required' in attrs && attrs.required !== false,
        disabled: 'disabled' in attrs && attrs.disabled !== false,
        readOnly: 'readonly' in attrs && attrs.readonly !== false,
        ...(typeof attrs.min === 'string' ? { min: attrs.min } : {}),
        ...(typeof attrs.max === 'string' ? { max: attrs.max } : {}),
        ...(Number.isFinite(parsedMaxLen) && parsedMaxLen > 0 ? { maxLength: parsedMaxLen } : {}),
      });
    }
  }

  for (let i = 2; i < node.length; i++) {
    collectFormFieldsFromAst(node[i], fields);
  }
}

/**
 * Extracts `<form>` elements and input constraints from a Playwright trace `frame-snapshot` HTML AST.
 */
export function extractFormsFromSnapshotAst(
  node: unknown,
  out: FormConstraint[] = [],
): FormConstraint[] {
  if (!Array.isArray(node) || node.length === 0) return out;
  const tag = typeof node[0] === 'string' ? node[0].toUpperCase() : '';
  const attrs =
    node.length > 1 && typeof node[1] === 'object' && node[1] !== null && !Array.isArray(node[1])
      ? (node[1] as Record<string, unknown>)
      : {};

  if (tag === 'FORM') {
    const fields: FormConstraint['fields'] = [];
    for (let i = 2; i < node.length; i++) {
      collectFormFieldsFromAst(node[i], fields);
    }
    if (fields.length > 0) {
      out.push({
        action: typeof attrs.action === 'string' ? attrs.action : '',
        method: typeof attrs.method === 'string' ? attrs.method.toUpperCase() : 'GET',
        fields,
      });
    }
    return out;
  }

  for (let i = 2; i < node.length; i++) {
    extractFormsFromAst(node[i], out);
  }
  return out;
}

function extractFormsFromAst(node: unknown, out: FormConstraint[]): void {
  extractFormsFromSnapshotAst(node, out);
}

function openZip(zipPath: string): Promise<yauzl.ZipFile> {
  return new Promise((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, autoClose: false }, (err, zipfile) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(zipfile);
    });
  });
}

function readEntryLimited(
  zipfile: yauzl.ZipFile,
  entry: yauzl.Entry,
  maxBytes: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    zipfile.openReadStream(entry, (err, stream) => {
      if (err) {
        reject(err);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let done = false;

      const finish = () => {
        if (done) return;
        done = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      };

      stream.on('data', (chunk: Buffer) => {
        if (done) return;
        const remaining = maxBytes - total;
        if (remaining <= 0) {
          stream.destroy();
          finish();
          return;
        }
        if (chunk.length > remaining) {
          chunks.push(chunk.subarray(0, remaining));
          total += remaining;
          stream.destroy();
          finish();
        } else {
          chunks.push(chunk);
          total += chunk.length;
        }
      });
      stream.on('end', finish);
      stream.on('close', finish);
      stream.on('error', (streamErr) => {
        if (done) return;
        done = true;
        reject(streamErr);
      });
    });
  });
}

async function readNdjsonLines(
  zipfile: yauzl.ZipFile,
  entry: yauzl.Entry,
  onLine: (parsed: Record<string, unknown>) => void,
): Promise<void> {
  const stream = await new Promise<NodeJS.ReadableStream>((resolve, reject) => {
    zipfile.openReadStream(entry, (err, s) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(s);
    });
  });

  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of rl) {
      if (!line.trim()) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      if (typeof parsed === 'object' && parsed !== null) {
        onLine(parsed as Record<string, unknown>);
      }
    }
  } finally {
    rl.close();
  }
}

function collectZipFiles(dir: string, seen: Set<string>, out: string[]): void {
  if (!fs.existsSync(dir)) return;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const fullPath = path.resolve(dir, entry.name);
    if (entry.isDirectory()) {
      collectZipFiles(fullPath, seen, out);
    } else if (entry.isFile() && entry.name.endsWith('.zip')) {
      if (!seen.has(fullPath)) {
        seen.add(fullPath);
        out.push(fullPath);
      }
    }
  }
}

function parseLineNumberFromTitle(title: string | undefined): number {
  if (!title) return 1;
  const match = title.match(/:(\d+)\s+›/);
  if (!match?.[1]) return 1;
  const parsed = Number.parseInt(match[1], 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 1;
}

function parseFileFromTitle(title: string | undefined): string {
  if (!title) return '';
  const match = title.match(/^(.+?):\d+\s+›/);
  return match?.[1] ?? '';
}

function extractResourcePath(
  ref: { _file?: string; _sha1?: string } | undefined,
): string | undefined {
  if (!ref) return undefined;
  if (typeof ref._file === 'string' && ref._file.length > 0) {
    return ref._file;
  }
  if (typeof ref._sha1 === 'string' && ref._sha1.length > 0) {
    return `resources/${ref._sha1}`;
  }
  return undefined;
}

function isHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Default {@link CaptureSource} reading Playwright `.zip` trace archives incrementally.
 */
export class TraceCaptureSource implements CaptureSource {
  readonly id = 'playwright-trace';
  private _archivesProcessed = 0;

  /** Number of trace archives parsed during the most recent {@link collect} run. */
  get archivesProcessed(): number {
    return this._archivesProcessed;
  }

  async *collect(ctx: CaptureCollectContext): AsyncIterable<CapturedExchange> {
    this._archivesProcessed = 0;
    const maxBodyBytes = ctx.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    const seenZips = new Set<string>();
    const zipPaths: string[] = [];

    for (const dir of ctx.outputDirs) {
      collectZipFiles(dir, seenZips, zipPaths);
    }

    for (const zipPath of zipPaths) {
      const exchanges = await this.parseTraceArchive(zipPath, maxBodyBytes);
      if (exchanges === null) {
        // Not a Playwright trace archive (e.g. a user artifact zip).
        continue;
      }
      this._archivesProcessed++;
      for (const exchange of exchanges) {
        yield exchange;
      }
    }
  }

  private async parseTraceArchive(
    zipPath: string,
    maxBodyBytes: number,
  ): Promise<CapturedExchange[] | null> {
    const zipfile = await openZip(zipPath);
    try {
      const traceEntries: yauzl.Entry[] = [];
      const networkEntries: yauzl.Entry[] = [];
      const stacksEntries: yauzl.Entry[] = [];
      const resourceEntries = new Map<string, yauzl.Entry>();

      await new Promise<void>((resolve, reject) => {
        zipfile.on('entry', (entry: yauzl.Entry) => {
          const name = entry.fileName;
          if (name.endsWith('.trace')) {
            traceEntries.push(entry);
          } else if (name.endsWith('.network')) {
            networkEntries.push(entry);
          } else if (name.endsWith('.stacks')) {
            stacksEntries.push(entry);
          } else if (name.startsWith('resources/')) {
            resourceEntries.set(name, entry);
          }
          zipfile.readEntry();
        });
        zipfile.on('end', () => {
          resolve();
        });
        zipfile.on('error', (err) => {
          reject(err instanceof Error ? err : new Error(String(err)));
        });
        zipfile.readEntry();
      });

      if (traceEntries.length === 0) {
        return null;
      }

      const ctxData: ParsedTraceContext = {
        version: undefined,
        title: undefined,
        testFile: undefined,
        consoleMessages: [],
        forms: [],
        snapshots: [],
      };
      const seenFormKeys = new Set<string>();

      for (const entry of stacksEntries) {
        const text = await readEntryLimited(zipfile, entry, maxBodyBytes);
        try {
          const parsed = JSON.parse(text) as { files?: unknown };
          if (Array.isArray(parsed.files) && typeof parsed.files[0] === 'string') {
            ctxData.testFile = parsed.files[0];
            break;
          }
        } catch {
          // Ignore malformed stack metadata.
        }
      }

      for (const entry of traceEntries) {
        await readNdjsonLines(zipfile, entry, (obj) => {
          if (obj.type === 'context-options') {
            const ver = obj.version;
            if (typeof ver !== 'number' || !SUPPORTED_TRACE_VERSIONS.has(ver)) {
              throw new UnsupportedTraceVersionError(zipPath, ver);
            }
            ctxData.version = ver;
            if (typeof obj.title === 'string' && obj.title.length > 0 && !ctxData.title) {
              ctxData.title = obj.title;
            }
          } else if (obj.type === 'console') {
            ctxData.consoleMessages.push({
              level: typeof obj.messageType === 'string' ? obj.messageType : 'log',
              text: typeof obj.text === 'string' ? obj.text : '',
            });
          } else if (
            obj.type === 'frame-snapshot' &&
            typeof obj.snapshot === 'object' &&
            obj.snapshot !== null
          ) {
            const snap = obj.snapshot as { html?: unknown };
            const extracted = extractFormsFromSnapshotAst(snap.html);
            for (const form of extracted) {
              const key = `${form.method}|${form.action}|${form.fields.map((f) => f.name).join(',')}`;
              if (!seenFormKeys.has(key)) {
                seenFormKeys.add(key);
                ctxData.forms.push(form);
              }
            }
          }
        });
      }

      if (ctxData.version === undefined) {
        throw new UnsupportedTraceVersionError(zipPath, undefined);
      }

      for (const entry of networkEntries) {
        await readNdjsonLines(zipfile, entry, (obj) => {
          if (
            obj.type === 'resource-snapshot' &&
            typeof obj.snapshot === 'object' &&
            obj.snapshot
          ) {
            ctxData.snapshots.push(obj.snapshot);
          }
        });
      }

      const attribution: TestAttribution = {
        title: ctxData.title ?? path.basename(path.dirname(zipPath)),
        file: ctxData.testFile ?? parseFileFromTitle(ctxData.title),
        line: parseLineNumberFromTitle(ctxData.title),
        tracePath: zipPath,
      };

      const exchanges: CapturedExchange[] = [];
      let attachedConsole = false;
      let attachedForms = false;

      for (let i = 0; i < ctxData.snapshots.length; i++) {
        const snap = ctxData.snapshots[i];
        if (!snap) continue;
        const rawUrl = snap.request?.url;
        if (typeof rawUrl !== 'string' || !isHttpUrl(rawUrl)) {
          continue;
        }

        const parsedUrl = new URL(rawUrl);
        const method = (snap.request?.method ?? 'GET').toUpperCase();
        const requestHeaders = normalizeHeaders(snap.request?.headers ?? []);
        const responseHeaders = normalizeHeaders(snap.response?.headers ?? []);
        const statusCode = typeof snap.response?.status === 'number' ? snap.response.status : 0;

        const reqResource = extractResourcePath(snap.request?.postData);
        let requestBody: string | undefined = snap.request?.postData?.text;
        if ((!requestBody || requestBody.length === 0) && reqResource) {
          const entry = resourceEntries.get(reqResource);
          if (entry) {
            requestBody = await readEntryLimited(zipfile, entry, maxBodyBytes);
          }
        }

        const respResource = extractResourcePath(snap.response?.content);
        let responseBodySnippet: string | undefined = snap.response?.content?.text;
        if ((!responseBodySnippet || responseBodySnippet.length === 0) && respResource) {
          const entry = resourceEntries.get(respResource);
          if (entry) {
            responseBodySnippet = await readEntryLimited(zipfile, entry, maxBodyBytes);
          }
        }

        const queryParams = [...new Set([...parsedUrl.searchParams.keys()])].sort();
        const canonicalPath = normalizeRoutePath(parsedUrl.pathname);
        const authFingerprint = computeAuthFingerprint(requestHeaders);
        const id = createHash('sha256')
          .update(`${zipPath}:${i}:${method}:${rawUrl}`)
          .digest('hex')
          .slice(0, 16);

        const exchange: CapturedExchange = {
          id,
          method,
          url: rawUrl,
          origin: parsedUrl.origin,
          canonicalPath,
          queryParams,
          requestHeaders,
          ...(requestBody !== undefined && requestBody.length > 0 ? { requestBody } : {}),
          statusCode,
          responseHeaders,
          ...(responseBodySnippet !== undefined && responseBodySnippet.length > 0
            ? { responseBodySnippet }
            : {}),
          authFingerprint,
          isPublic: false,
          test: attribution,
        };

        if (!attachedConsole && ctxData.consoleMessages.length > 0) {
          exchange.console = ctxData.consoleMessages;
          attachedConsole = true;
        }
        if (!attachedForms && ctxData.forms.length > 0) {
          exchange.forms = ctxData.forms;
          attachedForms = true;
        }

        exchanges.push(exchange);
      }

      return exchanges;
    } finally {
      zipfile.close();
    }
  }
}
