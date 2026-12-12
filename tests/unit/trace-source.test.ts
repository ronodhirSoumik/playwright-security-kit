import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TraceCaptureSource,
  UnsupportedTraceVersionError,
} from '../../src/capture/trace-source.js';
import type { CapturedExchange } from '../../src/types.js';

/**
 * Minimal uncompressed (STORE) zip builder for unit-testing TraceCaptureSource
 * without relying on external fixtures.
 */
function buildZip(entries: Array<{ name: string; content: string | Buffer }>): Buffer {
  const fileParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const dataBuf =
      typeof entry.content === 'string' ? Buffer.from(entry.content, 'utf8') : entry.content;
    const crc = zlib.crc32(dataBuf);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc >>> 0, 14);
    localHeader.writeUInt32LE(dataBuf.length, 18);
    localHeader.writeUInt32LE(dataBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    fileParts.push(localHeader, nameBuf, dataBuf);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc >>> 0, 16);
    centralHeader.writeUInt32LE(dataBuf.length, 20);
    centralHeader.writeUInt32LE(dataBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + dataBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...fileParts, centralDir, eocd]);
}

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'psk-trace-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('TraceCaptureSource', () => {
  it('parses network snapshots, resources, console messages, and test attribution', async () => {
    const dir = createTempDir();
    const traceZip = buildZip([
      {
        name: '0-trace.stacks',
        content: JSON.stringify({ files: ['/repo/tests/auth.spec.ts'] }),
      },
      {
        name: '0-trace.trace',
        content: [
          JSON.stringify({
            type: 'context-options',
            version: 10,
            title: 'auth.spec.ts:14 › loads profile',
          }),
          JSON.stringify({ type: 'console', messageType: 'error', text: 'debug stack leaked' }),
        ].join('\n'),
      },
      {
        name: '0-trace.network',
        content: [
          JSON.stringify({
            type: 'resource-snapshot',
            snapshot: {
              request: {
                method: 'POST',
                url: 'http://localhost:3000/api/users/42?verbose=true',
                headers: [{ name: 'Authorization', value: 'Bearer tok_123' }],
                postData: { _file: 'resources/req.json' },
              },
              response: {
                status: 200,
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                content: { _file: 'resources/resp.json' },
              },
            },
          }),
          JSON.stringify({
            type: 'resource-snapshot',
            snapshot: {
              request: { method: 'GET', url: 'data:text/plain,ignored', headers: [] },
              response: { status: 200, headers: [] },
            },
          }),
        ].join('\n'),
      },
      { name: 'resources/req.json', content: '{"hello":"world"}' },
      { name: 'resources/resp.json', content: '{"ok":true}' },
    ]);

    fs.writeFileSync(path.join(dir, 'trace.zip'), traceZip);
    // Non-trace zip must be ignored gracefully
    fs.writeFileSync(
      path.join(dir, 'download.zip'),
      buildZip([{ name: 'hello.txt', content: 'not a trace' }]),
    );

    const source = new TraceCaptureSource();
    const collected: CapturedExchange[] = [];
    for await (const ex of source.collect({ outputDirs: [dir] })) {
      collected.push(ex);
    }

    expect(source.archivesProcessed).toBe(1);
    expect(collected).toHaveLength(1);
    const first = collected[0];
    expect(first?.method).toBe('POST');
    expect(first?.canonicalPath).toBe('/api/users/{id}');
    expect(first?.queryParams).toEqual(['verbose']);
    expect(first?.requestBody).toBe('{"hello":"world"}');
    expect(first?.responseBodySnippet).toBe('{"ok":true}');
    expect(first?.authFingerprint).toMatch(/^auth:/);
    expect(first?.console).toEqual([{ level: 'error', text: 'debug stack leaked' }]);
    expect(first?.test?.file).toBe('/repo/tests/auth.spec.ts');
    expect(first?.test?.line).toBe(14);
  });

  it('caps resource body reads at maxBodyBytes', async () => {
    const dir = createTempDir();
    const hugeBody = 'A'.repeat(2048);
    const traceZip = buildZip([
      {
        name: '0-trace.trace',
        content: JSON.stringify({
          type: 'context-options',
          version: 9,
          title: 'big.spec.ts:1 › x',
        }),
      },
      {
        name: '0-trace.network',
        content: JSON.stringify({
          type: 'resource-snapshot',
          snapshot: {
            request: { method: 'GET', url: 'http://localhost:3000/big', headers: [] },
            response: { status: 200, headers: [], content: { _file: 'resources/big.txt' } },
          },
        }),
      },
      { name: 'resources/big.txt', content: hugeBody },
    ]);
    fs.writeFileSync(path.join(dir, 'trace.zip'), traceZip);

    const source = new TraceCaptureSource();
    const collected: CapturedExchange[] = [];
    for await (const ex of source.collect({ outputDirs: [dir], maxBodyBytes: 128 })) {
      collected.push(ex);
    }
    expect(collected[0]?.responseBodySnippet?.length).toBe(128);
  });

  it('fails closed on unsupported or missing trace version', async () => {
    const dir = createTempDir();
    const badTrace = buildZip([
      {
        name: '0-trace.trace',
        content: JSON.stringify({ type: 'context-options', version: 999 }),
      },
    ]);
    fs.writeFileSync(path.join(dir, 'trace.zip'), badTrace);

    const source = new TraceCaptureSource();
    await expect(async () => {
      const out: CapturedExchange[] = [];
      for await (const ex of source.collect({ outputDirs: [dir] })) {
        out.push(ex);
      }
    }).rejects.toThrow(UnsupportedTraceVersionError);
  });
});
