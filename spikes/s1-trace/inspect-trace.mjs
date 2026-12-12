import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';

function findTraceZips(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...findTraceZips(full));
    } else if (entry.name.endsWith('.zip')) {
      results.push(full);
    }
  }
  return results;
}

const testResultsDir = path.resolve(process.argv[2] ?? path.join(process.cwd(), 'test-results'));
const rootDir = path.dirname(testResultsDir);
const zips = findTraceZips(testResultsDir);

console.log(`\n[Results: ${path.relative(process.cwd(), testResultsDir)}] (${zips.length} zip(s))`);

for (const zipPath of zips) {
  const stat = fs.statSync(zipPath);
  const zip = new AdmZip(zipPath);
  const entries = zip.getEntries();
  const rel = path.relative(rootDir, zipPath);
  let traceVersion = null;
  let title = null;
  let testFile = null;
  let testLine = null;
  let consoleCount = 0;
  let networkCount = 0;
  let frameSnapshots = 0;
  let reqBodiesOk = 0;
  let respBodiesOk = 0;
  let hasAuthHeader = false;
  let hasSetCookie = false;

  for (const entry of entries) {
    const name = entry.entryName;
    if (name.endsWith('.stacks')) {
      try {
        const stacks = JSON.parse(entry.getData().toString('utf8'));
        if (Array.isArray(stacks.files) && stacks.files.length > 0 && !testFile) {
          testFile = stacks.files[0];
        }
      } catch {
        // ignore
      }
      continue;
    }
    if (!name.endsWith('.trace') && !name.endsWith('.network')) continue;
    const lines = entry.getData().toString('utf8').split('\n').filter(Boolean);
    for (const line of lines) {
      let obj;
      try {
        obj = JSON.parse(line);
      } catch {
        continue;
      }
      if (obj.type === 'context-options') {
        traceVersion = obj.version ?? traceVersion;
        if (obj.title && !title) title = obj.title;
      }
      if (obj.type === 'console') consoleCount++;
      if (obj.type === 'frame-snapshot') frameSnapshots++;
      if (obj.type === 'resource-snapshot' && obj.snapshot) {
        networkCount++;
        const s = obj.snapshot;
        if ((s.request?.headers ?? []).some((h) => h.name.toLowerCase() === 'authorization')) {
          hasAuthHeader = true;
        }
        if ((s.response?.headers ?? []).some((h) => h.name.toLowerCase() === 'set-cookie')) {
          hasSetCookie = true;
        }
        const reqFile = s.request?.postData?._file ?? (s.request?.postData?._sha1 ? `resources/${s.request.postData._sha1}` : null);
        if (reqFile && zip.getEntry(reqFile)) reqBodiesOk++;
        else if (s.request?.postData?.text) reqBodiesOk++;

        const respFile = s.response?.content?._file ?? (s.response?.content?._sha1 ? `resources/${s.response.content._sha1}` : null);
        if (respFile && zip.getEntry(respFile)) respBodiesOk++;
        else if (s.response?.content?.text) respBodiesOk++;
      }
    }
  }

  if (title) {
    const m = title.match(/:(\d+)\s+›/);
    if (m) testLine = Number(m[1]);
  }

  console.log(
    JSON.stringify({
      rel,
      bytes: stat.size,
      entries: entries.length,
      traceVersion,
      title,
      testFile,
      testLine,
      networkCount,
      reqBodiesOk,
      respBodiesOk,
      consoleCount,
      frameSnapshots,
      hasAuthHeader,
      hasSetCookie,
    }),
  );
}
