import type { AuditReport } from '../../types.js';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Formats an {@link AuditReport} as a self-contained, filterable HTML report
 * including severity summaries, redacted findings, and coverage details.
 */
export function formatHtmlReport(report: AuditReport): string {
  const findingRows = report.findings
    .map((f) => {
      const testLoc = f.test ? `${escapeHtml(f.test.file)}:${f.test.line}` : 'n/a';
      return `<tr class="finding-row" data-severity="${escapeHtml(f.severity)}" data-category="${escapeHtml(f.category)}">
        <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
        <td>${escapeHtml(f.confidence)}</td>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="meta">${escapeHtml(f.method)} ${escapeHtml(f.endpoint)}${f.cweId ? ` · ${escapeHtml(f.cweId)}` : ''}</div></td>
        <td><pre>${escapeHtml(f.evidence)}</pre></td>
        <td>${escapeHtml(f.remediation)}</td>
        <td class="meta">${testLoc}</td>
      </tr>`;
    })
    .join('\n');

  const ruleRows = report.coverage.rulesExecuted
    .map(
      (r) =>
        `<tr><td><code>${escapeHtml(r.ruleId)}</code></td><td>${r.verifiedCount}</td><td>${r.skippedCount}</td></tr>`,
    )
    .join('\n');

  const skippedRows = report.coverage.skippedEndpoints
    .map(
      (s) =>
        `<tr><td><code>${escapeHtml(s.method)}</code></td><td>${escapeHtml(s.endpoint)}</td><td><code>${escapeHtml(s.reason)}</code></td></tr>`,
    )
    .join('\n');

  const endpointItems = report.coverage.endpointsSeen
    .map((ep) => `<li><code>${escapeHtml(ep)}</code></li>`)
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>playwright-security-kit Report</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; }
    body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }
    h1, h2 { margin-top: 0; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; }
    .card .num { font-size: 1.6rem; font-weight: 700; }
    .card .lbl { color: var(--muted); font-size: 0.85rem; text-transform: uppercase; }
    .controls { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
    input, select { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 24px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { background: #0b1220; font-size: 0.85rem; color: var(--muted); text-transform: uppercase; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 0.82rem; }
    .meta { color: var(--muted); font-size: 0.82rem; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
    .sev-critical { background: #7f1d1d; color: #fecaca; }
    .sev-high { background: #9a3412; color: #fed7aa; }
    .sev-medium { background: #854d0e; color: #fef08a; }
    .sev-low { background: #1e3a8a; color: #bfdbfe; }
    .sev-info { background: #334155; color: #e2e8f0; }
  </style>
</head>
<body>
  <h1>playwright-security-kit Audit Report</h1>
  <p class="meta">Environment: <strong>${escapeHtml(report.environment)}</strong> · Generated: ${escapeHtml(report.generatedAt)} · Duration: ${report.timing.durationMs}ms</p>

  <section class="cards">
    <div class="card"><div class="num">${report.summary.critical}</div><div class="lbl">Critical</div></div>
    <div class="card"><div class="num">${report.summary.high}</div><div class="lbl">High</div></div>
    <div class="card"><div class="num">${report.summary.medium}</div><div class="lbl">Medium</div></div>
    <div class="card"><div class="num">${report.summary.low}</div><div class="lbl">Low</div></div>
    <div class="card"><div class="num">${report.summary.info}</div><div class="lbl">Info</div></div>
    <div class="card"><div class="num">${report.summary.total}</div><div class="lbl">Total</div></div>
  </section>

  <h2>Findings</h2>
  <div class="controls">
    <select id="sevFilter">
      <option value="">All severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
      <option value="info">Info</option>
    </select>
    <input id="searchInput" type="search" placeholder="Filter by rule, endpoint, or text..." />
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Confidence</th><th>Rule</th><th>Finding</th><th>Evidence (Redacted)</th><th>Remediation</th><th>Test</th></tr>
    </thead>
    <tbody id="findingsBody">
      ${findingRows || '<tr><td colspan="7" class="meta">No findings reported.</td></tr>'}
    </tbody>
  </table>

  <h2>Coverage</h2>
  <p class="meta">Trace archives processed: <strong>${report.coverage.traceArchivesProcessed}</strong> · Raw exchanges: <strong>${report.coverage.rawExchangesCaptured}</strong> · Unique routes: <strong>${report.coverage.uniqueRoutesDiscovered}</strong></p>

  <h3>Rules Executed</h3>
  <table>
    <thead><tr><th>Rule ID</th><th>Verified</th><th>Skipped</th></tr></thead>
    <tbody>${ruleRows || '<tr><td colspan="3" class="meta">No rules executed.</td></tr>'}</tbody>
  </table>

  <h3>Skipped Endpoints</h3>
  <table>
    <thead><tr><th>Method</th><th>Endpoint</th><th>Reason</th></tr></thead>
    <tbody>${skippedRows || '<tr><td colspan="3" class="meta">No skipped endpoints.</td></tr>'}</tbody>
  </table>

  <h3>Endpoints Seen (${report.coverage.endpointsSeen.length})</h3>
  <ul>${endpointItems || '<li class="meta">None</li>'}</ul>

  <script>
    const sevFilter = document.getElementById('sevFilter');
    const searchInput = document.getElementById('searchInput');
    function applyFilter() {
      const sev = sevFilter.value;
      const q = searchInput.value.toLowerCase();
      for (const row of document.querySelectorAll('.finding-row')) {
        const matchesSev = !sev || row.dataset.severity === sev;
        const matchesText = !q || row.textContent.toLowerCase().includes(q);
        row.style.display = matchesSev && matchesText ? '' : 'none';
      }
    }
    sevFilter.addEventListener('change', applyFilter);
    searchInput.addEventListener('input', applyFilter);
  </script>
</body>
</html>
`;
}
