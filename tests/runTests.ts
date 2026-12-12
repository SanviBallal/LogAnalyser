import http from 'http';
import type { AddressInfo } from 'net';
import { createApp } from '../server.ts';
import { runDiagnosticsSuite } from '../src/lib/diagnosticsSuite.ts';

async function postJson(
  port: number,
  endpoint: string,
  payload: unknown
): Promise<{ status: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(payload);
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: endpoint,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
        },
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => {
          raw += chunk;
        });
        res.on('end', () => {
          try {
            resolve({
              status: res.statusCode ?? 0,
              body: JSON.parse(raw) as Record<string, unknown>,
            });
          } catch {
            resolve({ status: res.statusCode ?? 0, body: { raw } });
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

async function main() {
  console.log('=== Incident Log Analyzer V3 — Automated Verification Suite ===\n');

  const suiteResults = runDiagnosticsSuite();

  // Live Express endpoint edge-case tests: missing API key, empty payload & /api/preprocess
  const originalKey = process.env.GEMINI_API_KEY;
  const app = createApp();
  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const port = (server.address() as AddressInfo).port;

  try {
    const t0 = performance.now();
    process.env.GEMINI_API_KEY = '';
    const missingKeyRes = await postJson(port, '/api/analyze', {
      rawLogs: '2026-12-02 10:14:03 ERROR db timeout after 30s',
      serviceName: 'payments-api',
      timeWindow: 'last 1 hour',
    });
    const emptyBodyRes = await postJson(port, '/api/analyze', {
      rawLogs: '   ',
      serviceName: 'payments-api',
    });
    const preprocessRes = await postJson(port, '/api/preprocess', {
      rawLogs: [
        '2026-12-02 15:10:04,318 ERROR [orders-service] pid=4821 [http-nio-8080-exec-7] java.lang.IllegalArgumentException: bad qty',
        '2026-12-02 15:10:05,318 ERROR [orders-service] pid=4821 [http-nio-8080-exec-7] java.lang.IllegalArgumentException: bad qty',
      ].join('\n'),
      serviceName: 'payments-api',
    });

    const preprocessComp = preprocessRes.body.compression as
      | Record<string, unknown>
      | undefined;

    const httpPassed =
      missingKeyRes.status === 503 &&
      missingKeyRes.body.code === 'API_KEY_MISSING' &&
      emptyBodyRes.status === 400 &&
      emptyBodyRes.body.code === 'EMPTY_LOG_INPUT' &&
      preprocessRes.status === 200 &&
      preprocessComp?.exactDuplicatesRemoved === 1 &&
      Boolean(preprocessComp?.serviceMismatch);

    suiteResults.push({
      id: 'edge-missing-api-key-http',
      category: 'edge_case',
      name: 'Backend /api/analyze (missing key 503, empty 400) & /api/preprocess HTTP checks',
      passed: httpPassed,
      detail: httpPassed
        ? 'Missing GEMINI_API_KEY returned HTTP 503 (API_KEY_MISSING); empty logs returned HTTP 400; /api/preprocess returned live exactDuplicatesRemoved & serviceMismatch.'
        : `Unexpected HTTP results: missingKey=${missingKeyRes.status}, empty=${emptyBodyRes.status}, preprocess=${preprocessRes.status}`,
      metrics: {
        processingTimeMs: Number((performance.now() - t0).toFixed(2)),
      },
    });
  } finally {
    process.env.GEMINI_API_KEY = originalKey;
    server.close();
  }

  let passedCount = 0;
  for (const r of suiteResults) {
    if (r.passed) passedCount += 1;
    const tag = r.passed ? 'PASS' : 'FAIL';
    const m = r.metrics;
    const metricStr = m
      ? [
          m.rawLines !== undefined ? `lines=${m.rawLines}` : null,
          m.exactDuplicatesRemoved !== undefined
            ? `exact_dups=${m.exactDuplicatesRemoved}`
            : null,
          m.errorCount !== undefined ? `errors=${m.errorCount}` : null,
          m.tokenReductionPct !== undefined
            ? m.isTokenOverhead
              ? `token_overhead=+${Math.abs(m.tokenReductionPct)}%`
              : `token_savings=${m.tokenReductionPct}%`
            : null,
          m.redactions !== undefined ? `redactions=${m.redactions}` : null,
          `time=${m.processingTimeMs}ms`,
        ]
          .filter(Boolean)
          .join(' | ')
      : '';
    console.log(`[${tag}] ${r.name}`);
    console.log(`       ${r.detail}`);
    if (metricStr) {
      console.log(`       Metrics: ${metricStr}`);
    }
  }

  console.log(`\nSummary: ${passedCount}/${suiteResults.length} tests passed.`);
  if (passedCount !== suiteResults.length) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Test runner failed:', err);
  process.exit(1);
});
