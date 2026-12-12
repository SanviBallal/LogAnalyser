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
  console.log('=== Incident Log Analyzer — Automated Verification Suite ===\n');

  const suiteResults = runDiagnosticsSuite();

  const originalKey = process.env.GEMINI_API_KEY;
  const app = createApp();
  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const port = (server.address() as AddressInfo).port;

  try {
    // 1. Live HTTP check: small auth log via /api/preprocess with real Gemini countTokens (when key configured)
    const tLive = performance.now();
    const smallAuthRes = await postJson(port, '/api/preprocess', {
      rawLogs:
        '2026-12-02T18:05:12.140Z ERROR [auth-service] JWT expired at 2026-12-02 18:04:50 user=u_48219 traceId=9f8e7d6c5b4a\n',
      serviceName: 'auth-service',
    });
    const smallComp = smallAuthRes.body.compression as Record<string, unknown> | undefined;
    const smallAuthPassed =
      smallAuthRes.status === 200 &&
      smallComp?.physicalLines === 1 &&
      smallComp?.nonEmptyLines === 1 &&
      smallComp?.parsedEntries === 1 &&
      smallComp?.selectedPayloadMode === 'sanitized_raw' &&
      smallComp?.isTokenOverhead === true &&
      typeof smallComp?.selectedPayloadForLlm === 'string' &&
      smallComp.selectedPayloadForLlm.includes('user=[USER_001]') &&
      smallComp.selectedPayloadForLlm.includes('traceId=[TRACE_001]');

    suiteResults.push({
      id: 'http-small-auth-adaptive-tokens',
      category: 'auth_incident',
      name: 'HTTP /api/preprocess: small auth log adaptive sanitized_raw & Gemini countTokens',
      passed: smallAuthPassed,
      detail: smallAuthPassed
        ? `Measured ${smallComp?.rawEstimatedTokens} raw vs ${smallComp?.compressedEstimatedTokens} condensed tokens via ${smallComp?.tokenCountMethod}; selected sanitized_raw (${smallComp?.effectiveLlmTokens} tok) with physical=1, parsed=1.`
        : `Unexpected /api/preprocess output: status=${smallAuthRes.status}, mode=${String(smallComp?.selectedPayloadMode)}, physical=${String(smallComp?.physicalLines)}`,
      metrics: {
        physicalLines: Number(smallComp?.physicalLines ?? 0),
        nonEmptyLines: Number(smallComp?.nonEmptyLines ?? 0),
        parsedEntries: Number(smallComp?.parsedEntries ?? 0),
        rawTokens: Number(smallComp?.rawEstimatedTokens ?? 0),
        compressedTokens: Number(smallComp?.compressedEstimatedTokens ?? 0),
        effectiveLlmTokens: Number(smallComp?.effectiveLlmTokens ?? 0),
        tokenReductionPct: Number(smallComp?.tokenReductionPct ?? 0),
        isTokenOverhead: Boolean(smallComp?.isTokenOverhead),
        processingTimeMs: Number((performance.now() - tLive).toFixed(2)),
      },
    });

    // 2. Live HTTP check: missing GEMINI_API_KEY 503 & empty payload 400
    const t0 = performance.now();
    process.env.GEMINI_API_KEY = '';
    const missingKeyRes = await postJson(port, '/api/analyze', {
      rawLogs: '2026-12-02T18:05:12Z ERROR [auth-service] Authentication failed',
      serviceName: 'auth-service',
      timeWindow: 'last 1 hour',
    });
    const emptyBodyRes = await postJson(port, '/api/analyze', {
      rawLogs: '   ',
      serviceName: 'auth-service',
    });

    const httpPassed =
      missingKeyRes.status === 503 &&
      missingKeyRes.body.code === 'API_KEY_MISSING' &&
      emptyBodyRes.status === 400 &&
      emptyBodyRes.body.code === 'EMPTY_LOG_INPUT';

    suiteResults.push({
      id: 'edge-missing-api-key-http',
      category: 'edge_case',
      name: 'Backend /api/analyze missing API key (503) & empty payload (400) HTTP guards',
      passed: httpPassed,
      detail: httpPassed
        ? 'Missing GEMINI_API_KEY returned HTTP 503 (API_KEY_MISSING); empty logs returned HTTP 400 (EMPTY_LOG_INPUT).'
        : `Unexpected HTTP results: missingKey=${missingKeyRes.status}, empty=${emptyBodyRes.status}`,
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
          m.physicalLines !== undefined
            ? `phys=${m.physicalLines}${m.nonEmptyLines !== undefined ? `/nonEmpty=${m.nonEmptyLines}` : ''}${m.parsedEntries !== undefined ? `/events=${m.parsedEntries}` : ''}`
            : null,
          m.exactDuplicatesRemoved !== undefined
            ? `exact_dups=${m.exactDuplicatesRemoved}`
            : null,
          m.errorCount !== undefined ? `errors=${m.errorCount}` : null,
          m.tokenReductionPct !== undefined
            ? m.isTokenOverhead
              ? `condensed_overhead=+${Math.abs(m.tokenReductionPct)}%${m.selectedPayloadMode ? ` (sent=${m.selectedPayloadMode}:${m.effectiveLlmTokens}t)` : ''}`
              : `token_savings=${m.tokenReductionPct}%${m.selectedPayloadMode ? ` (sent=${m.selectedPayloadMode}:${m.effectiveLlmTokens}t)` : ''}`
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
