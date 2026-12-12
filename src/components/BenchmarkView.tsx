import { useMemo, useState } from 'react';
import { CheckCircle2, Play, RefreshCw, XCircle } from 'lucide-react';
import { INCIDENT_FIXTURES } from '../data/fixtures.ts';
import { runDiagnosticsSuite } from '../lib/diagnosticsSuite.ts';
import type {
  BenchmarkResult,
  IncidentFixture,
  VerificationTestResult,
} from '../types/incident.ts';

interface BenchmarkViewProps {
  activeFixture: IncidentFixture | null;
  benchmark: BenchmarkResult | null;
  onSelectFixture: (fixtureId: string) => void;
  onRunAnalysis: () => void;
  isAnalyzing: boolean;
}

export function BenchmarkView({
  activeFixture,
  benchmark,
  onSelectFixture,
  onRunAnalysis,
  isAnalyzing,
}: BenchmarkViewProps) {
  const [suiteResults, setSuiteResults] = useState<VerificationTestResult[]>(() =>
    runDiagnosticsSuite()
  );

  const handleRerunSuite = () => {
    setSuiteResults(runDiagnosticsSuite());
  };

  const suiteStats = useMemo(() => {
    const passed = suiteResults.filter((r) => r.passed).length;
    const totalMs = suiteResults.reduce(
      (sum, r) => sum + (r.metrics?.processingTimeMs ?? 0),
      0
    );
    return {
      passed,
      total: suiteResults.length,
      totalMs: Number(totalMs.toFixed(2)),
    };
  }, [suiteResults]);

  return (
    <div className="space-y-8">
      {/* Section 1: Planted Root-Cause Benchmark */}
      <section className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Benchmarks &amp; Automated Verification Suite
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Measure diagnostic recall (Y of Z planted root causes) across all 5 incident
              fixtures alongside live measured token reduction, duplicate removal,
              processing time, and edge-case test results.
            </p>
          </div>

          {activeFixture && (
            <button
              type="button"
              onClick={onRunAnalysis}
              disabled={isAnalyzing}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-500 text-white disabled:opacity-45 transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{isAnalyzing ? 'Running Benchmark...' : 'Run AI Benchmark'}</span>
            </button>
          )}
        </div>

        {/* Fixture Selector Grid (5 incident fixtures) */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {INCIDENT_FIXTURES.map((fixture) => {
            const selected = activeFixture?.id === fixture.id;
            return (
              <button
                key={fixture.id}
                type="button"
                onClick={() => onSelectFixture(fixture.id)}
                className={`text-left p-4 rounded-lg border transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                  selected
                    ? 'border-blue-500 bg-blue-50/50 dark:bg-[#141D32]'
                    : 'border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">
                    {fixture.name}
                  </span>
                  <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                    {fixture.plantedRootCauses.length} planted
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {fixture.scenarioSummary}
                </p>
              </button>
            );
          })}
        </div>

        {/* Planted Root-Cause Table */}
        {!activeFixture ? (
          <div className="p-8 rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] text-center space-y-2">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Custom Logs Loaded
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
              Select one of the five ground-truth incident fixtures above to benchmark
              Y-of-Z planted root-cause detection accuracy.
            </p>
          </div>
        ) : (
          <div className="border border-slate-200 dark:border-slate-800/90 rounded-lg bg-white dark:bg-[#0E1525] overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800/90 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  {activeFixture.name}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
                  {activeFixture.service} · {activeFixture.timeWindow}
                </p>
              </div>

              {benchmark ? (
                <div className="flex items-baseline gap-3">
                  <span className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
                    {benchmark.detectedCount} of {benchmark.totalPlanted}
                  </span>
                  <span className="text-xs font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                    {benchmark.recallPct}% recall
                  </span>
                </div>
              ) : (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  Run AI analysis to score planted causes
                </span>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800/90 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#090E1A]">
                    <th className="py-3 px-4">Planted Root Cause (Ground Truth)</th>
                    <th className="py-3 px-4 whitespace-nowrap">Result</th>
                    <th className="py-3 px-4">Matched Confirmed Cause / Hypothesis</th>
                    <th className="py-3 px-4">Matched Evidence Terms</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
                  {activeFixture.plantedRootCauses.map((planted) => {
                    const evalRow = benchmark?.evaluations.find(
                      (e) => e.planted.id === planted.id
                    );
                    return (
                      <tr key={planted.id} className="align-top">
                        <td className="py-3.5 px-4 max-w-sm">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            {planted.label}
                          </div>
                          <div className="mt-1 text-slate-500 dark:text-slate-400 leading-relaxed">
                            {planted.description}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          {!evalRow ? (
                            <span className="font-mono text-slate-400 dark:text-slate-500">
                              Pending
                            </span>
                          ) : evalRow.detected ? (
                            <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                              <span>Detected</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-rose-600 dark:text-rose-400">
                              <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                              <span>Missed</span>
                            </span>
                          )}
                        </td>
                        <td className="py-3.5 px-4 text-slate-700 dark:text-slate-300">
                          {evalRow?.matchedHypothesisTitle ? (
                            <div>
                              <div className="font-medium">
                                {evalRow.matchedHypothesisTitle}
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                Qualitative tier: {evalRow.matchedConfidence}
                              </div>
                            </div>
                          ) : (
                            <span className="text-slate-400 dark:text-slate-500">—</span>
                          )}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {evalRow && evalRow.matchedTerms.length > 0
                            ? evalRow.matchedTerms.join(' · ')
                            : planted.matchTerms.slice(0, 4).join(' · ')}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Section 2: Measured Automated Test Suite Results (5 Sample Incidents + 6 Edge Cases) */}
      <section className="border border-slate-200 dark:border-slate-800/90 rounded-lg bg-white dark:bg-[#0E1525] overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800/90 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Measured Pipeline &amp; Edge-Case Verification Suite
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
              {suiteStats.passed} / {suiteStats.total} tests passing · Total measured
              execution time: {suiteStats.totalMs} ms · Full HTTP + API key suite:{' '}
              <code>npm test</code>
            </p>
          </div>

          <button
            type="button"
            onClick={handleRerunSuite}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#141D32] text-slate-800 dark:text-slate-100 hover:border-blue-500 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Re-run Verification Suite</span>
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800/90 text-[11px] font-semibold text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#090E1A]">
                <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                <th className="py-2.5 px-4">Test Case</th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">Exact Dups</th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">Errors</th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">
                  Token Savings / Overhead
                </th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">Time</th>
                <th className="py-2.5 px-4">Verified Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
              {suiteResults.map((item) => {
                const m = item.metrics;
                return (
                  <tr key={item.id} className="align-top">
                    <td className="py-3 px-4 whitespace-nowrap">
                      {item.passed ? (
                        <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span>PASS</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-rose-600 dark:text-rose-400">
                          <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span>FAIL</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {item.name}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                        {item.category === 'sample_incident'
                          ? 'Sample incident'
                          : item.category === 'auth_incident'
                          ? 'Auth incident'
                          : 'Edge case'}
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {m?.exactDuplicatesRemoved !== undefined
                        ? m.exactDuplicatesRemoved
                        : '—'}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {m?.errorCount !== undefined ? m.errorCount : '—'}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                      {m?.tokenReductionPct !== undefined ? (
                        m.isTokenOverhead ? (
                          <span className="text-amber-600 dark:text-amber-400 font-semibold">
                            +{Math.abs(m.tokenReductionPct)}% overhead
                          </span>
                        ) : (
                          <span className="text-blue-600 dark:text-blue-400 font-semibold">
                            -{m.tokenReductionPct}% ({m.rawTokens}→{m.compressedTokens})
                          </span>
                        )
                      ) : (
                        <span className="text-slate-400 dark:text-slate-500">—</span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {m ? `${m.processingTimeMs} ms` : '—'}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 leading-relaxed max-w-md">
                      {item.detail}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
