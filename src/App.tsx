import { Component, useEffect, useMemo, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { Moon, Sun } from 'lucide-react';
import { INCIDENT_FIXTURES } from './data/fixtures.ts';
import { evaluateBenchmark } from './lib/benchmark.ts';
import type { LogSourceMeta } from './lib/fileIngest.ts';
import { processLogs } from './lib/logProcessor.ts';
import { redactSensitiveData } from './lib/redactor.ts';
import { AnalyzerWorkspace } from './components/AnalyzerWorkspace.tsx';
import { BenchmarkView } from './components/BenchmarkView.tsx';
import { RedactionAuditView } from './components/RedactionAuditView.tsx';
import type {
  CompressionSummary,
  IncidentAnalysis,
  RedactionReport,
} from './types/incident.ts';

type WorkspaceTab = 'analyzer' | 'benchmarks' | 'redaction';

const EMPTY_REDACTION: RedactionReport = {
  redactedText: '',
  totalRedactions: 0,
  byCategory: {
    api_key: 0,
    bearer_token: 0,
    credential: 0,
    pii_email: 0,
    internal_network: 0,
    sensitive_id: 0,
  },
  pseudonymizedCounts: {
    user: 0,
    session: 0,
    trace: 0,
    request: 0,
  },
  findings: [],
  promptInjectionFindings: [],
};

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class WorkspaceErrorBoundary extends Component<
  { children: ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('SignalTrace ErrorBoundary caught:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center p-6 bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100">
          <div className="max-w-md w-full p-6 rounded-lg border border-rose-500/40 bg-white dark:bg-[#0E1525] space-y-3">
            <h1 className="text-lg font-semibold">Workspace Recovered From Error</h1>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-500"
            >
              Reset View
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function SignalTraceWorkspace() {
  const initialFixture = INCIDENT_FIXTURES[0];
  const initialRedaction = redactSensitiveData(initialFixture.rawLogs);

  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('analyzer');
  const [activeFixtureId, setActiveFixtureId] = useState<string | null>(
    initialFixture.id
  );
  const [serviceName, setServiceName] = useState<string>(initialFixture.service);
  const [timeWindow, setTimeWindow] = useState<string>(initialFixture.timeWindow);
  const [clientRedactionEnabled, setClientRedactionEnabled] = useState<boolean>(true);

  const [logText, setLogText] = useState<string>(initialRedaction.redactedText);
  const [sourceMeta, setSourceMeta] = useState<LogSourceMeta | null>({
    kind: 'fixture',
    label: `${initialFixture.service}.sample.log`,
    sizeBytes: new TextEncoder().encode(initialFixture.rawLogs).length,
  });
  const [redactionReport, setRedactionReport] =
    useState<RedactionReport>(initialRedaction);
  const [topN, setTopN] = useState<number>(10);

  const [backendPreviewCompression, setBackendPreviewCompression] =
    useState<CompressionSummary | null>(null);
  const [analysis, setAnalysis] = useState<IncidentAnalysis | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [completedStepIds, setCompletedStepIds] = useState<Set<string>>(
    () => new Set()
  );

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  // Instant deterministic local pre-processing while editing
  const localCompression = useMemo(
    () =>
      processLogs(
        logText,
        serviceName,
        topN,
        redactionReport.promptInjectionFindings.length
      ),
    [logText, serviceName, topN, redactionReport.promptInjectionFindings.length]
  );

  // Sync live backend /api/preprocess (with exact Gemini countTokens) cleanly on debounce
  useEffect(() => {
    if (!logText.trim()) {
      setBackendPreviewCompression(null);
      return;
    }

    const controller = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const safeRawLogs = redactSensitiveData(logText).redactedText;
        const resp = await fetch('/api/preprocess', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            rawLogs: safeRawLogs,
            serviceName,
            topN,
          }),
          signal: controller.signal,
        });
        if (!resp.ok) return;
        const data = (await resp.json()) as { compression?: CompressionSummary };
        if (data.compression) {
          setBackendPreviewCompression(data.compression);
        }
      } catch {
        // Silent fallback to instant localCompression when aborted or offline
      }
    }, 350);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [logText, serviceName, topN]);

  const compression = backendPreviewCompression ?? localCompression;

  const activeFixture = useMemo(
    () => INCIDENT_FIXTURES.find((f) => f.id === activeFixtureId) ?? null,
    [activeFixtureId]
  );

  const benchmark = useMemo(() => {
    if (!activeFixture || !analysis) return null;
    return evaluateBenchmark(activeFixture, analysis);
  }, [activeFixture, analysis]);

  const applyIngressLogText = (rawInput: string, redactNow: boolean) => {
    const report = redactSensitiveData(rawInput);
    setRedactionReport(report);
    setLogText(redactNow ? report.redactedText : rawInput);
  };

  const handleSelectFixture = (fixtureId: string) => {
    const fixture = INCIDENT_FIXTURES.find((f) => f.id === fixtureId);
    if (!fixture) return;
    setActiveFixtureId(fixture.id);
    setServiceName(fixture.service);
    setTimeWindow(fixture.timeWindow);
    setSourceMeta({
      kind: 'fixture',
      label: `${fixture.service}.sample.log`,
      sizeBytes: new TextEncoder().encode(fixture.rawLogs).length,
    });
    setBackendPreviewCompression(null);
    applyIngressLogText(fixture.rawLogs, clientRedactionEnabled);
    setAnalysis(null);
    setAnalysisError(null);
    setCompletedStepIds(new Set());
  };

  const handleManualLogChange = (nextRawText: string) => {
    setActiveFixtureId(null);
    setBackendPreviewCompression(null);
    if (!nextRawText.trim()) {
      setSourceMeta(null);
      setRedactionReport(EMPTY_REDACTION);
      setLogText('');
      return;
    }
    setSourceMeta({
      kind: 'paste',
      label: 'Pasted log input',
      sizeBytes: new TextEncoder().encode(nextRawText).length,
    });
    if (clientRedactionEnabled) {
      const report = redactSensitiveData(nextRawText);
      if (report.totalRedactions > 0 || report.promptInjectionFindings.length > 0) {
        setRedactionReport(report);
        setLogText(report.redactedText);
      } else {
        setRedactionReport(report);
        setLogText(nextRawText);
      }
    } else {
      const report = redactSensitiveData(nextRawText);
      setRedactionReport(report);
      setLogText(nextRawText);
    }
  };

  const handleLogFileLoaded = (content: string, meta: LogSourceMeta) => {
    setActiveFixtureId(null);
    setBackendPreviewCompression(null);
    setSourceMeta(meta);
    applyIngressLogText(content, clientRedactionEnabled);
    setAnalysis(null);
    setAnalysisError(null);
    setCompletedStepIds(new Set());
  };

  const handleToggleClientRedaction = (enabled: boolean) => {
    setClientRedactionEnabled(enabled);
    setBackendPreviewCompression(null);
    if (enabled && logText) {
      const report = redactSensitiveData(logText);
      if (report.totalRedactions > 0 || report.promptInjectionFindings.length > 0) {
        setRedactionReport(report);
        setLogText(report.redactedText);
      }
    } else if (!enabled && activeFixture) {
      const report = redactSensitiveData(activeFixture.rawLogs);
      setRedactionReport(report);
      setLogText(activeFixture.rawLogs);
    }
  };

  const handleClearLogs = () => {
    setActiveFixtureId(null);
    setBackendPreviewCompression(null);
    setSourceMeta(null);
    setLogText('');
    setRedactionReport(EMPTY_REDACTION);
    setAnalysis(null);
    setAnalysisError(null);
    setCompletedStepIds(new Set());
  };

  const handleRunAnalysis = async () => {
    if (!logText.trim() || isAnalyzing) return;

    setIsAnalyzing(true);
    setAnalysisError(null);
    if (activeTab === 'redaction') {
      setActiveTab('analyzer');
    }

    try {
      const safeRawLogs = redactSensitiveData(logText).redactedText;

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 55_000);

      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rawLogs: safeRawLogs,
          serviceName,
          timeWindow,
          topN,
        }),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      const contentType = response.headers.get('content-type') ?? '';
      if (!contentType.includes('application/json')) {
        throw new Error(
          `Server returned an unexpected response format (HTTP ${response.status}).`
        );
      }

      const data = (await response.json()) as IncidentAnalysis & { error?: string };
      if (!response.ok) {
        throw new Error(
          data.error || `Analysis endpoint returned HTTP ${response.status}.`
        );
      }

      setAnalysis(data);
      setCompletedStepIds(new Set());
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setAnalysisError(
          'Analysis request timed out after 55 seconds. Narrow the time window or reduce Top N patterns.'
        );
      } else if (err instanceof Error) {
        setAnalysisError(err.message);
      } else {
        setAnalysisError('An unexpected network error prevented incident analysis.');
      }
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleToggleStep = (stepId: string) => {
    setCompletedStepIds((prev) => {
      const next = new Set(prev);
      if (next.has(stepId)) next.delete(stepId);
      else next.add(stepId);
      return next;
    });
  };

  const navItems: Array<{ id: WorkspaceTab; label: string }> = [
    { id: 'analyzer', label: 'Incident Analyzer' },
    { id: 'benchmarks', label: 'Benchmarks & Tests' },
    { id: 'redaction', label: 'Security Audit' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#F4F7FB] text-slate-900 dark:bg-[#070B14] dark:text-slate-100">
      {/* Clean 3-Zone Top Bar — Single Analyze CTA lives inside the Options panel */}
      <header className="sticky top-0 z-30 h-14 px-6 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B101D]/95 backdrop-blur-xs flex items-center justify-between gap-8">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setActiveTab('analyzer');
          }}
          className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
        >
          SignalTrace
        </a>

        <nav
          aria-label="Workspace navigation"
          className="flex items-center gap-6 h-full overflow-x-auto"
        >
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`h-full inline-flex items-center text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                  active
                    ? 'border-blue-600 dark:border-blue-400 text-slate-900 dark:text-white'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#141D32] text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-slate-600 transition-colors whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            {theme === 'dark' ? (
              <>
                <Sun className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
                <span>Daylight</span>
              </>
            ) : (
              <>
                <Moon className="w-3.5 h-3.5 text-slate-600" aria-hidden="true" />
                <span>Dark Cockpit</span>
              </>
            )}
          </button>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="flex-1 w-full max-w-[1200px] mx-auto px-5 sm:px-6 lg:px-8 py-8">
        {activeTab === 'analyzer' && (
          <AnalyzerWorkspace
            logText={logText}
            sourceMeta={sourceMeta}
            onLogTextChange={handleManualLogChange}
            onLogFileLoaded={handleLogFileLoaded}
            onClearLogs={handleClearLogs}
            activeFixtureId={activeFixtureId}
            onSelectFixture={handleSelectFixture}
            serviceName={serviceName}
            onServiceChange={(svc) => {
              setBackendPreviewCompression(null);
              setServiceName(svc);
            }}
            timeWindow={timeWindow}
            onTimeWindowChange={setTimeWindow}
            topN={topN}
            onTopNChange={(n) => {
              setBackendPreviewCompression(null);
              setTopN(n);
            }}
            compression={compression}
            redaction={redactionReport}
            clientRedactionEnabled={clientRedactionEnabled}
            onToggleClientRedaction={handleToggleClientRedaction}
            analysis={analysis}
            isAnalyzing={isAnalyzing}
            error={analysisError}
            onRunAnalysis={handleRunAnalysis}
            benchmark={benchmark}
            completedStepIds={completedStepIds}
            onToggleStep={handleToggleStep}
            onOpenBenchmarks={() => setActiveTab('benchmarks')}
            onOpenRedaction={() => setActiveTab('redaction')}
          />
        )}

        {activeTab === 'benchmarks' && (
          <BenchmarkView
            activeFixture={activeFixture}
            benchmark={benchmark}
            onSelectFixture={handleSelectFixture}
            onRunAnalysis={handleRunAnalysis}
            isAnalyzing={isAnalyzing}
          />
        )}

        {activeTab === 'redaction' && (
          <RedactionAuditView
            redaction={redactionReport}
            serverRedactionsApplied={analysis?.serverRedactionsApplied ?? null}
            serverPromptInjectionsFlagged={analysis?.promptInjectionsFlagged ?? null}
          />
        )}
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800/90 bg-white/70 dark:bg-[#0B101D]/80">
        <div className="max-w-[1200px] mx-auto px-5 sm:px-6 lg:px-8 py-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span>
            SignalTrace · Multi-format log compression, cross-service correlation &amp;
            structured root-cause analysis
          </span>
          <span className="font-mono text-[11px]">
            Nginx · Java · Python · Postgres · API Gateway · JSON · .log/.txt/.out
          </span>
        </div>
      </footer>
    </div>
  );
}

export default function App() {
  return (
    <WorkspaceErrorBoundary>
      <SignalTraceWorkspace />
    </WorkspaceErrorBoundary>
  );
}
