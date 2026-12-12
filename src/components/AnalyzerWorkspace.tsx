import { useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Copy,
  FileText,
  FileUp,
  GitBranch,
  HelpCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import {
  INCIDENT_FIXTURES,
  SERVICE_OPTIONS,
  TIME_WINDOW_OPTIONS,
} from '../data/fixtures.ts';
import { formatBytes, ingestLogFile } from '../lib/fileIngest.ts';
import type { LogSourceMeta } from '../lib/fileIngest.ts';
import type {
  BenchmarkResult,
  CompressionSummary,
  IncidentAnalysis,
  LogSeverity,
  RedactionReport,
  SafetyClassification,
  StepPriority,
} from '../types/incident.ts';
import { ConfidenceMarker, SeverityMarker } from './SeverityMarker.tsx';

interface AnalyzerWorkspaceProps {
  logText: string;
  sourceMeta: LogSourceMeta | null;
  onLogTextChange: (nextText: string) => void;
  onLogFileLoaded: (content: string, meta: LogSourceMeta) => void;
  onClearLogs: () => void;
  activeFixtureId: string | null;
  onSelectFixture: (fixtureId: string) => void;
  serviceName: string;
  onServiceChange: (service: string) => void;
  timeWindow: string;
  onTimeWindowChange: (win: string) => void;
  topN: number;
  onTopNChange: (n: number) => void;
  compression: CompressionSummary;
  redaction: RedactionReport;
  clientRedactionEnabled: boolean;
  onToggleClientRedaction: (enabled: boolean) => void;
  analysis: IncidentAnalysis | null;
  isAnalyzing: boolean;
  error: string | null;
  onRunAnalysis: () => void;
  benchmark: BenchmarkResult | null;
  completedStepIds: Set<string>;
  onToggleStep: (stepId: string) => void;
  onOpenBenchmarks: () => void;
  onOpenRedaction: () => void;
}

const TIMELINE_NODE_COLOR: Record<LogSeverity, string> = {
  critical: 'bg-rose-500 ring-rose-500/25',
  error: 'bg-orange-500 ring-orange-500/25',
  warning: 'bg-amber-400 ring-amber-400/25',
  info: 'bg-sky-400 ring-sky-400/25',
};

const PRIORITY_STYLE: Record<StepPriority, string> = {
  P0: 'text-rose-700 dark:text-rose-300 border-rose-500/40 bg-rose-500/10',
  P1: 'text-amber-700 dark:text-amber-300 border-amber-500/40 bg-amber-500/10',
  P2: 'text-sky-700 dark:text-sky-300 border-sky-500/40 bg-sky-500/10',
};

const SAFETY_META: Record<
  SafetyClassification,
  { label: string; className: string }
> = {
  read_only_safe: {
    label: 'Read-only safe',
    className: 'text-emerald-700 dark:text-emerald-400',
  },
  requires_elevated_permissions: {
    label: 'Requires elevated read permissions',
    className: 'text-amber-700 dark:text-amber-400',
  },
  requires_env_config: {
    label: 'Requires env-specific config',
    className: 'text-sky-700 dark:text-sky-400',
  },
  blocked_unsafe: {
    label: 'Blocked unsafe command',
    className: 'text-rose-700 dark:text-rose-400',
  },
};

const COLLAPSE_TRANSITION = { duration: 0.18, ease: [0.16, 1, 0.3, 1] as const };

function formatShortTime(ts: string | null): string {
  if (!ts) return 'Unstamped';
  const match = ts.match(/\d{2}:\d{2}(?::\d{2})?/);
  return match ? match[0] : ts;
}

type TimelineTimeRange = 'all' | 'early' | 'late' | 'unstamped';

export function AnalyzerWorkspace({
  logText,
  sourceMeta,
  onLogTextChange,
  onLogFileLoaded,
  onClearLogs,
  activeFixtureId,
  onSelectFixture,
  serviceName,
  onServiceChange,
  timeWindow,
  onTimeWindowChange,
  topN,
  onTopNChange,
  compression,
  redaction,
  clientRedactionEnabled,
  onToggleClientRedaction,
  analysis,
  isAnalyzing,
  error,
  onRunAnalysis,
  benchmark,
  completedStepIds,
  onToggleStep,
  onOpenBenchmarks,
  onOpenRedaction,
}: AnalyzerWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [logViewMode, setLogViewMode] = useState<'raw' | 'condensed'>('raw');
  const [showPatternsDrawer, setShowPatternsDrawer] = useState<boolean>(true);
  const [expandedClusterIds, setExpandedClusterIds] = useState<Set<string>>(
    () => new Set(['CL-01'])
  );
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState<boolean>(false);

  const [timelineSeverity, setTimelineSeverity] = useState<LogSeverity | 'all'>('all');
  const [timelineService, setTimelineService] = useState<string>('all');
  const [timelineRange, setTimelineRange] = useState<TimelineTimeRange>('all');
  const [timelineQuery, setTimelineQuery] = useState('');
  const [expandedTimelineIds, setExpandedTimelineIds] = useState<Set<string>>(
    () => new Set()
  );
  const [expandedCauseIds, setExpandedCauseIds] = useState<Set<string>>(
    () => new Set()
  );
  const [copiedStepId, setCopiedStepId] = useState<string | null>(null);

  const handleSelectedFile = async (file: File) => {
    setUploadError(null);
    const result = await ingestLogFile(file);
    if (!result.ok) {
      setUploadError(result.error);
      return;
    }
    onLogFileLoaded(result.content, result.meta);
    setLogViewMode('raw');
  };

  const toggleCluster = (id: string) => {
    setExpandedClusterIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleTimelineNode = (id: string) => {
    setExpandedTimelineIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleCause = (id: string) => {
    setExpandedCauseIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyCommand = async (id: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedStepId(id);
      setTimeout(() => setCopiedStepId((c) => (c === id ? null : c)), 1500);
    } catch {
      // Clipboard blocked in restricted iframe
    }
  };

  // Prefer server-measured metrics when available (exact Gemini countTokens when configured)
  const effectiveReductionPct =
    analysis?.backendCompression?.tokenReductionPct ?? compression.tokenReductionPct;
  const effectiveIsOverhead =
    analysis?.backendCompression?.isTokenOverhead ?? compression.isTokenOverhead;
  const effectiveRawTokens =
    analysis?.backendCompression?.rawEstimatedTokens ?? compression.rawEstimatedTokens;
  const effectiveCompressedTokens =
    analysis?.backendCompression?.compressedEstimatedTokens ??
    compression.compressedEstimatedTokens;
  const effectiveLlmTokens =
    analysis?.backendCompression?.effectiveLlmTokens ?? compression.effectiveLlmTokens;
  const effectivePayloadMode =
    analysis?.backendCompression?.selectedPayloadMode ?? compression.selectedPayloadMode;
  const effectiveTokenMethod =
    analysis?.backendCompression?.tokenCountMethod ?? compression.tokenCountMethod;
  const effectiveProcessingMs =
    analysis?.backendCompression?.processingTimeMs ?? compression.processingTimeMs;
  const effectiveExactDups =
    analysis?.backendCompression?.exactDuplicatesRemoved ??
    compression.exactDuplicatesRemoved;
  const effectivePhysicalLines =
    analysis?.backendCompression?.physicalLines ?? compression.physicalLines;
  const effectiveNonEmptyLines =
    analysis?.backendCompression?.nonEmptyLines ?? compression.nonEmptyLines;
  const effectiveParsedEntries =
    analysis?.backendCompression?.parsedEntries ?? compression.parsedEntries;

  const tokenMethodShort =
    effectiveTokenMethod === 'gemini_count_tokens'
      ? 'Gemini countTokens'
      : 'Est. (~4 chars/tok)';

  const tokenSummaryLabel =
    effectivePayloadMode === 'sanitized_raw'
      ? `Sanitized raw sent (${effectiveLlmTokens} tok; avoided +${Math.abs(effectiveReductionPct)}% condensed overhead)`
      : `${effectiveReductionPct}% token reduction (${effectiveRawTokens}→${effectiveLlmTokens})`;

  const timelineServices = useMemo(() => {
    const set = new Set<string>();
    for (const node of analysis?.timeline ?? []) {
      if (node.component) set.add(node.component);
    }
    return Array.from(set);
  }, [analysis?.timeline]);

  const filteredTimeline = useMemo(() => {
    const list = analysis?.timeline ?? [];
    const midpoint = Math.ceil(list.length / 2);

    return list.filter((node, idx) => {
      if (timelineSeverity !== 'all' && node.severity !== timelineSeverity) return false;
      if (timelineService !== 'all' && node.component !== timelineService) return false;
      if (timelineRange === 'early' && idx >= midpoint) return false;
      if (timelineRange === 'late' && idx < midpoint) return false;
      if (
        timelineRange === 'unstamped' &&
        node.timestamp.toLowerCase() !== 'unstamped' &&
        node.timestamp !== 'MALFORMED_TS'
      ) {
        return false;
      }
      if (!timelineQuery.trim()) return true;
      const q = timelineQuery.toLowerCase();
      return (
        node.title.toLowerCase().includes(q) ||
        node.summary.toLowerCase().includes(q) ||
        node.component.toLowerCase().includes(q) ||
        node.clusterRef.toLowerCase().includes(q) ||
        node.evidenceSnippet.toLowerCase().includes(q)
      );
    });
  }, [analysis?.timeline, timelineSeverity, timelineService, timelineRange, timelineQuery]);

  const completedCount = (analysis?.nextSteps ?? []).filter((s) =>
    completedStepIds.has(s.id)
  ).length;

  return (
    <div className="space-y-8">
      {/* Header + Sample Incident Fixtures + Severity & Token Optimization Metrics */}
      <section aria-label="Workspace overview and fixtures" className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
              Incident Log Analyzer
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
              Paste raw logs or upload a server log file to parse multi-format entries,
              measure exact token savings or overhead, correlate cross-service chains, and
              separate observed facts from confirmed causes and hypotheses.
            </p>
          </div>

          <div className="flex items-center gap-3 text-xs text-slate-600 dark:text-slate-400 shrink-0">
            <label className="inline-flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={clientRedactionEnabled}
                onChange={(e) => onToggleClientRedaction(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-300 dark:border-slate-700 text-blue-600 focus:ring-blue-500"
              />
              <span>Auto-redact secrets</span>
            </label>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
              ·
            </span>
            <button
              type="button"
              onClick={onOpenRedaction}
              className="inline-flex items-center gap-1 font-mono font-medium text-emerald-700 dark:text-emerald-400 hover:underline tabular-nums whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{redaction.totalRedactions} masked</span>
            </button>
          </div>
        </div>

        {/* Sample Incident Fixture Switcher (5 realistic fixtures) */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400 mr-1">
            Sample incidents:
          </span>
          {INCIDENT_FIXTURES.map((fixture, idx) => {
            const selected = activeFixtureId === fixture.id;
            return (
              <button
                key={fixture.id}
                type="button"
                onClick={() => {
                  setUploadError(null);
                  setTimelineService('all');
                  setTimelineRange('all');
                  onSelectFixture(fixture.id);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                  selected
                    ? 'bg-blue-600 text-white border-blue-500 shadow-xs'
                    : 'bg-white dark:bg-[#0E1525] text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-600 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {idx + 1}. {fixture.name}
              </button>
            );
          })}
        </div>

        {/* Severity Breakdown Strip (Critical / Error / Warning / Info) */}
        <div
          aria-label="Severity summary counts"
          className="grid grid-cols-2 sm:grid-cols-4 gap-3"
        >
          {(
            [
              {
                key: 'critical',
                label: 'Critical',
                value: compression.severityCounts.critical,
                accent: 'text-rose-600 dark:text-rose-400',
              },
              {
                key: 'error',
                label: 'Error',
                value: compression.severityCounts.error,
                accent: 'text-orange-600 dark:text-orange-400',
              },
              {
                key: 'warning',
                label: 'Warning',
                value: compression.severityCounts.warning,
                accent: 'text-amber-600 dark:text-amber-400',
              },
              {
                key: 'info',
                label: 'Info',
                value: compression.severityCounts.info,
                accent: 'text-sky-600 dark:text-sky-400',
              },
            ] as const
          ).map((item) => (
            <div
              key={item.key}
              className="px-4 py-3 rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] flex items-center justify-between gap-2"
            >
              <SeverityMarker severity={item.key} compact />
              <span
                className={`font-mono text-xl font-semibold tabular-nums ${item.accent}`}
              >
                {item.value.toLocaleString()}
              </span>
            </div>
          ))}
        </div>

        {/* Measured Token Optimization & Accurate Line/Event Accounting Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] shadow-[inset_0_1px_0_0_rgba(255,255,255,0.03)] divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800/90">
          <div className="px-4 py-3.5">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              {effectivePayloadMode === 'sanitized_raw'
                ? 'Adaptive Payload (Sanitized Raw)'
                : 'Measured Token Reduction'}
            </div>
            <div
              className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
                effectiveIsOverhead
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-blue-600 dark:text-blue-400'
              }`}
            >
              {effectivePayloadMode === 'sanitized_raw'
                ? `${effectiveLlmTokens.toLocaleString()} tok sent`
                : `-${effectiveReductionPct}%`}
            </div>
            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              Raw {effectiveRawTokens.toLocaleString()} vs condensed{' '}
              {effectiveCompressedTokens.toLocaleString()} · {tokenMethodShort}
            </div>
          </div>

          <div className="px-4 py-3.5">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Line &amp; Event Accounting
            </div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {effectiveParsedEntries.toLocaleString()}{' '}
              {effectiveParsedEntries === 1 ? 'event' : 'events'} ·{' '}
              {compression.condensedPatterns.toLocaleString()} patterns
            </div>
            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              {effectivePhysicalLines.toLocaleString()} physical ·{' '}
              {effectiveNonEmptyLines.toLocaleString()} non-empty · {effectiveExactDups}{' '}
              exact dups
            </div>
          </div>

          <div className="px-4 py-3.5">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Detected Formats &amp; Services
            </div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {Math.max(1, compression.detectedServices.length)}{' '}
              {compression.detectedServices.length === 1 ? 'service' : 'services'}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
              {compression.detectedFormats.length > 0
                ? compression.detectedFormats.join(' · ')
                : 'Awaiting logs'}
            </div>
          </div>

          <div className="px-4 py-3.5">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              Pre-processing &amp; Privacy
            </div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-400">
              {effectiveProcessingMs} ms
            </div>
            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              {redaction.totalRedactions} masked ·{' '}
              {redaction.pseudonymizedCounts.user +
                redaction.pseudonymizedCounts.session +
                redaction.pseudonymizedCounts.trace +
                redaction.pseudonymizedCounts.request}{' '}
              pseudonymized IDs
            </div>
          </div>
        </div>
      </section>

      {/* ===================================================================== */}
      {/* STAGE 1: Input: paste raw logs, which are condensed before LLM call   */}
      {/* ===================================================================== */}
      <section aria-labelledby="input-stage-heading" className="space-y-2.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2
            id="input-stage-heading"
            className="text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Input: paste raw logs, which are condensed before the LLM call
          </h2>
          {sourceMeta && (
            <span className="inline-flex items-center gap-1.5 font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
              <FileText
                className="w-3.5 h-3.5 text-blue-500 dark:text-blue-400"
                aria-hidden="true"
              />
              <span>{sourceMeta.label}</span>
              <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                ·
              </span>
              <span>
                {compression.physicalLines.toLocaleString()} physical /{' '}
                {compression.nonEmptyLines.toLocaleString()} non-empty /{' '}
                {compression.parsedEntries.toLocaleString()} events
              </span>
              <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                ·
              </span>
              <span>{formatBytes(sourceMeta.sizeBytes)}</span>
            </span>
          )}
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] shadow-sm dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.04)] overflow-hidden">
          {/* Window Frame Header */}
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-[#141D32] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5" aria-hidden="true">
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
              </div>
              <span className="text-xs font-semibold tracking-tight text-slate-800 dark:text-slate-100">
                Incident Log Analyzer
              </span>
            </div>

            <div className="flex items-center gap-3">
              <div
                role="tablist"
                aria-label="Log stream view"
                className="inline-flex items-center gap-1 p-0.5 bg-slate-200/80 dark:bg-[#090E1A] border border-slate-200 dark:border-slate-800 rounded-md"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={logViewMode === 'raw'}
                  onClick={() => setLogViewMode('raw')}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    logViewMode === 'raw'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Logs
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={logViewMode === 'condensed'}
                  onClick={() => setLogViewMode('condensed')}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    logViewMode === 'condensed'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Condensed LLM Payload
                </button>
              </div>

              <button
                type="button"
                onClick={() => {
                  setUploadError(null);
                  onClearLogs();
                }}
                disabled={!logText}
                className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-35 transition-colors whitespace-nowrap shrink-0"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear</span>
              </button>
            </div>
          </div>

          {/* Two-Column Input Body */}
          <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            {/* Left: Logs Editor + Drag-and-Drop Zone */}
            <div className="lg:col-span-8 flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="raw-log-textarea"
                  className="text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Logs
                </label>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  Paste directly or drag &amp; drop <code className="font-mono">.log</code>,{' '}
                  <code className="font-mono">.txt</code>,{' '}
                  <code className="font-mono">.json</code>, or{' '}
                  <code className="font-mono">.out</code>
                </span>
              </div>

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragOver(true);
                }}
                onDragLeave={() => setIsDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragOver(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) void handleSelectedFile(file);
                }}
                className={`relative flex-1 rounded-md border transition-colors ${
                  isDragOver
                    ? 'border-blue-500 ring-2 ring-blue-500/20 bg-blue-50/40 dark:bg-blue-950/30'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]'
                }`}
              >
                {isDragOver && (
                  <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center rounded-md bg-blue-600/10 backdrop-blur-[1px]">
                    <div className="px-4 py-2.5 rounded-md border border-blue-500/50 bg-white/95 dark:bg-[#0E1525]/95 text-xs font-semibold text-blue-700 dark:text-blue-300 shadow-sm">
                      Drop log file here to redact and compress
                    </div>
                  </div>
                )}

                {logViewMode === 'raw' ? (
                  <textarea
                    id="raw-log-textarea"
                    value={logText}
                    onChange={(e) => {
                      setUploadError(null);
                      onLogTextChange(e.target.value);
                    }}
                    spellCheck={false}
                    placeholder="2026-12-02 10:14:03 ERROR db timeout after 30s&#10;2026-12-02 10:14:09 WARN retry 3 of 3 payments-api&#10;Traceback (most recent call last):&#10;  File app.py, line 88, in charge"
                    className="w-full h-64 lg:h-72 p-4 font-mono text-xs leading-relaxed bg-transparent text-slate-800 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 resize-y focus:outline-none"
                  />
                ) : (
                  <pre className="w-full h-64 lg:h-72 p-4 font-mono text-xs leading-relaxed text-slate-700 dark:text-slate-200 overflow-auto whitespace-pre-wrap break-words">
                    {compression.selectedPayloadForLlm ||
                      'Paste logs or upload a log file to preview the exact sanitized payload sent to Gemini.'}
                  </pre>
                )}
              </div>
            </div>

            {/* Right: Options Stack (Single Analyze CTA) */}
            <div className="lg:col-span-4 flex flex-col justify-between gap-3">
              <div className="space-y-3">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Options
                </div>

                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".log,.txt,.json,.ndjson,.out,text/plain,application/json"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void handleSelectedFile(file);
                    e.target.value = '';
                  }}
                />

                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="w-full h-11 px-3.5 inline-flex items-center justify-center gap-2 text-xs font-semibold rounded-md border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#141D32]/70 text-slate-800 dark:text-slate-100 hover:border-blue-500 dark:hover:border-blue-500 hover:bg-blue-50/50 dark:hover:bg-blue-950/30 transition-colors whitespace-nowrap focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  <FileUp
                    className="w-4 h-4 text-blue-600 dark:text-blue-400"
                    aria-hidden="true"
                  />
                  <span>Upload .log file</span>
                </button>

                <div className="flex items-center justify-between gap-2 h-10 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090E1A]">
                  <label
                    htmlFor="opt-service"
                    className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0"
                  >
                    Service:
                  </label>
                  <select
                    id="opt-service"
                    value={serviceName}
                    onChange={(e) => onServiceChange(e.target.value)}
                    className="flex-1 min-w-0 text-xs font-mono font-semibold bg-transparent text-slate-900 dark:text-slate-100 focus:outline-none text-right cursor-pointer"
                  >
                    {SERVICE_OPTIONS.map((svc) => (
                      <option
                        key={svc}
                        value={svc}
                        className="bg-white dark:bg-[#0E1525]"
                      >
                        {svc}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex items-center justify-between gap-2 h-10 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090E1A]">
                  <label
                    htmlFor="opt-window"
                    className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0"
                  >
                    Window:
                  </label>
                  <select
                    id="opt-window"
                    value={timeWindow}
                    onChange={(e) => onTimeWindowChange(e.target.value)}
                    className="flex-1 min-w-0 text-xs font-semibold bg-transparent text-slate-900 dark:text-slate-100 focus:outline-none text-right cursor-pointer"
                  >
                    {TIME_WINDOW_OPTIONS.map((w) => (
                      <option
                        key={w}
                        value={w}
                        className="bg-white dark:bg-[#0E1525]"
                      >
                        {w}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex items-center justify-between gap-2 h-10 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090E1A]">
                  <label
                    htmlFor="opt-topn"
                    className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0"
                  >
                    Top patterns:
                  </label>
                  <select
                    id="opt-topn"
                    value={topN}
                    onChange={(e) => onTopNChange(Number(e.target.value))}
                    className="flex-1 min-w-0 text-xs font-mono font-semibold bg-transparent text-slate-900 dark:text-slate-100 focus:outline-none text-right cursor-pointer"
                  >
                    <option value={5} className="bg-white dark:bg-[#0E1525]">
                      Top 5
                    </option>
                    <option value={10} className="bg-white dark:bg-[#0E1525]">
                      Top 10
                    </option>
                    <option value={15} className="bg-white dark:bg-[#0E1525]">
                      Top 15
                    </option>
                  </select>
                </div>
              </div>

              <button
                type="button"
                onClick={onRunAnalysis}
                disabled={!logText.trim() || isAnalyzing}
                className="w-full h-11 px-4 text-sm font-semibold rounded-md bg-blue-600 hover:bg-blue-500 active:bg-blue-700 text-white shadow-sm shadow-blue-950/30 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-[#0E1525]"
              >
                {isAnalyzing ? 'Analyzing incident...' : 'Analyze incident'}
              </button>
            </div>
          </div>

          {/* Service Mismatch, Edge-Case, Token Overhead, or Upload Validation Notices */}
          {(uploadError ||
            compression.serviceMismatch ||
            compression.edgeCases.length > 0 ||
            compression.isTokenOverhead) && (
            <div className="px-5 pb-4 space-y-2">
              {uploadError && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 p-3 rounded-md border border-rose-500/35 bg-rose-500/10 text-xs text-rose-800 dark:text-rose-200"
                >
                  <AlertCircle
                    className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400"
                    aria-hidden="true"
                  />
                  <span>{uploadError}</span>
                </div>
              )}

              {compression.serviceMismatch && (
                <div
                  role="status"
                  className="flex items-start gap-2.5 p-3 rounded-md border border-amber-500/40 bg-amber-500/10 text-xs text-amber-900 dark:text-amber-200"
                >
                  <AlertTriangle
                    className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400"
                    aria-hidden="true"
                  />
                  <span>
                    <strong>Service mismatch detected:</strong>{' '}
                    {compression.serviceMismatch.message}
                  </span>
                </div>
              )}

              {compression.isTokenOverhead && (
                <div className="flex items-start gap-2 p-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 text-xs text-amber-900 dark:text-amber-200">
                  <AlertTriangle
                    className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400"
                    aria-hidden="true"
                  />
                  <span>
                    <strong>
                      Adaptive payload fallback (avoided +{Math.abs(effectiveReductionPct)}%
                      condensed overhead):
                    </strong>{' '}
                    Condensed headers would use {effectiveCompressedTokens} tokens vs{' '}
                    {effectiveRawTokens} raw sanitized tokens ({tokenMethodShort}). Sending
                    the smaller sanitized raw logs directly to Gemini while preserving full
                    diagnostic evidence.
                  </span>
                </div>
              )}

              {compression.timezoneAudit.qualificationNote && (
                <div className="flex items-start gap-2 p-2.5 rounded-md border border-sky-500/30 bg-sky-500/10 text-xs text-sky-900 dark:text-sky-200">
                  <AlertCircle
                    className="w-4 h-4 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400"
                    aria-hidden="true"
                  />
                  <span>
                    <strong>Timezone qualification:</strong>{' '}
                    {compression.timezoneAudit.qualificationNote}
                  </span>
                </div>
              )}

              {compression.edgeCases.length > 0 && (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                  {compression.edgeCases.map((notice) => (
                    <span key={notice.code} title={notice.detail}>
                      <strong className="text-slate-800 dark:text-slate-200">
                        {notice.title}
                      </strong>{' '}
                      <span className="font-mono text-[11px] tabular-nums">
                        ({notice.count})
                      </span>
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Caption Footer + Expandable Top N Unique Patterns Table */}
          <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800/90 bg-slate-50/80 dark:bg-[#141D32]/60 flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-600 dark:text-slate-300">
              Before the LLM: deduplicate, group repeated errors, preserve original evidence
              &amp; stack traces
            </span>

            <button
              type="button"
              onClick={() => setShowPatternsDrawer((v) => !v)}
              aria-expanded={showPatternsDrawer}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              {showPatternsDrawer ? (
                <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                Top {compression.topClusters.length} unique patterns (counts, first &amp;
                last seen)
              </span>
            </button>
          </div>

          <AnimatePresence initial={false}>
            {showPatternsDrawer && compression.topClusters.length > 0 && (
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={COLLAPSE_TRANSITION}
                className="border-t border-slate-200 dark:border-slate-800/90 overflow-x-auto"
              >
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-[#090E1A] text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 px-4 whitespace-nowrap">Cluster</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Service</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Severity</th>
                      <th className="py-2.5 px-3 text-right whitespace-nowrap">Count</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">First Seen</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Last Seen</th>
                      <th className="py-2.5 px-4">Normalized Pattern &amp; Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
                    {compression.topClusters.map((cluster) => {
                      const isOpen = expandedClusterIds.has(cluster.clusterId);
                      return (
                        <tr
                          key={cluster.clusterId}
                          onClick={() => toggleCluster(cluster.clusterId)}
                          className="cursor-pointer hover:bg-slate-50 dark:hover:bg-[#141D32]/60 align-top transition-colors"
                        >
                          <td className="py-2.5 px-4 font-mono font-semibold text-slate-800 dark:text-slate-200 whitespace-nowrap">
                            <span className="inline-flex items-center gap-1">
                              {isOpen ? (
                                <ChevronDown
                                  className="w-3.5 h-3.5 text-slate-400"
                                  aria-hidden="true"
                                />
                              ) : (
                                <ChevronRight
                                  className="w-3.5 h-3.5 text-slate-400"
                                  aria-hidden="true"
                                />
                              )}
                              {cluster.clusterId}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-300 whitespace-nowrap">
                            {cluster.service}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <SeverityMarker severity={cluster.severity} compact />
                          </td>
                          <td className="py-2.5 px-3 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-white whitespace-nowrap">
                            {cluster.count}×
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {formatShortTime(cluster.firstSeen)}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {formatShortTime(cluster.lastSeen)}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                            <div className="break-words">{cluster.template}</div>
                            {isOpen && (
                              <div className="mt-2.5 space-y-2">
                                <div className="p-2.5 rounded bg-slate-100/80 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800">
                                  <div className="text-[10px] font-sans font-semibold text-slate-500 dark:text-slate-400 mb-1">
                                    Representative original log (L{cluster.sampleLineNumbers[0]})
                                    {cluster.exactDuplicateCount > 0
                                      ? ` · ${cluster.exactDuplicateCount} exact duplicates`
                                      : ''}
                                  </div>
                                  <div className="break-all text-slate-800 dark:text-slate-200">
                                    {cluster.representativeLog}
                                  </div>
                                </div>
                                {cluster.distinctStackTraces.map((trace, tIdx) => (
                                  <pre
                                    key={tIdx}
                                    className="p-3 rounded bg-slate-950 text-slate-200 border border-slate-800 text-[11px] overflow-x-auto whitespace-pre"
                                  >
                                    {trace}
                                  </pre>
                                ))}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </section>

      {/* ===================================================================== */}
      {/* STAGE 2: Output: timeline, confirmed & possible causes, next steps    */}
      {/* ===================================================================== */}
      <section aria-labelledby="output-stage-heading" className="space-y-2.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2
            id="output-stage-heading"
            className="text-sm font-semibold text-slate-900 dark:text-slate-100"
          >
            Output: a timeline, ranked root causes and next steps
          </h2>

          {analysis && (
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span
                className={
                  effectiveIsOverhead
                    ? 'text-amber-600 dark:text-amber-400 font-semibold'
                    : 'text-blue-600 dark:text-blue-400 font-semibold'
                }
              >
                {tokenSummaryLabel}
              </span>
              <span aria-hidden="true">·</span>
              <span>{tokenMethodShort}</span>
              <span aria-hidden="true">·</span>
              <span>{effectiveProcessingMs} ms</span>
              {benchmark && (
                <>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={onOpenBenchmarks}
                    className="font-semibold text-emerald-700 dark:text-emerald-400 hover:underline"
                  >
                    Planted root causes: {benchmark.detectedCount} of{' '}
                    {benchmark.totalPlanted} detected
                  </button>
                </>
              )}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] shadow-sm dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.04)] overflow-hidden">
          {/* Window Frame Header */}
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-[#141D32] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5" aria-hidden="true">
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
                <span className="w-2.5 h-2.5 rounded-full bg-slate-300 dark:bg-slate-700" />
              </div>
              <span className="text-xs font-semibold tracking-tight text-slate-800 dark:text-slate-100">
                Incident Log Analyzer · Result
              </span>
              {analysis && (
                <>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                    /
                  </span>
                  <SeverityMarker severity={analysis.estimatedSeverity} compact />
                </>
              )}
            </div>

            {analysis && (
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300 truncate max-w-md">
                {analysis.incidentTitle}
              </span>
            )}
          </div>

          {/* Result States */}
          {isAnalyzing ? (
            <div
              aria-busy="true"
              className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 animate-pulse"
            >
              <div className="lg:col-span-6 space-y-4">
                <div className="h-4 w-36 bg-slate-200 dark:bg-slate-800 rounded" />
                {[1, 2, 3, 4].map((n) => (
                  <div
                    key={n}
                    className="h-14 w-full bg-slate-100 dark:bg-slate-800/70 rounded"
                  />
                ))}
              </div>
              <div className="lg:col-span-6 space-y-4">
                <div className="h-4 w-36 bg-slate-200 dark:bg-slate-800 rounded" />
                {[1, 2, 3].map((n) => (
                  <div
                    key={n}
                    className="h-16 w-full bg-slate-100 dark:bg-slate-800/70 rounded"
                  />
                ))}
              </div>
            </div>
          ) : error ? (
            <div
              role="alert"
              className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
            >
              <div className="flex items-start gap-3">
                <AlertCircle
                  className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5"
                  aria-hidden="true"
                />
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-slate-900 dark:text-white">
                    Analysis request could not complete
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{error}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={onRunAnalysis}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-500 text-white whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Retry analysis</span>
              </button>
            </div>
          ) : !analysis ? (
            <div className="p-10 text-center space-y-2.5">
              <p className="text-sm font-semibold text-slate-800 dark:text-slate-100">
                Awaiting incident analysis
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-lg mx-auto leading-relaxed">
                Click <strong>Analyze incident</strong> in the Options panel above to send
                the backend-condensed, redacted summary ({tokenSummaryLabel}) to Gemini and
                separate observed facts, confirmed causes, ranked hypotheses, missing
                evidence, and P0–P2 debugging steps.
              </p>
            </div>
          ) : (
            <div className="p-5 space-y-6">
              {/* Sparse-log Coverage Limitation Guard */}
              {analysis.evidenceLimitationNote && (
                <div
                  role="status"
                  className="flex items-start gap-2.5 p-3.5 rounded-md border border-amber-500/35 bg-amber-500/10 text-xs text-amber-900 dark:text-amber-200"
                >
                  <AlertTriangle
                    className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400"
                    aria-hidden="true"
                  />
                  <span>{analysis.evidenceLimitationNote}</span>
                </div>
              )}

              {/* Executive Summary + Section 1 (Observed Facts) & Section 2 (Confirmed Causes) */}
              <div className="pb-5 border-b border-slate-200 dark:border-slate-800/90 space-y-4">
                <div className="flex flex-col md:flex-row md:items-start justify-between gap-3">
                  <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed max-w-3xl">
                    {analysis.executiveSummary}
                  </p>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400 shrink-0">
                    Scope: {analysis.impactScope}
                  </span>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {/* 1. Observed Facts */}
                  <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#070B14] p-4 space-y-2">
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                      1. Observed Facts (Directly Witnessed in Logs)
                    </h3>
                    {analysis.observedFacts.length > 0 ? (
                      <ul className="list-disc pl-4 space-y-1 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                        {analysis.observedFacts.map((fact, idx) => (
                          <li key={idx}>{fact}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        No structured facts returned.
                      </p>
                    )}
                  </div>

                  {/* 2. Confirmed Causes (Only directly proven) */}
                  <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 dark:bg-[#070B14] p-4 space-y-2">
                    <h3 className="text-xs font-semibold text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>2. Confirmed Causes (Directly Proven by Logs)</span>
                    </h3>
                    {analysis.confirmedCauses.length > 0 ? (
                      <div className="space-y-2.5">
                        {analysis.confirmedCauses.map((cc) => (
                          <div
                            key={cc.id}
                            className="p-2.5 rounded border border-emerald-500/25 bg-white/80 dark:bg-[#0E1525] space-y-1 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-slate-900 dark:text-white">
                                {cc.title}
                              </span>
                              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {cc.affectedComponent}
                              </span>
                            </div>
                            <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                              {cc.explanation}
                            </p>
                            <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                              Direct evidence: {cc.directEvidence.join(' · ')}
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                        No root cause is unambiguously confirmed from the supplied logs
                        alone. Review possible hypotheses and missing evidence below before
                        declaring root cause.
                      </p>
                    )}
                  </div>
                </div>
              </div>

              {/* Cross-Service Correlation Panel */}
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#070B14] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <GitBranch
                      className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0"
                      aria-hidden="true"
                    />
                    <span>Cross-Service Correlation</span>
                  </h3>
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {compression.crossServiceCorrelation.status === 'single_service_only'
                      ? 'Single-service only (multi-service correlation not performed)'
                      : `${compression.crossServiceCorrelation.detectedServices.length} services detected · ${compression.crossServiceCorrelation.correlatedChains.length} correlated chain(s)`}
                  </span>
                </div>

                <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {analysis.crossServiceSummary}
                </p>

                {compression.crossServiceCorrelation.observedSequences.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      Observed chronological sequences (backed by direct shared IDs — correlation, not proven dependency):
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-blue-700 dark:text-blue-300">
                      {compression.crossServiceCorrelation.observedSequences.map((seq, idx) => (
                        <span
                          key={idx}
                          className="px-2.5 py-1 rounded border border-blue-500/30 bg-blue-500/10"
                        >
                          {seq}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {compression.crossServiceCorrelation.correlatedChains.length > 0 && (
                  <div className="space-y-2">
                    {compression.crossServiceCorrelation.correlatedChains.slice(0, 3).map(
                      (chain) => (
                        <div
                          key={`${chain.correlationType}-${chain.correlationId}`}
                          className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1525] space-y-1.5 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                                {chain.correlationType === 'trace_id'
                                  ? 'Trace ID'
                                  : chain.correlationType === 'request_id'
                                  ? 'Request ID'
                                  : 'Temporal Window'}
                                : {chain.correlationId}
                              </span>
                              <span
                                className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                                  chain.evidenceBasis === 'direct_id_correlation'
                                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                    : 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                                }`}
                              >
                                {chain.evidenceBasis === 'direct_id_correlation'
                                  ? 'Direct ID evidence'
                                  : 'Temporal correlation only'}
                              </span>
                            </div>
                            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {chain.services.join(' → ')} ({chain.eventCount} events)
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-600 dark:text-slate-400">
                            {chain.causationNote}
                          </p>
                          <div className="space-y-1 pt-1 border-t border-slate-100 dark:border-slate-800/80 font-mono text-[11px]">
                            {chain.events.slice(0, 5).map((ev, eIdx) => (
                              <div
                                key={eIdx}
                                className="flex items-start gap-2 text-slate-700 dark:text-slate-300"
                              >
                                <span className="text-slate-400 shrink-0 tabular-nums">
                                  L{ev.lineNumber} {ev.timestamp}
                                </span>
                                <span className="text-blue-600 dark:text-blue-400 shrink-0">
                                  [{ev.service}]
                                </span>
                                <span className="truncate">{ev.message}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )
                    )}
                  </div>
                )}
              </div>

              {/* Two-Column Output Split: Left Incident Timeline | Right Hypotheses + Missing Evidence + Steps */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                {/* LEFT COLUMN: Collapsible Vertical Incident Timeline with Severity, Service & Time Range Filters */}
                <div className="lg:col-span-6 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Incident timeline
                    </h3>
                    <div className="flex items-center gap-2 text-xs">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedTimelineIds(
                            new Set(analysis.timeline.map((t) => t.id))
                          )
                        }
                        className="text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white whitespace-nowrap"
                      >
                        Expand all
                      </button>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <button
                        type="button"
                        onClick={() => setExpandedTimelineIds(new Set())}
                        className="text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white whitespace-nowrap"
                      >
                        Collapse all
                      </button>
                    </div>
                  </div>

                  {/* Timeline Filters: Severity + Service + Time Range + Search */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1 flex-wrap">
                        {(['all', 'critical', 'error', 'warning', 'info'] as const).map(
                          (sev) => (
                            <button
                              key={sev}
                              type="button"
                              onClick={() => setTimelineSeverity(sev)}
                              className={`px-2 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                                timelineSeverity === sev
                                  ? 'bg-blue-600 text-white'
                                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                              }`}
                            >
                              {sev === 'all'
                                ? 'All'
                                : sev.charAt(0).toUpperCase() + sev.slice(1)}
                            </button>
                          )
                        )}
                      </div>

                      <div className="relative">
                        <Search
                          className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                          aria-hidden="true"
                        />
                        <input
                          type="search"
                          value={timelineQuery}
                          onChange={(e) => setTimelineQuery(e.target.value)}
                          placeholder="Filter timeline..."
                          aria-label="Filter timeline events"
                          className="w-36 h-7 pl-7 pr-2 text-xs bg-slate-50 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800 rounded text-slate-800 dark:text-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <select
                        aria-label="Filter timeline by service"
                        value={timelineService}
                        onChange={(e) => setTimelineService(e.target.value)}
                        className="h-7 px-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14] font-mono text-[11px] text-slate-700 dark:text-slate-200"
                      >
                        <option value="all">All services</option>
                        {timelineServices.map((svc) => (
                          <option key={svc} value={svc}>
                            {svc}
                          </option>
                        ))}
                      </select>

                      <select
                        aria-label="Filter timeline by time range"
                        value={timelineRange}
                        onChange={(e) =>
                          setTimelineRange(e.target.value as TimelineTimeRange)
                        }
                        className="h-7 px-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14] text-[11px] text-slate-700 dark:text-slate-200"
                      >
                        <option value="all">Full time window</option>
                        <option value="early">Early incident half</option>
                        <option value="late">Late incident half</option>
                        <option value="unstamped">Unstamped / malformed only</option>
                      </select>
                    </div>
                  </div>

                  {/* Connected Vertical Rail */}
                  <div className="rounded-md border border-slate-200 dark:border-slate-800/90 bg-slate-50/50 dark:bg-[#070B14] p-4">
                    {filteredTimeline.length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
                        No timeline events match the active filters.
                      </div>
                    ) : (
                      <ol className="relative space-y-1">
                        {filteredTimeline.map((node, index) => {
                          const isOpen = expandedTimelineIds.has(node.id);
                          const isLast = index === filteredTimeline.length - 1;
                          return (
                            <li key={node.id} className="relative pl-6 pb-3 last:pb-0">
                              {!isLast && (
                                <span
                                  aria-hidden="true"
                                  className="absolute left-[5px] top-3.5 bottom-0 w-px bg-slate-300 dark:bg-slate-700/80"
                                />
                              )}
                              <span
                                aria-hidden="true"
                                className={`absolute left-0 top-2 w-2.5 h-2.5 rounded-full ring-4 ${TIMELINE_NODE_COLOR[node.severity]}`}
                              />

                              <button
                                type="button"
                                onClick={() => toggleTimelineNode(node.id)}
                                aria-expanded={isOpen}
                                className="w-full text-left rounded-md px-2.5 py-2 hover:bg-white dark:hover:bg-[#141D32]/80 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                              >
                                <div className="flex items-start justify-between gap-2">
                                  <div className="min-w-0">
                                    <div className="flex flex-wrap items-center gap-2 text-xs">
                                      <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                                        {node.timestamp}
                                      </span>
                                      <SeverityMarker severity={node.severity} compact />
                                      <span className="font-mono text-[11px] text-blue-600 dark:text-blue-400">
                                        {node.component}
                                      </span>
                                      <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                                        {node.occurrenceCount}×
                                      </span>
                                    </div>
                                    <div className="mt-1 text-sm font-medium text-slate-800 dark:text-slate-100">
                                      {node.title}
                                    </div>
                                  </div>
                                  <span className="mt-1 text-slate-400 shrink-0">
                                    {isOpen ? (
                                      <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                                    )}
                                  </span>
                                </div>
                              </button>

                              <AnimatePresence initial={false}>
                                {isOpen && (
                                  <motion.div
                                    initial={{ opacity: 0, y: -4 }}
                                    animate={{ opacity: 1, y: 0 }}
                                    exit={{ opacity: 0, y: -4 }}
                                    transition={COLLAPSE_TRANSITION}
                                    className="mt-2 ml-2.5 pl-3 space-y-2 text-xs border-l border-slate-200 dark:border-slate-800"
                                  >
                                    <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                                      {node.summary}
                                    </p>
                                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                      <span>Cluster: {node.clusterRef}</span>
                                      {node.relatedEvents.length > 0 && (
                                        <>
                                          <span aria-hidden="true">·</span>
                                          <span>
                                            Related: {node.relatedEvents.join(', ')}
                                          </span>
                                        </>
                                      )}
                                    </div>
                                    {node.evidenceSnippet && (
                                      <pre className="p-2.5 rounded bg-white dark:bg-[#0E1525] border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words">
                                        {node.evidenceSnippet}
                                      </pre>
                                    )}
                                    {node.stackTrace && (
                                      <pre className="p-2.5 rounded bg-slate-950 text-slate-200 border border-slate-800 font-mono text-[11px] overflow-x-auto whitespace-pre">
                                        {node.stackTrace}
                                      </pre>
                                    )}
                                  </motion.div>
                                )}
                              </AnimatePresence>
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </div>
                </div>

                {/* RIGHT COLUMN: Section 3 (Possible Hypotheses) + Section 4 (Missing Evidence) + Section 5 (P0-P2 Steps) */}
                <div className="lg:col-span-6 space-y-6">
                  {/* 3. Possible Root-Cause Hypotheses */}
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                        3. Possible root-cause hypotheses
                      </h3>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        Qualitative confidence with rationale
                      </span>
                    </div>

                    <div className="space-y-2.5">
                      {analysis.rootCauses.map((rc) => {
                        const isTop = rc.rank === 1;
                        const isOpen = expandedCauseIds.has(rc.id) || isTop;
                        return (
                          <article
                            key={rc.id}
                            className={`rounded-md border p-4 transition-colors ${
                              isTop
                                ? 'border-blue-500/50 dark:border-blue-500/45 bg-blue-50/40 dark:bg-[#141D32]'
                                : 'border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#070B14]'
                            }`}
                          >
                            <button
                              type="button"
                              onClick={() => toggleCause(rc.id)}
                              aria-expanded={isOpen}
                              className="w-full text-left flex items-start justify-between gap-3 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                            >
                              <div className="space-y-1.5 min-w-0">
                                <div className="text-sm font-semibold text-slate-900 dark:text-white">
                                  {rc.rank}. {rc.title}
                                </div>
                                <div className="flex flex-wrap items-center gap-2">
                                  <ConfidenceMarker confidence={rc.confidence} />
                                  <span
                                    aria-hidden="true"
                                    className="text-slate-300 dark:text-slate-700"
                                  >
                                    ·
                                  </span>
                                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                    {rc.affectedComponent}
                                  </span>
                                </div>
                              </div>
                              <span className="mt-0.5 text-slate-400 shrink-0">
                                {isOpen ? (
                                  <ChevronDown className="w-4 h-4" aria-hidden="true" />
                                ) : (
                                  <ChevronRight className="w-4 h-4" aria-hidden="true" />
                                )}
                              </span>
                            </button>

                            <AnimatePresence initial={false}>
                              {isOpen && (
                                <motion.div
                                  initial={{ opacity: 0, y: -4 }}
                                  animate={{ opacity: 1, y: 0 }}
                                  exit={{ opacity: 0, y: -4 }}
                                  transition={COLLAPSE_TRANSITION}
                                  className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800/90 space-y-3 text-xs leading-relaxed"
                                >
                                  <p className="text-slate-700 dark:text-slate-200">
                                    {rc.summary}
                                  </p>
                                  <p className="text-slate-600 dark:text-slate-300">
                                    <strong className="text-slate-800 dark:text-slate-100">
                                      Confidence rationale:
                                    </strong>{' '}
                                    {rc.confidenceRationale}
                                  </p>
                                  <p className="text-slate-600 dark:text-slate-400">
                                    <strong className="text-slate-800 dark:text-slate-200">
                                      Proposed mechanism:
                                    </strong>{' '}
                                    {rc.mechanism}
                                  </p>

                                  {rc.supportingEvidence.length > 0 && (
                                    <div className="space-y-1">
                                      <div className="font-semibold text-emerald-700 dark:text-emerald-400">
                                        Supporting evidence
                                      </div>
                                      <ul className="list-disc pl-4 space-y-0.5 text-slate-600 dark:text-slate-300">
                                        {rc.supportingEvidence.map((item, i) => (
                                          <li key={i}>{item}</li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}

                                  {rc.missingEvidence.length > 0 && (
                                    <div className="space-y-1">
                                      <div className="font-semibold text-amber-700 dark:text-amber-400">
                                        Missing evidence needed to confirm
                                      </div>
                                      <ul className="list-disc pl-4 space-y-0.5 text-slate-600 dark:text-slate-400">
                                        {rc.missingEvidence.map((item, i) => (
                                          <li key={i}>{item}</li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}
                                </motion.div>
                              )}
                            </AnimatePresence>
                          </article>
                        );
                      })}
                    </div>
                  </div>

                  {/* 4. Incident-Wide Missing Evidence */}
                  {analysis.missingEvidence.length > 0 && (
                    <div className="rounded-md border border-amber-500/30 bg-amber-500/5 dark:bg-[#070B14] p-4 space-y-2">
                      <h3 className="text-xs font-semibold text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                        <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        <span>4. Missing Evidence &amp; Telemetry Gaps</span>
                      </h3>
                      <ul className="list-disc pl-4 space-y-1 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                        {analysis.missingEvidence.map((gap, idx) => (
                          <li key={idx}>{gap}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* 5. Recommended Investigation Steps (P0 / P1 / P2 + Safety Classification) */}
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                          5. Recommended investigation steps
                        </h3>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          Read-only triage steps — engineer review required before execution
                        </p>
                      </div>
                      <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                        {completedCount} of {analysis.nextSteps.length} checked
                      </span>
                    </div>

                    <div className="rounded-md border border-slate-200 dark:border-slate-800/90 divide-y divide-slate-200 dark:divide-slate-800/80 bg-slate-50/50 dark:bg-[#070B14]">
                      {analysis.nextSteps.map((step) => {
                        const checked = completedStepIds.has(step.id);
                        const safety = SAFETY_META[step.safetyClassification];
                        return (
                          <div key={step.id} className="p-3.5 space-y-2">
                            <div className="flex items-start gap-2.5">
                              <button
                                type="button"
                                onClick={() => onToggleStep(step.id)}
                                aria-pressed={checked}
                                aria-label={`Toggle step: ${step.action}`}
                                className="mt-0.5 text-slate-500 dark:text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                              >
                                {checked ? (
                                  <CheckSquare className="w-4 h-4 text-emerald-500 dark:text-emerald-400" />
                                ) : (
                                  <Square className="w-4 h-4" />
                                )}
                              </button>

                              <div className="min-w-0 flex-1 space-y-1.5">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span
                                    className={`inline-flex items-center px-1.5 py-0.5 font-mono text-[10px] font-bold rounded border ${PRIORITY_STYLE[step.priority]}`}
                                  >
                                    {step.priority}
                                  </span>
                                  <span
                                    className={`font-mono text-[11px] font-medium ${safety.className}`}
                                  >
                                    {safety.label}
                                  </span>
                                </div>

                                <div
                                  className={`text-sm font-medium leading-snug ${
                                    checked
                                      ? 'line-through text-slate-400 dark:text-slate-500'
                                      : 'text-slate-900 dark:text-slate-100'
                                  }`}
                                >
                                  {step.action}
                                </div>

                                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                                  <strong className="text-slate-800 dark:text-slate-200">
                                    Why it matters:
                                  </strong>{' '}
                                  {step.rationale}
                                </p>

                                {step.supportingEvidence && (
                                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                                    Evidence: {step.supportingEvidence}
                                  </div>
                                )}

                                {step.commandBlockedForSafety ? (
                                  <div className="flex items-start gap-2 p-2.5 rounded border border-rose-500/35 bg-rose-500/10 text-[11px] text-rose-800 dark:text-rose-200">
                                    <ShieldAlert
                                      className="w-3.5 h-3.5 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400"
                                      aria-hidden="true"
                                    />
                                    <span>{step.safetyNote}</span>
                                  </div>
                                ) : (
                                  step.commandOrQuery && (
                                    <div className="space-y-1">
                                      <div className="relative rounded bg-slate-950 border border-slate-800 p-2.5 pr-24">
                                        <code className="block font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all">
                                          {step.commandOrQuery}
                                        </code>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            handleCopyCommand(step.id, step.commandOrQuery!)
                                          }
                                          className="absolute top-1.5 right-1.5 inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-medium rounded bg-slate-800 hover:bg-slate-700 text-slate-200 whitespace-nowrap"
                                        >
                                          {copiedStepId === step.id ? (
                                            <>
                                              <Check
                                                className="w-3 h-3 text-emerald-400"
                                                aria-hidden="true"
                                              />
                                              <span>Copied</span>
                                            </>
                                          ) : (
                                            <>
                                              <Copy className="w-3 h-3" aria-hidden="true" />
                                              <span>Review &amp; copy</span>
                                            </>
                                          )}
                                        </button>
                                      </div>
                                      <div className="text-[11px] text-amber-700 dark:text-amber-400">
                                        Review required: {step.safetyNote}
                                      </div>
                                    </div>
                                  )
                                )}

                                {step.expectedSignal && (
                                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                                    <strong className="text-slate-700 dark:text-slate-300">
                                      Expected result:
                                    </strong>{' '}
                                    {step.expectedSignal}
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
