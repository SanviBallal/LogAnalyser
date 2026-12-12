import { AlertTriangle, Info, ShieldAlert, XCircle } from 'lucide-react';
import type { ConfidenceLevel, LogSeverity } from '../types/incident.ts';

interface SeverityMarkerProps {
  severity: LogSeverity;
  compact?: boolean;
}

const SEVERITY_CONFIG: Record<
  LogSeverity,
  {
    label: string;
    containerClass: string;
    Icon: typeof ShieldAlert;
  }
> = {
  critical: {
    label: 'CRITICAL',
    containerClass:
      'text-rose-700 bg-rose-500/10 border-rose-500/25 dark:text-rose-300 dark:bg-rose-500/15 dark:border-rose-500/35',
    Icon: ShieldAlert,
  },
  error: {
    label: 'ERROR',
    containerClass:
      'text-orange-700 bg-orange-500/10 border-orange-500/25 dark:text-orange-300 dark:bg-orange-500/15 dark:border-orange-500/35',
    Icon: XCircle,
  },
  warning: {
    label: 'WARN',
    containerClass:
      'text-amber-800 bg-amber-500/12 border-amber-500/30 dark:text-amber-300 dark:bg-amber-500/15 dark:border-amber-500/35',
    Icon: AlertTriangle,
  },
  info: {
    label: 'INFO',
    containerClass:
      'text-sky-700 bg-sky-500/10 border-sky-500/25 dark:text-sky-300 dark:bg-sky-500/15 dark:border-sky-500/30',
    Icon: Info,
  },
};

/**
 * High-contrast, color-blind-safe severity badge: pairs semantic hue, subtle
 * rectangular 4px border frame, geometric icon, and explicit label.
 */
export function SeverityMarker({ severity, compact = false }: SeverityMarkerProps) {
  const { label, containerClass, Icon } = SEVERITY_CONFIG[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 font-mono font-semibold tracking-wide rounded border whitespace-nowrap shrink-0 ${
        compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      } ${containerClass}`}
    >
      <Icon
        className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'}
        aria-hidden="true"
      />
      <span>{label}</span>
    </span>
  );
}

interface ConfidenceMarkerProps {
  confidence: ConfidenceLevel;
}

const CONFIDENCE_CONFIG: Record<
  ConfidenceLevel,
  { label: string; textClass: string; activeSegments: number; segmentClass: string }
> = {
  high: {
    label: 'High triage confidence',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    activeSegments: 3,
    segmentClass: 'bg-emerald-500 dark:bg-emerald-400',
  },
  medium: {
    label: 'Medium triage confidence',
    textClass: 'text-amber-700 dark:text-amber-400',
    activeSegments: 2,
    segmentClass: 'bg-amber-500 dark:bg-amber-400',
  },
  low: {
    label: 'Low triage confidence',
    textClass: 'text-slate-600 dark:text-slate-400',
    activeSegments: 1,
    segmentClass: 'bg-slate-400 dark:bg-slate-500',
  },
};

/**
 * Qualitative confidence ranking indicator — intentionally avoids uncalibrated
 * numeric percentages that could imply statistical validation.
 */
export function ConfidenceMarker({ confidence }: ConfidenceMarkerProps) {
  const { label, textClass, activeSegments, segmentClass } =
    CONFIDENCE_CONFIG[confidence];
  return (
    <div
      className="inline-flex items-center gap-2 whitespace-nowrap shrink-0"
      title="Qualitative triage confidence based on available logs (uncalibrated)"
    >
      <span className={`text-xs font-semibold ${textClass}`}>{label}</span>
      <span className="inline-flex items-center gap-0.5" aria-hidden="true">
        {[1, 2, 3].map((idx) => (
          <span
            key={idx}
            className={`w-2.5 h-1.5 rounded-[1px] ${
              idx <= activeSegments
                ? segmentClass
                : 'bg-slate-200 dark:bg-slate-800'
            }`}
          />
        ))}
      </span>
    </div>
  );
}
