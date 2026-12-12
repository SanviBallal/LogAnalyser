import type {
  ConfidenceLevel,
  ConfirmedCause,
  DebuggingStep,
  IncidentAnalysis,
  LogSeverity,
  RootCauseHypothesis,
  SafetyClassification,
  StepPriority,
} from '../types/incident.ts';

/**
 * Patterns for destructive, privileged, or unsafe shell/SQL commands that should
 * never be recommended as copy-pasteable commands during an outage.
 */
const UNSAFE_COMMAND_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'recursive file deletion', regex: /\brm\s+-[a-z]*r[a-z]*f|\brm\s+-rf\b/i },
  {
    label: 'destructive SQL statement',
    regex: /\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from\s+\w+\s*(?:;|$))/i,
  },
  { label: 'insecure permissions change', regex: /\bchmod\s+(?:-R\s+)?777\b/i },
  { label: 'remote script pipe execution', regex: /\b(?:curl|wget)[^|\n]*\|\s*(?:ba)?sh\b/i },
  {
    label: 'forced process/node termination',
    regex: /\b(?:kill\s+-9|killall\s+-9|shutdown|reboot|mkfs|dd\s+if=)\b/i,
  },
  {
    label: 'destructive Kubernetes deletion',
    regex: /\bkubectl\s+delete\s+(?:ns|namespace|deployment|statefulset|pv|pvc)\b/i,
  },
  {
    label: 'disabled TLS verification',
    regex: /\b(?:curl\s+[^\n]*-k\b|--insecure\b|NODE_TLS_REJECT_UNAUTHORIZED=0)\b/i,
  },
];

const ELEVATED_PERMISSION_REGEX =
  /\b(?:kubectl|psql|pg_stat|systemctl|journalctl|sudo|docker\s+exec|crictl|netstat|ss\s+-|lsof|strace|tcpdump|nginx\s+-T|dmesg)\b/i;

const ENV_CONFIG_REGEX =
  /<[A-Z0-9_-]+>|\$\{?[A-Z0-9_]+\}?|--namespace\b|-n\s+\S+|\bYOUR_[A-Z0-9_]+\b/i;

const UNSUPPORTED_NO_CASCADE_REGEX =
  /\b(?:no\s+cascading\s+failures?(?:\s+(?:occurred|were\s+observed|detected))?|no\s+broader\s+impact|isolated\s+single\s+event\s+with\s+no\s+downstream\s+impact)\b/gi;

const FALSE_MULTI_SERVICE_SUCCESS_REGEX =
  /\b(?:multi-?service\s+(?:correlation|analysis)\s+(?:succeeded|completed\s+successfully|confirmed)|cross-?service\s+causation\s+(?:confirmed|proven))\b/gi;

const CONFIDENCE_ORDER: Record<ConfidenceLevel, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

const PRIORITY_ORDER: Record<StepPriority, number> = {
  P0: 0,
  P1: 1,
  P2: 2,
};

export function normalizeSeverity(val: unknown): LogSeverity {
  const s = String(val ?? '').toLowerCase();
  if (s === 'critical' || s === 'error' || s === 'warning' || s === 'info') {
    return s;
  }
  return 'error';
}

export function normalizeConfidence(val: unknown): ConfidenceLevel {
  const c = String(val ?? '').toLowerCase();
  if (c === 'high' || c === 'medium' || c === 'low') {
    return c;
  }
  return 'medium';
}

export function normalizePriority(val: unknown, fallbackIdx: number): StepPriority {
  if (typeof val === 'string') {
    const upper = val.trim().toUpperCase();
    if (upper === 'P0' || upper === 'P1' || upper === 'P2') return upper;
    if (upper === '1' || upper === 'HIGH' || upper === 'CRITICAL') return 'P0';
    if (upper === '2' || upper === 'MEDIUM') return 'P1';
    if (upper === '3' || upper === 'LOW') return 'P2';
  }
  if (typeof val === 'number' && Number.isFinite(val)) {
    if (val <= 1) return 'P0';
    if (val === 2) return 'P1';
    return 'P2';
  }
  if (fallbackIdx === 0) return 'P0';
  if (fallbackIdx <= 2) return 'P1';
  return 'P2';
}

/**
 * Inspects a generated debugging command for unsafe/destructive operations,
 * classifies elevated-permission and env-config requirements, and enforces
 * mandatory engineer review metadata.
 */
export function sanitizeDebuggingCommand(command?: string): {
  safeCommand?: string;
  blocked: boolean;
  safetyClassification: SafetyClassification;
  requiresPermissionsOrConfig: boolean;
  safetyNote: string;
} {
  const trimmed = (command ?? '').trim();
  if (!trimmed) {
    return {
      safeCommand: undefined,
      blocked: false,
      safetyClassification: 'read_only_safe',
      requiresPermissionsOrConfig: false,
      safetyNote:
        'Manual verification step — review against production runbooks and dashboards before taking action.',
    };
  }

  for (const rule of UNSAFE_COMMAND_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      return {
        safeCommand: undefined,
        blocked: true,
        safetyClassification: 'blocked_unsafe',
        requiresPermissionsOrConfig: true,
        safetyNote: `Blocked potentially unsafe command (${rule.label}). Replace with a read-only diagnostic check and have an on-call engineer review before executing.`,
      };
    }
  }

  const needsElevated = ELEVATED_PERMISSION_REGEX.test(trimmed);
  const needsEnvConfig = ENV_CONFIG_REGEX.test(trimmed);

  if (needsElevated) {
    return {
      safeCommand: trimmed,
      blocked: false,
      safetyClassification: 'requires_elevated_permissions',
      requiresPermissionsOrConfig: true,
      safetyNote:
        'Read-only diagnostic command requiring elevated cluster/DB/host read permissions and environment-specific target substitution. Engineer review required before execution.',
    };
  }

  if (needsEnvConfig) {
    return {
      safeCommand: trimmed,
      blocked: false,
      safetyClassification: 'requires_env_config',
      requiresPermissionsOrConfig: true,
      safetyNote:
        'Read-only diagnostic command containing environment-specific placeholders (host, namespace, or service target). Substitute verified values and review before execution.',
    };
  }

  return {
    safeCommand: trimmed,
    blocked: false,
    safetyClassification: 'read_only_safe',
    requiresPermissionsOrConfig: false,
    safetyNote:
      'Read-only diagnostic suggestion — engineer review required to verify target host, namespace, and scope before execution.',
  };
}

export interface ValidateAnalysisContext {
  serviceName: string;
  parsedEntries: number;
  isMultiService?: boolean;
  detectedServiceNames?: string[];
  timezoneQualificationNote?: string | null;
  modelName: string;
  serverRedactionsApplied: number;
  promptInjectionsFlagged?: number;
  backendCompression?: IncidentAnalysis['backendCompression'];
}

export type ParseAnalysisResult =
  | { ok: true; analysis: IncidentAnalysis }
  | {
      ok: false;
      code: 'EMPTY_LLM_RESPONSE' | 'INVALID_LLM_JSON' | 'SCHEMA_MISMATCH';
      error: string;
    };

/**
 * Safely parses, validates, and hardens raw JSON returned by the AI model:
 * - Never throws on empty, truncated, or malformed JSON.
 * - Enforces 5-part structured reasoning: Observed Facts, Confirmed Causes,
 *   Possible Root Causes (with confidenceRationale), Missing Evidence, and Next Steps.
 * - Strips unbacked confirmed causes lacking direct evidence.
 * - Enforces sparse-log honesty and single-service cross-service limitation notes.
 * - Filters unsafe debugging commands and classifies permissions/config needs.
 */
export function parseAndValidateAnalysisResponse(
  rawText: string,
  ctx: ValidateAnalysisContext
): ParseAnalysisResult {
  const trimmed = (rawText ?? '').trim();
  if (!trimmed) {
    return {
      ok: false,
      code: 'EMPTY_LLM_RESPONSE',
      error: 'The AI model returned an empty response. Please retry analysis.',
    };
  }

  let parsed: Record<string, unknown>;
  try {
    const cleaned = trimmed
      .replace(/^```json\s*/i, '')
      .replace(/^```\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    parsed = JSON.parse(cleaned) as Record<string, unknown>;
  } catch {
    return {
      ok: false,
      code: 'INVALID_LLM_JSON',
      error:
        'The AI model returned malformed JSON that could not be parsed safely. Please retry.',
    };
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Array.isArray(parsed.timeline) ||
    !Array.isArray(parsed.rootCauses)
  ) {
    return {
      ok: false,
      code: 'SCHEMA_MISMATCH',
      error: 'The AI response was missing required timeline or rootCauses arrays.',
    };
  }

  const isSparseInput = ctx.parsedEntries <= 2;
  const isMultiService = Boolean(ctx.isMultiService);

  let executiveSummary =
    typeof parsed.executiveSummary === 'string' && parsed.executiveSummary.trim()
      ? parsed.executiveSummary.trim()
      : 'Analysis completed based on condensed log clusters.';

  let evidenceLimitationNote: string | null = null;

  if (isSparseInput) {
    executiveSummary = executiveSummary.replace(
      UNSUPPORTED_NO_CASCADE_REGEX,
      'cascading failure scope cannot be determined from the limited log sample'
    );
    evidenceLimitationNote = `Limited log coverage (${ctx.parsedEntries} ${
      ctx.parsedEntries === 1 ? 'log entry' : 'log entries'
    } supplied): cannot confirm or rule out cascading failures across upstream or downstream services without additional logs and metrics.`;
  } else if (!isMultiService) {
    executiveSummary = executiveSummary.replace(
      UNSUPPORTED_NO_CASCADE_REGEX,
      'cross-service cascading impact cannot be ruled out from single-service logs'
    );
  }

  const observedFacts = Array.isArray(parsed.observedFacts)
    ? parsed.observedFacts.map((f) => String(f).trim()).filter(Boolean)
    : [];

  // Confirmed Causes: ONLY keep items with explicit directEvidence; on sparse 1-2 line logs, do not claim confirmed root causes
  const rawConfirmed = Array.isArray(parsed.confirmedCauses)
    ? (parsed.confirmedCauses as Array<Record<string, unknown>>)
    : [];
  const confirmedCauses: ConfirmedCause[] = isSparseInput
    ? []
    : rawConfirmed
        .map((cc, idx) => {
          const directEvidence = Array.isArray(cc.directEvidence)
            ? cc.directEvidence.map((e) => String(e).trim()).filter(Boolean)
            : [];
          return {
            id: typeof cc.id === 'string' && cc.id ? cc.id : `cc-${idx + 1}`,
            title: typeof cc.title === 'string' ? cc.title.trim() : '',
            affectedComponent:
              typeof cc.affectedComponent === 'string' && cc.affectedComponent.trim()
                ? cc.affectedComponent.trim()
                : ctx.serviceName,
            directEvidence,
            explanation: typeof cc.explanation === 'string' ? cc.explanation.trim() : '',
          };
        })
        .filter((cc) => Boolean(cc.title) && cc.directEvidence.length > 0);

  const rootCauses: RootCauseHypothesis[] = (
    parsed.rootCauses as Array<Record<string, unknown>>
  )
    .map((rc, idx) => {
      const supporting = Array.isArray(rc.supportingEvidence)
        ? rc.supportingEvidence.map((r) => String(r).trim()).filter(Boolean)
        : Array.isArray(rc.evidenceRefs)
        ? rc.evidenceRefs.map((r) => String(r).trim()).filter(Boolean)
        : [];
      const missing = Array.isArray(rc.missingEvidence)
        ? rc.missingEvidence.map((r) => String(r).trim()).filter(Boolean)
        : [
            'Additional service metrics, recent deploy diffs, and surrounding logs are needed to confirm this hypothesis.',
          ];

      const rawConf = normalizeConfidence(rc.confidence);
      const effectiveConf: ConfidenceLevel =
        isSparseInput && rawConf === 'high' ? 'medium' : rawConf;

      const modelRationale =
        typeof rc.confidenceRationale === 'string' && rc.confidenceRationale.trim()
          ? rc.confidenceRationale.trim()
          : '';
      const confidenceRationale = modelRationale
        ? isSparseInput && rawConf === 'high'
          ? `${modelRationale} (Downgraded to Medium due to sparse ${ctx.parsedEntries}-entry log sample.)`
          : modelRationale
        : effectiveConf === 'high'
        ? 'Assigned High because multiple corroborated log clusters and timestamps align directly with this mechanism.'
        : effectiveConf === 'medium'
        ? 'Assigned Medium because log signals are consistent with this hypothesis, but external metrics/configs are still needed.'
        : 'Assigned Low because this remains a plausible contributing factor with limited direct evidence in the supplied logs.';

      return {
        id: typeof rc.id === 'string' && rc.id ? rc.id : `rc-${idx + 1}`,
        rank:
          typeof rc.rank === 'number' && Number.isFinite(rc.rank) ? rc.rank : idx + 1,
        title: typeof rc.title === 'string' ? rc.title : `Hypothesis ${idx + 1}`,
        confidence: effectiveConf,
        confidenceRationale,
        affectedComponent:
          typeof rc.affectedComponent === 'string' && rc.affectedComponent.trim()
            ? rc.affectedComponent.trim()
            : ctx.serviceName,
        summary: typeof rc.summary === 'string' ? rc.summary : '',
        mechanism: typeof rc.mechanism === 'string' ? rc.mechanism : '',
        supportingEvidence: supporting,
        missingEvidence: missing,
        evidenceRefs: supporting,
      };
    })
    .sort((a, b) => CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence])
    .map((rc, idx) => ({ ...rc, rank: idx + 1 }));

  // Incident-level missing evidence
  const modelMissingEvidence = Array.isArray(parsed.missingEvidence)
    ? parsed.missingEvidence.map((m) => String(m).trim()).filter(Boolean)
    : [];
  const missingEvidence =
    modelMissingEvidence.length > 0
      ? modelMissingEvidence
      : Array.from(new Set(rootCauses.flatMap((rc) => rc.missingEvidence))).slice(0, 6);

  // Cross-service correlation summary (enforces single-service honesty & forbids false multi-service claims)
  const rawCrossService =
    typeof parsed.crossServiceSummary === 'string' && parsed.crossServiceSummary.trim()
      ? parsed.crossServiceSummary.trim()
      : '';
  const hasUnsafeSingleServiceClaim =
    UNSUPPORTED_NO_CASCADE_REGEX.test(rawCrossService) ||
    FALSE_MULTI_SERVICE_SUCCESS_REGEX.test(rawCrossService);
  UNSUPPORTED_NO_CASCADE_REGEX.lastIndex = 0;
  FALSE_MULTI_SERVICE_SUCCESS_REGEX.lastIndex = 0;

  const crossServiceSummary = isMultiService
    ? rawCrossService ||
      `Logs span multiple services (${(ctx.detectedServiceNames ?? []).join(', ')}); inspect correlated trace/request chains below to distinguish direct ID correlation from temporal co-occurrence.`
    : rawCrossService && !hasUnsafeSingleServiceClaim
    ? rawCrossService
    : `Single-service log coverage (${ctx.serviceName} only): multi-service analysis was not performed, and cross-service cascading impact cannot be determined without logs from adjacent services.`;

  const nextSteps: DebuggingStep[] = Array.isArray(parsed.nextSteps)
    ? (parsed.nextSteps as Array<Record<string, unknown>>)
        .map((step, idx) => {
          const rawCmd =
            typeof step.commandOrQuery === 'string' ? step.commandOrQuery : undefined;
          const sanitized = sanitizeDebuggingCommand(rawCmd);
          const modelSafetyNote =
            typeof step.safetyNote === 'string' && step.safetyNote.trim()
              ? step.safetyNote.trim()
              : '';
          const supportingEvidence =
            typeof step.supportingEvidence === 'string' && step.supportingEvidence.trim()
              ? step.supportingEvidence.trim()
              : rootCauses[0]?.supportingEvidence[0] ?? 'Observed incident log clusters';

          return {
            id: typeof step.id === 'string' && step.id ? step.id : `step-${idx + 1}`,
            priority: normalizePriority(step.priority, idx),
            action: typeof step.action === 'string' ? step.action : 'Inspect service logs',
            rationale:
              typeof step.rationale === 'string' && step.rationale.trim()
                ? step.rationale.trim()
                : 'Collect direct telemetry to validate or rule out the leading hypothesis.',
            supportingEvidence,
            commandOrQuery: sanitized.safeCommand,
            expectedSignal:
              typeof step.expectedSignal === 'string' ? step.expectedSignal : '',
            safetyClassification: sanitized.safetyClassification,
            requiresEngineerReview: true,
            requiresPermissionsOrConfig: sanitized.requiresPermissionsOrConfig,
            safetyNote: sanitized.blocked
              ? sanitized.safetyNote
              : modelSafetyNote || sanitized.safetyNote,
            commandBlockedForSafety: sanitized.blocked,
          };
        })
        .sort((a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority])
    : [];

  const analysis: IncidentAnalysis = {
    incidentTitle:
      typeof parsed.incidentTitle === 'string' && parsed.incidentTitle.trim()
        ? parsed.incidentTitle.trim()
        : `${ctx.serviceName} Incident Investigation`,
    executiveSummary,
    impactScope:
      typeof parsed.impactScope === 'string' && parsed.impactScope.trim()
        ? parsed.impactScope.trim()
        : isSparseInput
        ? `${ctx.serviceName} (insufficient log coverage to assess wider scope)`
        : ctx.serviceName,
    estimatedSeverity: normalizeSeverity(parsed.estimatedSeverity),
    observedFacts,
    confirmedCauses,
    rootCauses,
    missingEvidence,
    crossServiceSummary,
    timezoneQualificationNote: ctx.timezoneQualificationNote ?? null,
    evidenceLimitationNote,
    timeline: (parsed.timeline as Array<Record<string, unknown>>).map((node, idx) => ({
      id: typeof node.id === 'string' && node.id ? node.id : `tl-${idx + 1}`,
      timestamp:
        typeof node.timestamp === 'string' && node.timestamp.trim()
          ? node.timestamp.trim()
          : 'Unstamped',
      severity: normalizeSeverity(node.severity),
      title: typeof node.title === 'string' ? node.title : `Event ${idx + 1}`,
      summary: typeof node.summary === 'string' ? node.summary : '',
      component: typeof node.component === 'string' ? node.component : ctx.serviceName,
      clusterRef: typeof node.clusterRef === 'string' ? node.clusterRef : `CL-${idx + 1}`,
      occurrenceCount:
        typeof node.occurrenceCount === 'number' && Number.isFinite(node.occurrenceCount)
          ? Math.max(1, Math.round(node.occurrenceCount))
          : 1,
      evidenceSnippet:
        typeof node.evidenceSnippet === 'string' ? node.evidenceSnippet : '',
      relatedEvents: Array.isArray(node.relatedEvents)
        ? node.relatedEvents.map((r) => String(r).trim()).filter(Boolean)
        : [],
      stackTrace:
        typeof node.stackTrace === 'string' && node.stackTrace.trim()
          ? node.stackTrace.trim()
          : null,
    })),
    nextSteps,
    modelUsed: ctx.modelName,
    analyzedAt: new Date().toISOString(),
    serverRedactionsApplied: ctx.serverRedactionsApplied,
    promptInjectionsFlagged: ctx.promptInjectionsFlagged ?? 0,
    backendCompression: ctx.backendCompression,
  };

  return { ok: true, analysis };
}
