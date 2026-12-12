export type LogSeverity = 'info' | 'warning' | 'error' | 'critical';

export type ConfidenceLevel = 'high' | 'medium' | 'low';

export type StepPriority = 'P0' | 'P1' | 'P2';

export type SafetyClassification =
  | 'read_only_safe'
  | 'requires_elevated_permissions'
  | 'requires_env_config'
  | 'blocked_unsafe';

export type LogFormat =
  | 'nginx_access'
  | 'nginx_error'
  | 'java'
  | 'python'
  | 'database'
  | 'api_gateway'
  | 'json'
  | 'generic';

export type ServiceRole = 'proxy' | 'upstream' | 'application' | 'database';

export type RedactionCategory =
  | 'api_key'
  | 'bearer_token'
  | 'credential'
  | 'pii_email'
  | 'internal_network'
  | 'sensitive_id';

export interface RedactionFinding {
  id: string;
  category: RedactionCategory;
  label: string;
  lineNumber: number;
  placeholder: string;
  safeSnippet: string;
}

export interface PromptInjectionFinding {
  lineNumber: number;
  patternLabel: string;
  safeSnippet: string;
}

export interface PseudonymizationCounts {
  user: number;
  session: number;
  trace: number;
  request: number;
}

export interface RedactionReport {
  redactedText: string;
  totalRedactions: number;
  byCategory: Record<RedactionCategory, number>;
  /** Aggregate counts of distinct pseudonymized identifiers — never exposes raw-to-pseudonym mapping */
  pseudonymizedCounts: PseudonymizationCounts;
  findings: RedactionFinding[];
  promptInjectionFindings: PromptInjectionFinding[];
}

export interface ParsedLogEntry {
  id: string;
  lineNumber: number;
  endLineNumber: number;
  rawLine: string;
  logFormat: LogFormat;
  timestamp: string | null;
  timezone: string | null;
  hasMissingTimestamp: boolean;
  hasMalformedTimestamp: boolean;
  embeddedTimestamps: Array<{ value: string; timezone: string | null }>;
  severity: LogSeverity;
  service: string;
  hostname: string | null;
  pid: string | null;
  threadId: string | null;
  requestId: string | null;
  traceId: string | null;
  clientIp: string | null;
  upstreamIpPort: string | null;
  httpMethod: string | null;
  endpoint: string | null;
  httpStatus: number | null;
  exceptionType: string | null;
  message: string;
  stackTrace: string | null;
  templateSignature: string;
}

export interface LogCluster {
  clusterId: string;
  severity: LogSeverity;
  service: string;
  logFormat: LogFormat;
  exceptionType: string | null;
  httpStatus: number | null;
  template: string;
  count: number;
  exactDuplicateCount: number;
  firstSeen: string | null;
  lastSeen: string | null;
  sampleLineNumbers: number[];
  /** Preserved original (sanitized) representative log entry as supporting evidence */
  representativeLog: string;
  sampleMessage: string;
  sampleStackTrace: string | null;
  distinctStackTraces: string[];
  requestIds: string[];
  traceIds: string[];
}

export interface DetectedServiceInfo {
  name: string;
  role: ServiceRole;
  entryCount: number;
  errorCount: number;
}

export interface ServiceMismatchWarning {
  selectedService: string;
  detectedPrimaryService: string;
  allDetectedServices: DetectedServiceInfo[];
  message: string;
}

export type CorrelationEvidenceBasis =
  | 'direct_id_correlation'
  | 'temporal_correlation_only';

export interface CorrelatedChain {
  correlationId: string;
  correlationType: 'request_id' | 'trace_id' | 'temporal_window';
  evidenceBasis: CorrelationEvidenceBasis;
  services: string[];
  firstTimestamp: string | null;
  lastTimestamp: string | null;
  eventCount: number;
  summary: string;
  /** Strictly distinguishes direct ID correlation or temporal co-occurrence from proven causation */
  causationNote: string;
  events: Array<{
    lineNumber: number;
    timestamp: string;
    timezone: string | null;
    service: string;
    role: ServiceRole;
    severity: LogSeverity;
    message: string;
  }>;
}

export type CrossServiceStatus =
  | 'single_service_only'
  | 'multi_service_correlated'
  | 'multi_service_uncorrelated';

export interface CrossServiceCorrelation {
  status: CrossServiceStatus;
  isMultiService: boolean;
  detectedServices: DetectedServiceInfo[];
  correlatedChains: CorrelatedChain[];
  /** Only observed chronological sequences backed by direct shared trace/request IDs — never guessed */
  observedSequences: string[];
  /** Clear statement when only a single service's logs were supplied */
  limitationNote: string | null;
}

export interface TimezoneAudit {
  observedTimezones: string[];
  hasNaiveOuterTimestamps: boolean;
  hasEmbeddedMessageTimestamps: boolean;
  hasNaiveEmbeddedTimestamps: boolean;
  hasMixedTimezones: boolean;
  /** Explicit qualification when elapsed-time or clock-skew math cannot assume matching timezones */
  qualificationNote: string | null;
}

export interface EdgeCaseNotice {
  code:
    | 'oversized_truncated'
    | 'missing_timestamps'
    | 'malformed_timestamps'
    | 'multiline_tracebacks'
    | 'malformed_lines'
    | 'prompt_injection_flagged'
    | 'timezone_incomplete';
  title: string;
  detail: string;
  count: number;
}

export type TokenCountMethod = 'gemini_count_tokens' | 'estimated_chars_div_4';

export type SelectedPayloadMode = 'condensed' | 'sanitized_raw';

export interface CompressionSummary {
  /** Total physical lines in the input buffer (trailing EOF newline excluded) */
  physicalLines: number;
  /** Non-blank lines in the input buffer */
  nonEmptyLines: number;
  /** Alias for physicalLines kept for backward compatibility */
  rawLines: number;
  processedLines: number;
  /** Parsed logical log events (multiline stack traces folded into 1 event) */
  parsedEntries: number;
  exactDuplicatesRemoved: number;
  similarEntriesMerged: number;
  /** Unique normalized error/event patterns */
  condensedPatterns: number;
  rawEstimatedTokens: number;
  compressedEstimatedTokens: number;
  /** Exact token count of the payload actually selected for Gemini */
  effectiveLlmTokens: number;
  /** Selects sanitized_raw automatically when condensed representation adds token overhead */
  selectedPayloadMode: SelectedPayloadMode;
  selectedPayloadForLlm: string;
  tokenCountMethod: TokenCountMethod;
  tokenDelta: number;
  tokenReductionPct: number;
  isTokenOverhead: boolean;
  processingTimeMs: number;
  severityCounts: Record<LogSeverity, number>;
  errorCount: number;
  detectedFormats: LogFormat[];
  detectedServices: DetectedServiceInfo[];
  serviceMismatch: ServiceMismatchWarning | null;
  crossServiceCorrelation: CrossServiceCorrelation;
  timezoneAudit: TimezoneAudit;
  topClusters: LogCluster[];
  allEntries: ParsedLogEntry[];
  edgeCases: EdgeCaseNotice[];
  wasTruncated: boolean;
  compressedPromptPayload: string;
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  severity: LogSeverity;
  title: string;
  summary: string;
  component: string;
  clusterRef: string;
  occurrenceCount: number;
  evidenceSnippet: string;
  relatedEvents: string[];
  stackTrace?: string | null;
}

export interface ConfirmedCause {
  id: string;
  title: string;
  affectedComponent: string;
  directEvidence: string[];
  explanation: string;
}

export interface RootCauseHypothesis {
  id: string;
  rank: number;
  title: string;
  confidence: ConfidenceLevel;
  /** Explains explicitly WHY High/Medium/Low confidence was assigned */
  confidenceRationale: string;
  affectedComponent: string;
  summary: string;
  mechanism: string;
  supportingEvidence: string[];
  missingEvidence: string[];
  evidenceRefs: string[];
}

export interface DebuggingStep {
  id: string;
  priority: StepPriority;
  action: string;
  rationale: string;
  supportingEvidence: string;
  commandOrQuery?: string;
  expectedSignal: string;
  safetyClassification: SafetyClassification;
  requiresEngineerReview: boolean;
  requiresPermissionsOrConfig: boolean;
  safetyNote: string;
  commandBlockedForSafety?: boolean;
}

export interface IncidentAnalysis {
  incidentTitle: string;
  executiveSummary: string;
  impactScope: string;
  estimatedSeverity: LogSeverity;
  observedFacts: string[];
  confirmedCauses: ConfirmedCause[];
  rootCauses: RootCauseHypothesis[];
  missingEvidence: string[];
  crossServiceSummary: string;
  timezoneQualificationNote?: string | null;
  evidenceLimitationNote?: string | null;
  timeline: TimelineEvent[];
  nextSteps: DebuggingStep[];
  modelUsed: string;
  analyzedAt: string;
  serverRedactionsApplied: number;
  promptInjectionsFlagged: number;
  backendCompression?: {
    physicalLines: number;
    nonEmptyLines: number;
    rawLines: number;
    parsedEntries: number;
    exactDuplicatesRemoved: number;
    condensedPatterns: number;
    rawEstimatedTokens: number;
    compressedEstimatedTokens: number;
    effectiveLlmTokens: number;
    selectedPayloadMode: SelectedPayloadMode;
    tokenCountMethod: TokenCountMethod;
    tokenDelta: number;
    tokenReductionPct: number;
    isTokenOverhead: boolean;
    processingTimeMs: number;
    errorCount: number;
  };
}

export interface PlantedRootCause {
  id: string;
  label: string;
  description: string;
  matchTerms: string[];
  minimumTermMatches: number;
}

export interface IncidentFixture {
  id: string;
  name: string;
  service: string;
  timeWindow: string;
  scenarioSummary: string;
  rawLogs: string;
  plantedRootCauses: PlantedRootCause[];
}

export interface BenchmarkCauseEvaluation {
  planted: PlantedRootCause;
  detected: boolean;
  matchedHypothesisTitle: string | null;
  matchedConfidence: ConfidenceLevel | null;
  matchedTerms: string[];
}

export interface BenchmarkResult {
  fixtureId: string;
  fixtureName: string;
  detectedCount: number;
  totalPlanted: number;
  recallPct: number;
  evaluations: BenchmarkCauseEvaluation[];
}

export interface VerificationTestResult {
  id: string;
  category: 'sample_incident' | 'edge_case' | 'auth_incident';
  name: string;
  passed: boolean;
  detail: string;
  metrics?: {
    physicalLines?: number;
    nonEmptyLines?: number;
    parsedEntries?: number;
    rawLines?: number;
    condensedPatterns?: number;
    exactDuplicatesRemoved?: number;
    errorCount?: number;
    rawTokens?: number;
    compressedTokens?: number;
    effectiveLlmTokens?: number;
    selectedPayloadMode?: SelectedPayloadMode;
    tokenReductionPct?: number;
    isTokenOverhead?: boolean;
    processingTimeMs: number;
    redactions?: number;
  };
}
