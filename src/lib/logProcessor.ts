import type {
  CompressionSummary,
  CorrelatedChain,
  CrossServiceCorrelation,
  DetectedServiceInfo,
  EdgeCaseNotice,
  LogCluster,
  LogFormat,
  LogSeverity,
  ParsedLogEntry,
  SelectedPayloadMode,
  ServiceMismatchWarning,
  ServiceRole,
  TimezoneAudit,
} from '../types/incident.ts';

export const MAX_LOG_LINES = 8000;
export const MAX_LOG_CHARS = 512_000;

// Supported valid timestamp formats across ISO-8601, Java comma-ms, Nginx error/access, DB UTC, and Syslog
const ISO_OR_JAVA_TIMESTAMP_REGEX =
  /^(\d{4})[-/](\d{2})[-/](\d{2})[T\s](\d{2}):(\d{2}):(\d{2})(?:[.,]\d{1,6})?(?:\s*(Z|UTC|GMT|IST|PST|PDT|EST|EDT|CET|[+-]\d{2}:?\d{2}))?/;

const EMBEDDED_TIMESTAMP_REGEX =
  /\b(\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)(?:\s*(Z|UTC|GMT|IST|PST|PDT|EST|EDT|CET|[+-]\d{2}:?\d{2}))?\b/g;

const NGINX_ACCESS_TIMESTAMP_REGEX =
  /\[(\d{2})\/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}|UTC|GMT|Z))?\]/;

const SYSLOG_TIMESTAMP_REGEX =
  /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\s+([A-Za-z0-9._-]+))?/;

const MALFORMED_TIMESTAMP_PREFIX_REGEX =
  /^(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}[T\s]\d{1,2}:\d{1,2}(?::\d{1,2})?(?:[.,]\d+)?Z?|INVALID_TS|BAD_TIME)/i;

const SEVERITY_REGEX =
  /\b(FATAL|CRITICAL|CRIT|PANIC|EMERG|ALERT|ERROR|ERR|SEVERE|WARN|WARNING|NOTICE|INFO|DEBUG|TRACE)\b/i;

const NGINX_BRACKET_SEV_REGEX = /\[(emerg|alert|crit|error|warn|notice|info|debug)\]/i;

const TRACEBACK_CONTINUATION_REGEX =
  /^(?:\s+at\s+|\s+File\s+"|\s+File\s+[A-Za-z0-9_./-]+\.py|\s+\.\.\.\s+\d+\s+more|Caused by:|Traceback \(most recent call last\):|DETAIL:|HINT:|STATEMENT:|\s{2,}\S|\t\S|[A-Za-z0-9_.]*(?:Error|Exception|Panic|PoolTimeout|TimeoutError):)/;

const SEVERITY_WEIGHT: Record<LogSeverity, number> = {
  critical: 4,
  error: 3,
  warning: 2,
  info: 1,
};

const MONTH_MAP: Record<string, string> = {
  Jan: '01',
  Feb: '02',
  Mar: '03',
  Apr: '04',
  May: '05',
  Jun: '06',
  Jul: '07',
  Aug: '08',
  Sep: '09',
  Oct: '10',
  Nov: '11',
  Dec: '12',
};

/**
 * Deterministic token estimator used on both raw and condensed payloads whenever
 * offline or during instant client preview (replaced by exact Gemini countTokens
 * on the backend when configured).
 */
export function estimateTokens(text: string): number {
  if (!text || !text.trim()) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

/**
 * Splits text into physical lines without turning a single trailing EOF newline
 * into an extra phantom empty line.
 */
function splitPhysicalLines(text: string): string[] {
  if (!text) return [];
  const normalized = text.replace(/\r\n/g, '\n');
  const withoutSingleTrailingEof = normalized.endsWith('\n')
    ? normalized.slice(0, -1)
    : normalized;
  return withoutSingleTrailingEof.split('\n');
}

function isValidCalendarDate(
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number
): boolean {
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= 31 &&
    hour >= 0 &&
    hour <= 23 &&
    minute >= 0 &&
    minute <= 59 &&
    second >= 0 &&
    second <= 59
  );
}

interface TimestampExtraction {
  timestamp: string | null;
  timezone: string | null;
  malformed: boolean;
  consumedLength: number;
  syslogHost: string | null;
  isNginxClf: boolean;
}

function extractTimestamp(rawLine: string): TimestampExtraction {
  const isoMatch = rawLine.match(ISO_OR_JAVA_TIMESTAMP_REGEX);
  if (isoMatch) {
    const month = Number(isoMatch[2]);
    const day = Number(isoMatch[3]);
    const hour = Number(isoMatch[4]);
    const minute = Number(isoMatch[5]);
    const second = Number(isoMatch[6]);
    if (isValidCalendarDate(month, day, hour, minute, second)) {
      return {
        timestamp: isoMatch[0].trim(),
        timezone: isoMatch[7] ?? null,
        malformed: false,
        consumedLength: isoMatch[0].length,
        syslogHost: null,
        isNginxClf: false,
      };
    }
    return {
      timestamp: null,
      timezone: null,
      malformed: true,
      consumedLength: isoMatch[0].length,
      syslogHost: null,
      isNginxClf: false,
    };
  }

  // Nginx / Apache Combined Log Format: client_ip - - [02/Dec/2026:11:02:43 +0000] "POST /api/orders HTTP/1.1" 504
  const clfMatch = rawLine.match(NGINX_ACCESS_TIMESTAMP_REGEX);
  if (clfMatch) {
    const day = Number(clfMatch[1]);
    const monthStr = MONTH_MAP[clfMatch[2]] ?? '01';
    const year = clfMatch[3];
    const hour = Number(clfMatch[4]);
    const minute = Number(clfMatch[5]);
    const second = Number(clfMatch[6]);
    const tz = clfMatch[7] ?? null;
    if (isValidCalendarDate(Number(monthStr), day, hour, minute, second)) {
      const normalized = `${year}-${monthStr}-${String(day).padStart(2, '0')} ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}:${String(second).padStart(2, '0')}${tz ? ` ${tz}` : ''}`;
      return {
        timestamp: normalized,
        timezone: tz,
        malformed: false,
        consumedLength: 0,
        syslogHost: null,
        isNginxClf: true,
      };
    }
  }

  const syslogMatch = rawLine.match(SYSLOG_TIMESTAMP_REGEX);
  if (syslogMatch) {
    const day = Number(syslogMatch[2]);
    const hour = Number(syslogMatch[3]);
    const minute = Number(syslogMatch[4]);
    const second = Number(syslogMatch[5]);
    if (isValidCalendarDate(1, day, hour, minute, second)) {
      const tsOnly = rawLine.slice(0, 15).trim();
      return {
        timestamp: tsOnly,
        timezone: null,
        malformed: false,
        consumedLength: tsOnly.length,
        syslogHost: syslogMatch[6] ?? null,
        isNginxClf: false,
      };
    }
  }

  const malformedPrefix = rawLine.match(MALFORMED_TIMESTAMP_PREFIX_REGEX);
  if (malformedPrefix) {
    return {
      timestamp: null,
      timezone: null,
      malformed: true,
      consumedLength: malformedPrefix[0].length,
      syslogHost: null,
      isNginxClf: false,
    };
  }

  return {
    timestamp: null,
    timezone: null,
    malformed: false,
    consumedLength: 0,
    syslogHost: null,
    isNginxClf: false,
  };
}

/**
 * Detects timestamps embedded inside error messages (e.g., JWT exp/nbf timestamps
 * like "expired at 2026-12-02 18:04:50") and records whether they include an
 * explicit timezone marker.
 */
function extractEmbeddedTimestamps(
  message: string
): Array<{ value: string; timezone: string | null }> {
  const results: Array<{ value: string; timezone: string | null }> = [];
  EMBEDDED_TIMESTAMP_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = EMBEDDED_TIMESTAMP_REGEX.exec(message)) !== null) {
    results.push({
      value: match[0].trim(),
      timezone: match[2] ?? null,
    });
    if (results.length >= 4) break;
  }
  return results;
}

/**
 * Parses a timestamp with explicit timezone into epoch milliseconds for safe
 * chronological sorting across services. Returns null when timezone is missing
 * or ambiguous so naive timestamps are never silently coerced to UTC.
 */
function parseUtcComparableEpoch(
  timestamp: string | null,
  timezone: string | null
): number | null {
  if (!timestamp || !timezone) return null;
  const tzNorm = timezone.toUpperCase();
  const normalizedBase = timestamp
    .replace(/\//g, '-')
    .replace(',', '.')
    .replace(/\s+(?:UTC|GMT)$/i, 'Z')
    .replace(/\s+([+-]\d{2})(\d{2})$/, '$1:$2')
    .replace(/\s+([+-]\d{2}:\d{2})$/, '$1')
    .replace(' ', 'T');

  if (tzNorm === 'Z' || tzNorm === 'UTC' || tzNorm === 'GMT' || /^[+-]\d{2}:?\d{2}$/.test(tzNorm)) {
    const ms = Date.parse(normalizedBase);
    return Number.isFinite(ms) ? ms : null;
  }
  return null;
}

function mapRawSeverity(
  raw: string | null,
  message: string,
  httpStatus: number | null
): LogSeverity {
  const token = (raw ?? '').toUpperCase();
  if (
    token === 'FATAL' ||
    token === 'CRITICAL' ||
    token === 'CRIT' ||
    token === 'PANIC' ||
    token === 'EMERG' ||
    token === 'ALERT'
  ) {
    return 'critical';
  }
  if (token === 'ERROR' || token === 'ERR' || token === 'SEVERE') {
    return 'error';
  }
  if (token === 'WARN' || token === 'WARNING') {
    return 'warning';
  }
  if (token === 'INFO' || token === 'NOTICE' || token === 'DEBUG' || token === 'TRACE') {
    return 'info';
  }

  if (
    /\b(OOMKilled|exit code 137|OutOfMemoryError|MemoryError|segfault|panic|fatal)\b/i.test(
      message
    )
  ) {
    return 'critical';
  }
  if (
    (httpStatus !== null && httpStatus >= 500) ||
    /\b(exception|traceback|failed|timeout|pooltimeout|504|502|503|500|refused|exhausted|invalid_token|jwt\s+expired|authentication\s+failed)\b/i.test(
      message
    )
  ) {
    return 'error';
  }
  if (
    (httpStatus !== null && httpStatus >= 400) ||
    /\b(retry|retrying|degraded|slow|threshold|429|401|403|not enough|clock\s+skew|expired)\b/i.test(
      message
    )
  ) {
    return 'warning';
  }
  return 'info';
}

export function classifyServiceRole(serviceName: string): ServiceRole {
  const s = serviceName.toLowerCase();
  if (/\b(nginx|envoy|haproxy|kong|gateway|edge|proxy|ingress|lb|cdn)\b/.test(s)) {
    return 'proxy';
  }
  if (/\b(postgres|pg|mysql|mongo|redis|db|database|sql|cassandra|dynamo|store)\b/.test(s)) {
    return 'database';
  }
  if (/\b(upstream|backend|core|ledger|stripe|external|partner|idp|oauth)\b/.test(s)) {
    return 'upstream';
  }
  return 'application';
}

function extractStructuredMetadata(rawLine: string, isNginxClf: boolean) {
  // Recognize both raw and consistently pseudonymized [REQ_001] / [TRACE_001] IDs
  const requestIdMatch =
    rawLine.match(
      /\b(?:request[_-]?id|requestId|req[_-]?id|reqId|x-request-id)\s*[:=]\s*["']?(\[REQ_\d{3,}\]|[A-Za-z0-9._-]{4,})["']?/i
    ) ??
    rawLine.match(/(\[REQ_\d{3,}\])/) ??
    rawLine.match(/\b(req[-_][A-Za-z0-9]{4,})\b/i);

  const traceIdMatch =
    rawLine.match(
      /\b(?:trace[_-]?id|traceId|correlation[_-]?id|correlationId|x-trace-id)\s*[:=]\s*["']?(\[TRACE_\d{3,}\]|[A-Za-z0-9._-]{4,})["']?/i
    ) ??
    rawLine.match(/(\[TRACE_\d{3,}\])/) ??
    rawLine.match(/\b(trace[-_][A-Za-z0-9]{4,})\b/i);

  // PID: Nginx "1234#0:", PostgreSQL "UTC [4821]", Java "pid=4821"
  const pidMatch =
    rawLine.match(/\bpid\s*[:=]\s*(\d{2,7})\b/i) ??
    rawLine.match(/\b(\d{2,6})#\d+:/i) ??
    rawLine.match(/\b(?:UTC|GMT)\s+\[(\d{2,7})\]/);

  // Thread ID: Java [http-nio-8080-exec-7] / [main] / thread=worker-4
  const threadMatch =
    rawLine.match(/\bthread\s*[:=]\s*([A-Za-z0-9._-]+)/i) ??
    rawLine.match(/\[((?:http-nio|pool|worker|main|async|reactor|tomcat)[A-Za-z0-9._-]*)\]/i);

  // Hostname
  const hostMatch =
    rawLine.match(/\b(?:host|hostname|node)\s*[:=]\s*([a-zA-Z0-9._-]+)/i) ??
    rawLine.match(/\bserver:\s*([a-zA-Z0-9._-]+)/i);

  // Client IP (including redacted private IP token)
  const clientIpMatch =
    rawLine.match(
      /\bclient(?:_ip)?\s*[:=]\s*(\[REDACTED:PRIVATE_IP\]|\d{1,3}(?:\.\d{1,3}){3})/i
    ) ??
    (isNginxClf ? rawLine.match(/^(\[REDACTED:PRIVATE_IP\]|\d{1,3}(?:\.\d{1,3}){3})\s/) : null);

  // Upstream IP:port or upstream URL
  const upstreamMatch = rawLine.match(
    /\bupstream\s*[:=]\s*"?(https?:\/\/[^\s",]+|\[REDACTED:(?:PRIVATE_IP|INTERNAL_URL)\](?::\d+)?|\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|[a-zA-Z0-9._-]+)"?/i
  );

  // HTTP method & endpoint
  const httpMatch = rawLine.match(
    /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s"']*)/
  );

  // Explicit HTTP status (only extracted when explicitly present in log — never invented!)
  const statusMatch =
    rawLine.match(/\bstatus\s*[:=]\s*([1-5]\d{2})\b/i) ??
    rawLine.match(/HTTP\/1\.[01]"\s+([1-5]\d{2})\b/) ??
    rawLine.match(
      /\b([45]\d{2})\s+(?:Bad Gateway|Gateway Time-?out|Internal Server Error|Service Unavailable|Too Many Requests|Unauthorized|Forbidden)\b/i
    ) ??
    rawLine.match(/\bcheckout\s+([45]\d{2})\s+response\b/i);

  // Exception class
  const exceptionMatch = rawLine.match(
    /\b([A-Za-z0-9_.]*(?:Exception|Error|PoolTimeout|TimeoutError|OOMKilled))\b/
  );

  // Explicit service name from metadata
  const explicitServiceMatch =
    rawLine.match(/\bservice\s*[:=]\s*([a-zA-Z0-9._-]+)/i) ??
    rawLine.match(/\bcomponent\s*[:=]\s*([a-zA-Z0-9._-]+)/i);

  return {
    requestId: requestIdMatch ? requestIdMatch[1] : null,
    traceId: traceIdMatch ? traceIdMatch[1] : null,
    pid: pidMatch ? pidMatch[1] : null,
    threadId: threadMatch ? threadMatch[1] : null,
    hostname: hostMatch ? hostMatch[1] : null,
    clientIp: clientIpMatch ? clientIpMatch[1] : null,
    upstreamIpPort: upstreamMatch ? upstreamMatch[1] : null,
    httpMethod: httpMatch ? httpMatch[1] : null,
    endpoint: httpMatch ? httpMatch[2] : null,
    httpStatus: statusMatch ? Number(statusMatch[1]) : null,
    exceptionType: exceptionMatch ? exceptionMatch[1] : null,
    explicitService: explicitServiceMatch ? explicitServiceMatch[1] : null,
  };
}

function detectLogFormat(
  rawLine: string,
  isJson: boolean,
  isNginxClf: boolean,
  threadId: string | null
): LogFormat {
  if (isJson) return 'json';
  if (isNginxClf) return 'nginx_access';
  if (
    NGINX_BRACKET_SEV_REGEX.test(rawLine) ||
    /\b(?:nginx|worker_connections|no live upstreams|upstream timed out)\b/i.test(rawLine)
  ) {
    return 'nginx_error';
  }
  if (
    threadId !== null ||
    /\b(?:java\.|javax\.|org\.springframework|com\.[a-z]+\.|IllegalArgumentException|NullPointerException|PSQLException)\b/.test(
      rawLine
    )
  ) {
    return 'java';
  }
  if (
    /\b(?:Traceback|File\s+"?.*\.py"?|psycopg_pool|TypeError|MemoryError|KeyError)\b/.test(
      rawLine
    )
  ) {
    return 'python';
  }
  if (
    /\b(?:postgres|postgresql|mysql|redis|pg_stat|FATAL:\s+sorry|deadlock detected|lock_wait|db_pool)\b/i.test(
      rawLine
    )
  ) {
    return 'database';
  }
  if (
    /\b(?:api-gateway|gateway|edge-gateway|x-request-id|rate_limit|upstream_response_time)\b/i.test(
      rawLine
    )
  ) {
    return 'api_gateway';
  }
  return 'generic';
}

/**
 * Diagnostic-preserving template normalizer:
 * Normalizes ephemeral per-request variables (UUIDs, pseudonymized/raw request,
 * trace, session, user IDs, waiting counters, latencies) WITHOUT erasing HTTP
 * status codes, exception names, exit codes, errno values, or thresholds.
 */
export function normalizeToTemplate(message: string): string {
  return message
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>')
    .replace(/\b0x[0-9a-f]+\b/gi, '<HEX>')
    .replace(/\[REQ_\d{3,}\]/g, '<REQ_ID>')
    .replace(/\[TRACE_\d{3,}\]/g, '<TRACE_ID>')
    .replace(/\[SESSION_\d{3,}\]/g, '<SESSION_ID>')
    .replace(/\[USER_\d{3,}\]/g, '<USER_ID>')
    .replace(
      /\b(?:request_id|requestId|req_id|trace_id|traceId|correlation_id)=[^\s,;]+/gi,
      (m) => `${m.split('=')[0]}=<ID>`
    )
    .replace(/\b(?:req|trace|span|tx|ord|usr|job|pod|inv|evt|batch|chunk)[-_][A-Za-z0-9]{3,}\b/gi, '<ID>')
    .replace(
      /\b(waiting|upstream_latency|upstream_response_time|latency|duration|rt|rss|cache_entries|restart_count|retry_attempt)=\S+/gi,
      '$1=<VAL>'
    )
    .replace(/\btook\s+\d+(?:\.\d+)?\s?(?:ms|s)\b/gi, 'took <DURATION>')
    .replace(/\bclient:\s*(?:\[REDACTED:PRIVATE_IP\]|\d{1,3}(?:\.\d{1,3}){3})\b/gi, 'client: <IP>')
    .replace(/\b\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b/g, '<TS>')
    .replace(/\s+/g, ' ')
    .trim();
}

function formatStackTracePreservingEvidence(trace: string): string {
  const traceLines = trace.split('\n');
  if (traceLines.length <= 16) return trace;
  const head = traceLines.slice(0, 6);
  const tail = traceLines.slice(-6);
  const omitted = traceLines.length - 12;
  return [...head, `  ... (${omitted} middle frames omitted) ...`, ...tail].join('\n');
}

function tryParseJsonLogLine(
  rawLine: string,
  defaultService: string
): {
  timestamp: string | null;
  timezone: string | null;
  hasMalformedTimestamp: boolean;
  severity: LogSeverity;
  service: string;
  serviceExplicit: boolean;
  requestId: string | null;
  traceId: string | null;
  httpMethod: string | null;
  endpoint: string | null;
  httpStatus: number | null;
  hostname: string | null;
  message: string;
} | null {
  const trimmed = rawLine.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;

  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;

    const tsRaw = parsed.timestamp ?? parsed.ts ?? parsed.time ?? parsed['@timestamp'];
    const lvlRaw = parsed.level ?? parsed.severity ?? parsed.lvl;
    const svcRaw = parsed.service ?? parsed.component ?? parsed.logger ?? parsed.app;
    const msgRaw = parsed.message ?? parsed.msg ?? parsed.error ?? parsed.err;

    if (msgRaw === undefined && lvlRaw === undefined) return null;

    let timestamp: string | null = null;
    let timezone: string | null = null;
    let hasMalformedTimestamp = false;
    if (typeof tsRaw === 'string' && tsRaw.trim()) {
      const parsedTs = extractTimestamp(tsRaw.trim());
      if (parsedTs.timestamp) {
        timestamp = parsedTs.timestamp;
        timezone = parsedTs.timezone;
      } else {
        hasMalformedTimestamp = true;
      }
    }

    const message =
      typeof msgRaw === 'string'
        ? msgRaw
        : JSON.stringify(msgRaw ?? parsed).slice(0, 260);
    const httpStatus =
      typeof parsed.status === 'number'
        ? parsed.status
        : typeof parsed.http_status === 'number'
        ? parsed.http_status
        : null;

    return {
      timestamp,
      timezone,
      hasMalformedTimestamp,
      severity: mapRawSeverity(
        typeof lvlRaw === 'string' ? lvlRaw : null,
        message,
        httpStatus
      ),
      service: typeof svcRaw === 'string' && svcRaw.trim() ? svcRaw.trim() : defaultService,
      serviceExplicit: typeof svcRaw === 'string' && Boolean(svcRaw.trim()),
      requestId:
        typeof parsed.request_id === 'string'
          ? parsed.request_id
          : typeof parsed.requestId === 'string'
          ? parsed.requestId
          : null,
      traceId:
        typeof parsed.trace_id === 'string'
          ? parsed.trace_id
          : typeof parsed.traceId === 'string'
          ? parsed.traceId
          : null,
      httpMethod: typeof parsed.method === 'string' ? parsed.method : null,
      endpoint:
        typeof parsed.path === 'string'
          ? parsed.path
          : typeof parsed.endpoint === 'string'
          ? parsed.endpoint
          : null,
      httpStatus,
      hostname:
        typeof parsed.host === 'string'
          ? parsed.host
          : typeof parsed.hostname === 'string'
          ? parsed.hostname
          : null,
      message,
    };
  } catch {
    return null;
  }
}

function sortEventsChronologically(list: ParsedLogEntry[]): ParsedLogEntry[] {
  return [...list].sort((a, b) => {
    const epochA = parseUtcComparableEpoch(a.timestamp, a.timezone);
    const epochB = parseUtcComparableEpoch(b.timestamp, b.timezone);
    if (epochA !== null && epochB !== null && epochA !== epochB) {
      return epochA - epochB;
    }
    return a.lineNumber - b.lineNumber;
  });
}

function buildCrossServiceCorrelation(
  entries: ParsedLogEntry[],
  detectedServices: DetectedServiceInfo[]
): CrossServiceCorrelation {
  const isMultiService = detectedServices.length > 1;
  if (!isMultiService) {
    const onlyService = detectedServices[0]?.name ?? 'the selected service';
    return {
      status: 'single_service_only',
      isMultiService: false,
      detectedServices,
      correlatedChains: [],
      observedSequences: [],
      limitationNote: `Single-service log coverage (${onlyService} only): multi-service correlation was not performed, and cross-service cascading impact cannot be determined without logs from adjacent services.`,
    };
  }

  const chains: CorrelatedChain[] = [];
  const observedSequences: string[] = [];
  const byRequestId = new Map<string, ParsedLogEntry[]>();
  const byTraceId = new Map<string, ParsedLogEntry[]>();

  for (const entry of entries) {
    if (entry.requestId) {
      const arr = byRequestId.get(entry.requestId) ?? [];
      arr.push(entry);
      byRequestId.set(entry.requestId, arr);
    }
    if (entry.traceId) {
      const arr = byTraceId.get(entry.traceId) ?? [];
      arr.push(entry);
      byTraceId.set(entry.traceId, arr);
    }
  }

  const addIdChains = (
    map: Map<string, ParsedLogEntry[]>,
    type: 'request_id' | 'trace_id'
  ) => {
    for (const [id, rawList] of map.entries()) {
      const ordered = sortEventsChronologically(rawList);
      const distinctServices: string[] = [];
      for (const item of ordered) {
        if (!distinctServices.includes(item.service)) {
          distinctServices.push(item.service);
        }
      }
      if (distinctServices.length < 2) continue;

      const seqLabel = `${distinctServices.join(' → ')} (via ${type === 'trace_id' ? 'Trace' : 'Request'} ${id})`;
      if (observedSequences.length < 4 && !observedSequences.includes(seqLabel)) {
        observedSequences.push(seqLabel);
      }

      chains.push({
        correlationId: id,
        correlationType: type,
        evidenceBasis: 'direct_id_correlation',
        services: distinctServices,
        firstTimestamp: ordered.find((e) => e.timestamp)?.timestamp ?? null,
        lastTimestamp: [...ordered].reverse().find((e) => e.timestamp)?.timestamp ?? null,
        eventCount: ordered.length,
        summary: `Direct ID correlation: ${distinctServices.join(' → ')} share ${type === 'request_id' ? 'Request ID' : 'Trace ID'} ${id} across ${ordered.length} events.`,
        causationNote:
          'Direct shared identifier links these events to the same request/trace path; inspect timestamps, timezones, and error details to confirm causal direction rather than assuming it.',
        events: ordered.slice(0, 8).map((e) => ({
          lineNumber: e.lineNumber,
          timestamp: e.timestamp ?? 'Unstamped',
          timezone: e.timezone,
          service: e.service,
          role: classifyServiceRole(e.service),
          severity: e.severity,
          message: e.message.slice(0, 180),
        })),
      });
    }
  };

  addIdChains(byTraceId, 'trace_id');
  addIdChains(byRequestId, 'request_id');

  // If no explicit shared IDs exist, check temporal co-occurrence ONLY — never invent dependencies
  if (chains.length === 0) {
    const errorEntries = sortEventsChronologically(
      entries.filter(
        (e) => e.severity === 'critical' || e.severity === 'error' || e.severity === 'warning'
      )
    );
    const errorServices = Array.from(new Set(errorEntries.map((e) => e.service)));
    if (errorServices.length >= 2) {
      chains.push({
        correlationId: 'temporal-window-01',
        correlationType: 'temporal_window',
        evidenceBasis: 'temporal_correlation_only',
        services: errorServices,
        firstTimestamp: errorEntries.find((e) => e.timestamp)?.timestamp ?? null,
        lastTimestamp: [...errorEntries].reverse().find((e) => e.timestamp)?.timestamp ?? null,
        eventCount: errorEntries.length,
        summary: `Temporal correlation only: warnings/errors co-occurred across ${errorServices.join(', ')} with no shared trace or request ID.`,
        causationNote:
          'Temporal correlation only (no shared trace_id or request_id found): co-occurring errors do NOT prove a service dependency or causal relationship.',
        events: errorEntries.slice(0, 8).map((e) => ({
          lineNumber: e.lineNumber,
          timestamp: e.timestamp ?? 'Unstamped',
          timezone: e.timezone,
          service: e.service,
          role: classifyServiceRole(e.service),
          severity: e.severity,
          message: e.message.slice(0, 180),
        })),
      });
    }
  }

  return {
    status: chains.length > 0 ? 'multi_service_correlated' : 'multi_service_uncorrelated',
    isMultiService: true,
    detectedServices,
    correlatedChains: chains.slice(0, 6),
    observedSequences,
    limitationNote:
      chains.length === 0
        ? 'Multiple services were detected in the logs, but no shared trace/request IDs or overlapping error windows linked them.'
        : null,
  };
}

function buildTimezoneAudit(entries: ParsedLogEntry[]): TimezoneAudit {
  const tzSet = new Set<string>();
  let hasNaiveOuterTimestamps = false;
  let hasEmbeddedMessageTimestamps = false;
  let hasNaiveEmbeddedTimestamps = false;

  for (const entry of entries) {
    if (entry.timestamp) {
      if (entry.timezone) {
        tzSet.add(entry.timezone.toUpperCase());
      } else {
        hasNaiveOuterTimestamps = true;
      }
    }
    if (entry.embeddedTimestamps.length > 0) {
      hasEmbeddedMessageTimestamps = true;
      for (const emb of entry.embeddedTimestamps) {
        if (emb.timezone) {
          tzSet.add(emb.timezone.toUpperCase());
        } else {
          hasNaiveEmbeddedTimestamps = true;
        }
      }
    }
  }

  const observedTimezones = Array.from(tzSet);
  const hasMixedTimezones = observedTimezones.length > 1;

  const notes: string[] = [];
  if (hasNaiveEmbeddedTimestamps) {
    const outerDesc =
      observedTimezones.length > 0 ? `(${observedTimezones.join(', ')})` : '(no explicit TZ)';
    notes.push(
      `Embedded message timestamps lack explicit timezone markers — do not assume they share the outer log timezone ${outerDesc} when computing elapsed time, token expiry deltas, or clock skew.`
    );
  }
  if (hasMixedTimezones) {
    notes.push(
      `Multiple timezone offsets/markers detected (${observedTimezones.join(', ')}); normalize all timestamps before computing cross-service elapsed durations or skew.`
    );
  }
  if (hasNaiveOuterTimestamps && observedTimezones.length === 0 && entries.some((e) => e.timestamp)) {
    notes.push(
      'Log timestamps omit explicit timezone offsets; elapsed-time intervals assume all lines were emitted in the same clock/timezone.'
    );
  } else if (hasNaiveOuterTimestamps && observedTimezones.length > 0) {
    notes.push(
      `Some log lines omit timezone markers while others specify ${observedTimezones.join(', ')}; elapsed durations across stamped vs naive lines are qualified.`
    );
  }

  return {
    observedTimezones,
    hasNaiveOuterTimestamps,
    hasEmbeddedMessageTimestamps,
    hasNaiveEmbeddedTimestamps,
    hasMixedTimezones,
    qualificationNote: notes.length > 0 ? notes.join(' ') : null,
  };
}

/**
 * Full log preprocessing pipeline:
 * - Accurate line accounting (physicalLines, nonEmptyLines, parsedEntries, condensedPatterns)
 * - Multi-format parsing (Nginx, Java, Python, DB, Gateway, JSON, Generic)
 * - Timezone preservation & embedded-timestamp timezone qualification
 * - Consistent correlation over pseudonymized [TRACE_001]/[REQ_001] IDs
 * - Adaptive payload selection (uses sanitized raw logs when condensed payload causes overhead)
 */
export function processLogs(
  inputText: string,
  selectedService: string,
  topNClusters = 10,
  promptInjectionCount = 0
): CompressionSummary {
  const t0 = nowMs();
  const severityCounts: Record<LogSeverity, number> = {
    critical: 0,
    error: 0,
    warning: 0,
    info: 0,
  };

  const emptyTimezoneAudit: TimezoneAudit = {
    observedTimezones: [],
    hasNaiveOuterTimestamps: false,
    hasEmbeddedMessageTimestamps: false,
    hasNaiveEmbeddedTimestamps: false,
    hasMixedTimezones: false,
    qualificationNote: null,
  };

  if (!inputText || !inputText.trim()) {
    return {
      physicalLines: 0,
      nonEmptyLines: 0,
      rawLines: 0,
      processedLines: 0,
      parsedEntries: 0,
      exactDuplicatesRemoved: 0,
      similarEntriesMerged: 0,
      condensedPatterns: 0,
      rawEstimatedTokens: 0,
      compressedEstimatedTokens: 0,
      effectiveLlmTokens: 0,
      selectedPayloadMode: 'sanitized_raw',
      selectedPayloadForLlm: '',
      tokenCountMethod: 'estimated_chars_div_4',
      tokenDelta: 0,
      tokenReductionPct: 0,
      isTokenOverhead: false,
      processingTimeMs: Number((nowMs() - t0).toFixed(2)),
      severityCounts,
      errorCount: 0,
      detectedFormats: [],
      detectedServices: [],
      serviceMismatch: null,
      crossServiceCorrelation: {
        status: 'single_service_only',
        isMultiService: false,
        detectedServices: [],
        correlatedChains: [],
        observedSequences: [],
        limitationNote: null,
      },
      timezoneAudit: emptyTimezoneAudit,
      topClusters: [],
      allEntries: [],
      edgeCases: [],
      wasTruncated: false,
      compressedPromptPayload: '',
    };
  }

  const allPhysicalLines = splitPhysicalLines(inputText);
  const physicalLines = allPhysicalLines.length;
  const nonEmptyLines = allPhysicalLines.filter((l) => l.trim().length > 0).length;
  const rawLines = physicalLines;
  const sanitizedRawTrimmed = inputText.trim();
  const rawEstimatedTokens = estimateTokens(sanitizedRawTrimmed);

  let wasTruncated = false;
  let workingText = inputText;
  if (workingText.length > MAX_LOG_CHARS) {
    workingText = workingText.slice(0, MAX_LOG_CHARS);
    wasTruncated = true;
  }

  let lines = splitPhysicalLines(workingText);
  if (lines.length > MAX_LOG_LINES) {
    lines = lines.slice(0, MAX_LOG_LINES);
    wasTruncated = true;
  }

  const entries: ParsedLogEntry[] = [];
  const explicitlyDetectedServices = new Map<string, { entries: number; errors: number }>();
  const detectedFormatSet = new Set<LogFormat>();

  let missingTimestampCount = 0;
  let malformedTimestampCount = 0;
  let foldedTracebackLines = 0;
  let malformedLineCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine.trim()) continue;

    const nonPrintableCount = (rawLine.match(/[^\x09\x0A\x0D\x20-\x7E]/g) ?? []).length;
    if (nonPrintableCount > rawLine.length * 0.3 && rawLine.length > 8) {
      malformedLineCount += 1;
      continue;
    }

    const tsResult = extractTimestamp(rawLine);
    const jsonEntry =
      !tsResult.timestamp && !tsResult.malformed && !tsResult.isNginxClf
        ? tryParseJsonLogLine(rawLine, selectedService)
        : null;

    const looksLikeContinuation =
      !tsResult.timestamp &&
      !tsResult.malformed &&
      !tsResult.isNginxClf &&
      !jsonEntry &&
      entries.length > 0 &&
      TRACEBACK_CONTINUATION_REGEX.test(rawLine);

    if (looksLikeContinuation) {
      const parent = entries[entries.length - 1];
      parent.stackTrace = parent.stackTrace
        ? `${parent.stackTrace}\n${rawLine}`
        : rawLine;
      parent.endLineNumber = i + 1;

      const traceExc = rawLine.match(
        /\b([A-Za-z0-9_.]*(?:Exception|Error|PoolTimeout|TimeoutError))\b/
      );
      if (traceExc && !parent.exceptionType) {
        parent.exceptionType = traceExc[1];
      }

      if (/\b(MemoryError|OutOfMemoryError|Panic|Segfault|FATAL)\b/i.test(rawLine)) {
        parent.severity = 'critical';
      } else if (
        parent.severity === 'info' &&
        /\b(Error|Exception|PoolTimeout)\b/.test(rawLine)
      ) {
        parent.severity = 'error';
      }
      foldedTracebackLines += 1;
      continue;
    }

    const meta = extractStructuredMetadata(rawLine, tsResult.isNginxClf);
    let timestamp: string | null = null;
    let timezone: string | null = null;
    let hasMalformedTimestamp = false;
    let severity: LogSeverity = 'info';
    let service = selectedService;
    let serviceExplicitlyDetected = false;
    let message = rawLine.trim();
    let logFormat: LogFormat = 'generic';

    if (jsonEntry) {
      timestamp = jsonEntry.timestamp;
      timezone = jsonEntry.timezone;
      hasMalformedTimestamp = jsonEntry.hasMalformedTimestamp;
      severity = jsonEntry.severity;
      service = jsonEntry.service;
      serviceExplicitlyDetected = jsonEntry.serviceExplicit;
      message = jsonEntry.message;
      logFormat = 'json';
    } else {
      let remainder = rawLine.trim();
      if (tsResult.timestamp && !tsResult.isNginxClf) {
        timestamp = tsResult.timestamp;
        timezone = tsResult.timezone;
        remainder = remainder.slice(tsResult.consumedLength).trim();
      } else if (tsResult.isNginxClf) {
        timestamp = tsResult.timestamp;
        timezone = tsResult.timezone;
      } else if (tsResult.malformed) {
        hasMalformedTimestamp = true;
        remainder = remainder.slice(tsResult.consumedLength).trim();
      }

      const bracketMatch = remainder.match(/^\[([a-zA-Z0-9._-]+)\]\s*/);
      if (
        bracketMatch &&
        !NGINX_BRACKET_SEV_REGEX.test(`[${bracketMatch[1]}]`) &&
        !/^\d+$/.test(bracketMatch[1]) &&
        !/^(?:http-nio|pool|worker|main|async|reactor|tomcat)/i.test(bracketMatch[1])
      ) {
        service = bracketMatch[1];
        serviceExplicitlyDetected = true;
        remainder = remainder.slice(bracketMatch[0].length).trim();
      } else if (meta.explicitService) {
        service = meta.explicitService;
        serviceExplicitlyDetected = true;
      } else {
        if (tsResult.isNginxClf || NGINX_BRACKET_SEV_REGEX.test(rawLine)) {
          service = 'nginx-edge';
          serviceExplicitlyDetected = true;
        } else if (
          /\b(?:PostgreSQL|postgres|PSQLException)\b/i.test(rawLine) &&
          /\b(?:UTC|GMT)\s+\[\d+\]/.test(rawLine)
        ) {
          service = 'postgres-db';
          serviceExplicitlyDetected = true;
        }
      }

      const nginxSev = remainder.match(NGINX_BRACKET_SEV_REGEX);
      const stdSev = remainder.match(SEVERITY_REGEX);
      if (nginxSev) {
        severity = mapRawSeverity(nginxSev[1], remainder, meta.httpStatus);
        remainder = remainder.replace(NGINX_BRACKET_SEV_REGEX, '').trim();
      } else if (stdSev) {
        severity = mapRawSeverity(stdSev[1], remainder, meta.httpStatus);
        remainder = remainder
          .replace(SEVERITY_REGEX, '')
          .replace(/^[\s:\-\]|]+/, '')
          .trim();
      } else {
        severity = mapRawSeverity(null, remainder, meta.httpStatus);
      }

      if (!serviceExplicitlyDetected) {
        const postSevBracket = remainder.match(/^\[([a-zA-Z0-9._-]+)\]\s*/);
        if (
          postSevBracket &&
          !NGINX_BRACKET_SEV_REGEX.test(`[${postSevBracket[1]}]`) &&
          !/^\d+$/.test(postSevBracket[1]) &&
          !/^(?:http-nio|pool|worker|main|async|reactor|tomcat)/i.test(postSevBracket[1])
        ) {
          service = postSevBracket[1];
          serviceExplicitlyDetected = true;
          remainder = remainder.slice(postSevBracket[0].length).trim();
        }
      }

      if (rawLine.trim().startsWith('{') && !jsonEntry) {
        malformedLineCount += 1;
      }

      logFormat = detectLogFormat(rawLine, false, tsResult.isNginxClf, meta.threadId);
      message = remainder || rawLine.trim();
    }

    detectedFormatSet.add(logFormat);

    const hasMissingTimestamp = !timestamp && !hasMalformedTimestamp;
    if (hasMissingTimestamp) missingTimestampCount += 1;
    if (hasMalformedTimestamp) malformedTimestampCount += 1;

    const embeddedTimestamps = extractEmbeddedTimestamps(message);
    const templateSignature = normalizeToTemplate(message);

    const entry: ParsedLogEntry = {
      id: `entry-${i + 1}`,
      lineNumber: i + 1,
      endLineNumber: i + 1,
      rawLine: rawLine.trim(),
      logFormat,
      timestamp,
      timezone,
      hasMissingTimestamp,
      hasMalformedTimestamp,
      embeddedTimestamps,
      severity,
      service,
      hostname: jsonEntry?.hostname ?? meta.hostname ?? tsResult.syslogHost,
      pid: meta.pid,
      threadId: meta.threadId,
      requestId: jsonEntry?.requestId ?? meta.requestId,
      traceId: jsonEntry?.traceId ?? meta.traceId,
      clientIp: meta.clientIp,
      upstreamIpPort: meta.upstreamIpPort,
      httpMethod: jsonEntry?.httpMethod ?? meta.httpMethod,
      endpoint: jsonEntry?.endpoint ?? meta.endpoint,
      httpStatus: jsonEntry?.httpStatus ?? meta.httpStatus,
      exceptionType: meta.exceptionType,
      message,
      stackTrace: null,
      templateSignature,
    };

    entries.push(entry);

    if (serviceExplicitlyDetected) {
      const stat = explicitlyDetectedServices.get(service) ?? { entries: 0, errors: 0 };
      stat.entries += 1;
      if (severity === 'critical' || severity === 'error') stat.errors += 1;
      explicitlyDetectedServices.set(service, stat);
    }
  }

  // Group into clusters WITHOUT merging unrelated errors
  const clusterMap = new Map<string, LogCluster>();
  const seenExactMessages = new Map<string, number>();
  let exactDuplicatesRemoved = 0;

  for (const entry of entries) {
    severityCounts[entry.severity] += 1;

    const exactKey = `${entry.service}||${entry.severity}||${entry.message}||${entry.stackTrace ?? ''}`;
    const prevExact = seenExactMessages.get(exactKey) ?? 0;
    seenExactMessages.set(exactKey, prevExact + 1);
    const isExactDuplicate = prevExact > 0;
    if (isExactDuplicate) {
      exactDuplicatesRemoved += 1;
    }

    const clusterKey = [
      entry.service,
      entry.severity,
      entry.exceptionType ?? '',
      entry.httpStatus ?? '',
      entry.templateSignature,
    ].join('::');

    const existing = clusterMap.get(clusterKey);

    if (existing) {
      existing.count += 1;
      if (isExactDuplicate) existing.exactDuplicateCount += 1;
      if (entry.timestamp) {
        if (!existing.firstSeen) existing.firstSeen = entry.timestamp;
        existing.lastSeen = entry.timestamp;
      }
      if (existing.sampleLineNumbers.length < 6) {
        existing.sampleLineNumbers.push(entry.lineNumber);
      }
      if (
        entry.requestId &&
        existing.requestIds.length < 5 &&
        !existing.requestIds.includes(entry.requestId)
      ) {
        existing.requestIds.push(entry.requestId);
      }
      if (
        entry.traceId &&
        existing.traceIds.length < 5 &&
        !existing.traceIds.includes(entry.traceId)
      ) {
        existing.traceIds.push(entry.traceId);
      }
      if (entry.stackTrace) {
        const formatted = formatStackTracePreservingEvidence(entry.stackTrace);
        if (!existing.sampleStackTrace) existing.sampleStackTrace = formatted;
        if (
          existing.distinctStackTraces.length < 3 &&
          !existing.distinctStackTraces.includes(formatted)
        ) {
          existing.distinctStackTraces.push(formatted);
        }
      }
    } else {
      const formattedTrace = entry.stackTrace
        ? formatStackTracePreservingEvidence(entry.stackTrace)
        : null;
      clusterMap.set(clusterKey, {
        clusterId: `CL-${String(clusterMap.size + 1).padStart(2, '0')}`,
        severity: entry.severity,
        service: entry.service,
        logFormat: entry.logFormat,
        exceptionType: entry.exceptionType,
        httpStatus: entry.httpStatus,
        template: entry.templateSignature,
        count: 1,
        exactDuplicateCount: 0,
        firstSeen: entry.timestamp,
        lastSeen: entry.timestamp,
        sampleLineNumbers: [entry.lineNumber],
        representativeLog: entry.rawLine,
        sampleMessage: entry.message,
        sampleStackTrace: formattedTrace,
        distinctStackTraces: formattedTrace ? [formattedTrace] : [],
        requestIds: entry.requestId ? [entry.requestId] : [],
        traceIds: entry.traceId ? [entry.traceId] : [],
      });
    }
  }

  // Detected service list & mismatch check (never silently changes selectedService)
  const detectedServices: DetectedServiceInfo[] = Array.from(
    explicitlyDetectedServices.entries()
  )
    .map(([name, stat]) => ({
      name,
      role: classifyServiceRole(name),
      entryCount: stat.entries,
      errorCount: stat.errors,
    }))
    .sort((a, b) => b.entryCount - a.entryCount);

  let serviceMismatch: ServiceMismatchWarning | null = null;
  if (
    detectedServices.length > 0 &&
    selectedService !== 'multi-service' &&
    selectedService !== 'custom-service' &&
    !detectedServices.some(
      (s) => s.name.toLowerCase() === selectedService.toLowerCase()
    )
  ) {
    const primary = detectedServices[0].name;
    serviceMismatch = {
      selectedService,
      detectedPrimaryService: primary,
      allDetectedServices: detectedServices,
      message: `Selected service (${selectedService}) does not match detected log service (${detectedServices
        .map((s) => `${s.name} [${s.role}]`)
        .join(', ')}). Selected service was kept unchanged.`,
    };
  }

  const effectiveServicesForCorrelation: DetectedServiceInfo[] =
    detectedServices.length > 0
      ? detectedServices
      : [
          {
            name: selectedService,
            role: classifyServiceRole(selectedService),
            entryCount: entries.length,
            errorCount: severityCounts.critical + severityCounts.error,
          },
        ];

  const crossServiceCorrelation = buildCrossServiceCorrelation(
    entries,
    effectiveServicesForCorrelation
  );

  const timezoneAudit = buildTimezoneAudit(entries);

  const sortedClusters = Array.from(clusterMap.values()).sort((a, b) => {
    const sevDiff = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.count - a.count;
  });

  const rankedClusters = sortedClusters.map((c, idx) => ({
    ...c,
    clusterId: `CL-${String(idx + 1).padStart(2, '0')}`,
  }));

  const topClusters = rankedClusters.slice(0, topNClusters);
  const similarEntriesMerged = Math.max(
    0,
    entries.length - rankedClusters.length - exactDuplicatesRemoved
  );

  // Build compact, high-evidence condensed payload
  const payloadLines: string[] = [
    `SELECTED_SERVICE: ${selectedService}`,
    `DETECTED_SERVICES: ${effectiveServicesForCorrelation.map((s) => `${s.name}(role=${s.role},events=${s.entryCount},errors=${s.errorCount})`).join(', ')}`,
    `COVERAGE: physical_lines=${physicalLines}, non_empty_lines=${nonEmptyLines}, parsed_events=${entries.length}, exact_dups_removed=${exactDuplicatesRemoved}, unique_patterns=${rankedClusters.length}, critical=${severityCounts.critical}, error=${severityCounts.error}, warning=${severityCounts.warning}, info=${severityCounts.info}`,
  ];

  if (timezoneAudit.qualificationNote) {
    payloadLines.push(`TIMEZONE_QUALIFICATION: ${timezoneAudit.qualificationNote}`);
  }

  payloadLines.push(
    '--- TOP UNIQUE PATTERNS (GROUPED WITH COUNTS, FIRST/LAST TIMESTAMPS, REPRESENTATIVE EVIDENCE & TRACES) ---'
  );

  for (const cluster of topClusters) {
    const timeRange = cluster.firstSeen
      ? cluster.lastSeen && cluster.lastSeen !== cluster.firstSeen
        ? `${cluster.firstSeen}..${cluster.lastSeen}`
        : cluster.firstSeen
      : 'UNSTAMPED';
    const metaTags = [
      `svc=${cluster.service}`,
      cluster.exceptionType ? `exc=${cluster.exceptionType}` : null,
      cluster.httpStatus ? `http=${cluster.httpStatus}` : null,
      cluster.requestIds.length ? `req=${cluster.requestIds.slice(0, 2).join(',')}` : null,
      cluster.traceIds.length ? `trace=${cluster.traceIds.slice(0, 2).join(',')}` : null,
    ]
      .filter(Boolean)
      .join(' ');

    payloadLines.push(
      `[${cluster.clusterId}] ${cluster.severity.toUpperCase()} x${cluster.count} ${metaTags} time=${timeRange} lines=${cluster.sampleLineNumbers.join(',')} | ${cluster.template}`
    );
    for (const trace of cluster.distinctStackTraces) {
      payloadLines.push(`  TRACEBACK:\n  ${trace.split('\n').join('\n  ')}`);
    }
  }

  if (crossServiceCorrelation.correlatedChains.length > 0) {
    payloadLines.push('--- CROSS-SERVICE CORRELATIONS ---');
    for (const chain of crossServiceCorrelation.correlatedChains) {
      payloadLines.push(
        `[${chain.evidenceBasis}:${chain.correlationType}:${chain.correlationId}] services=${chain.services.join('->')} events=${chain.eventCount} | ${chain.summary}`
      );
    }
  }

  if (entries.length > 1) {
    payloadLines.push('--- CHRONOLOGICAL TRANSITIONS ---');
    const seenSig = new Set<string>();
    let transitionCount = 0;
    for (const entry of entries) {
      if (transitionCount >= 20) break;
      const key = `${entry.service}::${entry.severity}::${entry.templateSignature}`;
      if (seenSig.has(key)) continue;
      seenSig.add(key);
      transitionCount += 1;
      const tsLabel = entry.timestamp
        ? entry.timestamp
        : entry.hasMalformedTimestamp
        ? 'MALFORMED_TS'
        : 'UNSTAMPED';
      payloadLines.push(
        `L${entry.lineNumber} [${tsLabel}] ${entry.severity.toUpperCase()} [${entry.service}] ${entry.message.slice(0, 220)}`
      );
    }
  }

  const compressedPromptPayload = payloadLines.join('\n');
  const compressedEstimatedTokens = estimateTokens(compressedPromptPayload);
  const tokenDelta = rawEstimatedTokens - compressedEstimatedTokens;
  const rawPct =
    rawEstimatedTokens > 0
      ? Math.round((tokenDelta / rawEstimatedTokens) * 100)
      : 0;
  const tokenReductionPct =
    tokenDelta > 0 && compressedEstimatedTokens > 0 ? Math.min(99, rawPct) : rawPct;
  const isTokenOverhead = compressedEstimatedTokens > rawEstimatedTokens;

  // Adaptive payload selection: never expand small sanitized inputs unnecessarily
  const useSanitizedRaw =
    !wasTruncated && compressedEstimatedTokens >= rawEstimatedTokens;
  const selectedPayloadMode: SelectedPayloadMode = useSanitizedRaw
    ? 'sanitized_raw'
    : 'condensed';
  const selectedPayloadForLlm = useSanitizedRaw
    ? sanitizedRawTrimmed
    : compressedPromptPayload;
  const effectiveLlmTokens = useSanitizedRaw
    ? rawEstimatedTokens
    : compressedEstimatedTokens;

  const edgeCases: EdgeCaseNotice[] = [];
  if (wasTruncated) {
    edgeCases.push({
      code: 'oversized_truncated',
      title: 'Oversized payload capped safely',
      detail: `Input exceeded safety limits and was capped at ${lines.length.toLocaleString()} lines (${Math.round(MAX_LOG_CHARS / 1024)} KB).`,
      count: Math.max(1, physicalLines - lines.length),
    });
  }
  if (foldedTracebackLines > 0) {
    edgeCases.push({
      code: 'multiline_tracebacks',
      title: 'Multiline stack traces preserved',
      detail: `${foldedTracebackLines} stack-trace continuation lines folded into their parent logical events.`,
      count: foldedTracebackLines,
    });
  }
  if (malformedTimestampCount > 0) {
    edgeCases.push({
      code: 'malformed_timestamps',
      title: 'Malformed timestamps flagged',
      detail: `${malformedTimestampCount} entries contained invalid calendar/time values and were kept in line order.`,
      count: malformedTimestampCount,
    });
  }
  if (missingTimestampCount > 0) {
    edgeCases.push({
      code: 'missing_timestamps',
      title: 'Missing timestamps normalized',
      detail: `${missingTimestampCount} entries lacked timestamps and were preserved as Unstamped.`,
      count: missingTimestampCount,
    });
  }
  if (timezoneAudit.qualificationNote) {
    edgeCases.push({
      code: 'timezone_incomplete',
      title: 'Timezone qualification active',
      detail: timezoneAudit.qualificationNote,
      count: Math.max(1, timezoneAudit.observedTimezones.length),
    });
  }
  if (malformedLineCount > 0) {
    edgeCases.push({
      code: 'malformed_lines',
      title: 'Malformed lines isolated',
      detail: `${malformedLineCount} broken JSON or corrupt lines were handled safely without crashing.`,
      count: malformedLineCount,
    });
  }
  if (promptInjectionCount > 0) {
    edgeCases.push({
      code: 'prompt_injection_flagged',
      title: 'Prompt-injection patterns neutralized',
      detail: `${promptInjectionCount} suspicious instruction-like pattern(s) inside log text were fenced as untrusted data.`,
      count: promptInjectionCount,
    });
  }

  const processingTimeMs = Number((nowMs() - t0).toFixed(2));
  const errorCount = severityCounts.critical + severityCounts.error;

  return {
    physicalLines,
    nonEmptyLines,
    rawLines,
    processedLines: lines.length,
    parsedEntries: entries.length,
    exactDuplicatesRemoved,
    similarEntriesMerged,
    condensedPatterns: rankedClusters.length,
    rawEstimatedTokens,
    compressedEstimatedTokens,
    effectiveLlmTokens,
    selectedPayloadMode,
    selectedPayloadForLlm,
    tokenCountMethod: 'estimated_chars_div_4',
    tokenDelta,
    tokenReductionPct,
    isTokenOverhead,
    processingTimeMs,
    severityCounts,
    errorCount,
    detectedFormats: Array.from(detectedFormatSet),
    detectedServices,
    serviceMismatch,
    crossServiceCorrelation,
    timezoneAudit,
    topClusters,
    allEntries: entries,
    edgeCases,
    wasTruncated,
    compressedPromptPayload,
  };
}
