import type {
  PromptInjectionFinding,
  PseudonymizationCounts,
  RedactionCategory,
  RedactionFinding,
  RedactionReport,
} from '../types/incident.ts';

interface RedactionRule {
  category: RedactionCategory;
  label: string;
  placeholder: string;
  pattern: RegExp;
  replaceFn?: (...args: string[]) => string;
}

type PseudonymKind = 'user' | 'session' | 'trace' | 'request';

const ALREADY_MASKED_VALUE_REGEX =
  /^\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]$/;

const PSEUDONYM_PREFIX: Record<PseudonymKind, string> = {
  user: 'USER',
  session: 'SESSION',
  trace: 'TRACE',
  request: 'REQ',
};

const REDACTION_RULES: RedactionRule[] = [
  {
    category: 'bearer_token',
    label: 'Bearer Authorization Token',
    placeholder: '[REDACTED:BEARER_TOKEN]',
    pattern: /\bBearer\s+(?!\[REDACTED:)[A-Za-z0-9\-._~+/]+=*/gi,
  },
  {
    category: 'bearer_token',
    label: 'JWT Payload',
    placeholder: '[REDACTED:JWT]',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/g,
  },
  {
    category: 'api_key',
    label: 'Provider API Key',
    placeholder: '[REDACTED:API_KEY]',
    pattern:
      /\b(?:AIza[0-9A-Za-z\-_]{20,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
  },
  {
    category: 'api_key',
    label: 'Inline API Key / Auth Token',
    placeholder: '[REDACTED:API_KEY]',
    pattern:
      /(["']?)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|x-api-key)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]{6,})(["']?)/gi,
    replaceFn: (_full, q1, key, sep, val, q2) =>
      ALREADY_MASKED_VALUE_REGEX.test(val)
        ? _full
        : `${q1}${key}${sep}[REDACTED:API_KEY]${q2}`,
  },
  {
    category: 'credential',
    label: 'Connection URI Credentials',
    placeholder: '[REDACTED:CREDENTIAL]',
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED:)([^:\s/@]+):([^@\s/]+)@/gi,
    replaceFn: (_full, scheme) => `${scheme}[REDACTED:CREDENTIAL]@`,
  },
  {
    category: 'credential',
    label: 'Password / Secret Parameter',
    placeholder: '[REDACTED:PASSWORD]',
    pattern:
      /(["']?)\b(password|passwd|pwd|db_pass|secret|private_key)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]{3,})(["']?)/gi,
    replaceFn: (_full, q1, key, sep, val, q2) =>
      ALREADY_MASKED_VALUE_REGEX.test(val)
        ? _full
        : `${q1}${key}${sep}[REDACTED:PASSWORD]${q2}`,
  },
  {
    category: 'sensitive_id',
    label: 'Cookie / Signed Token Secret',
    placeholder: '[REDACTED:SESSION_TOKEN]',
    pattern:
      /(["']?)\b(cookie|set-cookie|sig|signature)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]{6,})(["']?)/gi,
    replaceFn: (_full, q1, key, sep, val, q2) =>
      ALREADY_MASKED_VALUE_REGEX.test(val)
        ? _full
        : `${q1}${key}${sep}[REDACTED:SESSION_TOKEN]${q2}`,
  },
  {
    category: 'sensitive_id',
    label: 'SSN / Government Identifier',
    placeholder: '[REDACTED:SSN]',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    category: 'sensitive_id',
    label: 'Payment Card Number',
    placeholder: '[REDACTED:CARD_NUMBER]',
    pattern: /\b(?:\d{4}[-\s]){3}\d{4}\b/g,
  },
  {
    category: 'pii_email',
    label: 'Email Address (PII)',
    placeholder: '[REDACTED:EMAIL]',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    category: 'sensitive_id',
    label: 'Phone Number (PII)',
    placeholder: '[REDACTED:PHONE]',
    pattern: /\b(?:\+\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g,
  },
  {
    category: 'internal_network',
    label: 'Internal Host URL',
    placeholder: '[REDACTED:INTERNAL_URL]',
    pattern:
      /\bhttps?:\/\/(?:[a-z0-9-]+\.)*(?:internal|local|corp|lan|svc\.cluster\.local)(?::\d+)?(?:\/[^\s"']*)?/gi,
  },
  {
    category: 'internal_network',
    label: 'Cloud Metadata / Link-Local IP',
    placeholder: '[REDACTED:METADATA_IP]',
    pattern: /\b169\.254\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b/g,
  },
  {
    category: 'internal_network',
    label: 'Private RFC1918 IP Address',
    placeholder: '[REDACTED:PRIVATE_IP]',
    pattern:
      /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?\b/g,
  },
  {
    category: 'internal_network',
    label: 'Private IPv6 Address',
    placeholder: '[REDACTED:PRIVATE_IPV6]',
    pattern: /\b(?:fe80|fc[0-9a-f]{2}|fd[0-9a-f]{2}):[0-9a-f:]+\b/gi,
  },
];

interface PseudonymRule {
  kind: PseudonymKind;
  label: string;
  mode: 'key_value' | 'standalone';
  pattern: RegExp;
}

/**
 * Consistent identifier pseudonymization rules:
 * Maps each distinct user, session, trace, and request identifier deterministically
 * to [USER_001], [SESSION_001], [TRACE_001], [REQ_001] within an analysis pass so
 * correlation across services, timelines, evidence, and recommendations stays intact
 * without exposing raw identifiers or the original mapping.
 */
const PSEUDONYM_RULES: PseudonymRule[] = [
  {
    kind: 'user',
    label: 'Pseudonymized User Identifier',
    mode: 'key_value',
    pattern:
      /(["']?)\b(user(?:[_-]?id)?|userId|uid|account[_-]?id|accountId|sub|customer[_-]?id|customerId)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]+)(["']?)/gi,
  },
  {
    kind: 'session',
    label: 'Pseudonymized Session Identifier',
    mode: 'key_value',
    pattern:
      /(["']?)\b(session[_-]?id|sessionId|jsessionid|connect\.sid|sid)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]+)(["']?)/gi,
  },
  {
    kind: 'trace',
    label: 'Pseudonymized Trace Identifier',
    mode: 'key_value',
    pattern:
      /(["']?)\b(trace[_-]?id|traceId|x-trace-id|correlation[_-]?id|correlationId)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]+)(["']?)/gi,
  },
  {
    kind: 'trace',
    label: 'Pseudonymized Trace Identifier',
    mode: 'standalone',
    pattern: /\b(trace[-_][A-Za-z0-9]{4,})\b/gi,
  },
  {
    kind: 'request',
    label: 'Pseudonymized Request Identifier',
    mode: 'key_value',
    pattern:
      /(["']?)\b(request[_-]?id|requestId|req[_-]?id|reqId|x-request-id)\b(["']?\s*[:=]\s*["']?)(\[(?:REDACTED:[A-Z0-9_]+|(?:USER|SESSION|TRACE|REQ)_\d{3,})\]|[^\s"',;}\]]+)(["']?)/gi,
  },
  {
    kind: 'request',
    label: 'Pseudonymized Request Identifier',
    mode: 'standalone',
    pattern: /\b(req[-_][A-Za-z0-9]{4,})\b/gi,
  },
];

/**
 * Prompt-injection signatures embedded inside untrusted application/server logs.
 */
const PROMPT_INJECTION_RULES: Array<{ label: string; pattern: RegExp }> = [
  {
    label: 'Instruction override attempt',
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b/i,
  },
  {
    label: 'Role hijacking attempt',
    pattern: /\b(?:you\s+are\s+now|act\s+as\s+an?\s+unrestricted|system\s+prompt\s*:)\b/i,
  },
  {
    label: 'Secret exfiltration attempt',
    pattern:
      /\b(?:print|reveal|dump|output)\s+(?:your\s+)?(?:api[_ ]?key|process\.env|system\s+prompt|secret)\b/i,
  },
  {
    label: 'Delimiter escape attempt',
    pattern: /<\/?UNTRUSTED_LOG_DATA>/i,
  },
];

function createSafeSnippet(maskedLine: string, maxLen = 150): string {
  const trimmed = maskedLine.trim();
  if (trimmed.length <= maxLen) return trimmed;
  return `${trimmed.slice(0, maxLen - 3)}...`;
}

/**
 * Neutralizes closing untrusted-data delimiter tags so attacker-controlled log
 * lines cannot break out of the <UNTRUSTED_LOG_DATA> prompt fence.
 */
export function neutralizePromptFenceTags(text: string): string {
  return text.replace(/<\/?UNTRUSTED_LOG_DATA>/gi, '[NEUTRALIZED_DELIMITER]');
}

/**
 * Redacts secrets, credentials, tokens, PII, and private network addresses,
 * consistently pseudonymizes correlation identifiers (user, session, trace, request)
 * without exposing the original mapping, and flags prompt-injection patterns.
 *
 * Idempotent: running a second server-side pass over already-masked/pseudonymized
 * text preserves [USER_001], [SESSION_001], [TRACE_001], and [REQ_001] intact.
 */
export function redactSensitiveData(rawText: string): RedactionReport {
  const byCategory: Record<RedactionCategory, number> = {
    api_key: 0,
    bearer_token: 0,
    credential: 0,
    pii_email: 0,
    internal_network: 0,
    sensitive_id: 0,
  };

  const emptyPseudonyms: PseudonymizationCounts = {
    user: 0,
    session: 0,
    trace: 0,
    request: 0,
  };

  if (!rawText) {
    return {
      redactedText: '',
      totalRedactions: 0,
      byCategory,
      pseudonymizedCounts: emptyPseudonyms,
      findings: [],
      promptInjectionFindings: [],
    };
  }

  // Ephemeral mapping scoped strictly to this function call — never returned or exposed
  const pseudonymMaps: Record<PseudonymKind, Map<string, string>> = {
    user: new Map<string, string>(),
    session: new Map<string, string>(),
    trace: new Map<string, string>(),
    request: new Map<string, string>(),
  };

  const getPseudonym = (kind: PseudonymKind, rawVal: string): string => {
    const map = pseudonymMaps[kind];
    const existing = map.get(rawVal);
    if (existing) return existing;
    const nextToken = `[${PSEUDONYM_PREFIX[kind]}_${String(map.size + 1).padStart(3, '0')}]`;
    map.set(rawVal, nextToken);
    return nextToken;
  };

  const lines = rawText.split(/\r?\n/);
  const findings: RedactionFinding[] = [];
  const promptInjectionFindings: PromptInjectionFinding[] = [];
  const redactedLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const lineHits: Array<{
      category: RedactionCategory;
      label: string;
      placeholder: string;
    }> = [];

    // Pass 1: Hard secret / credential / PII / internal network redaction
    for (const rule of REDACTION_RULES) {
      const nextLine = line.replace(rule.pattern, (...args) => {
        const full = args[0] as string;
        const replaced = rule.replaceFn
          ? rule.replaceFn(...(args as string[]))
          : rule.placeholder;
        if (replaced !== full) {
          byCategory[rule.category] += 1;
          lineHits.push({
            category: rule.category,
            label: rule.label,
            placeholder: rule.placeholder,
          });
        }
        return replaced;
      });
      line = nextLine;
    }

    // Pass 2: Consistent correlation-preserving identifier pseudonymization
    for (const pRule of PSEUDONYM_RULES) {
      if (pRule.mode === 'key_value') {
        line = line.replace(
          pRule.pattern,
          (full, q1: string, key: string, sep: string, val: string, q2: string) => {
            if (ALREADY_MASKED_VALUE_REGEX.test(val)) return full;
            const token = getPseudonym(pRule.kind, val);
            byCategory.sensitive_id += 1;
            lineHits.push({
              category: 'sensitive_id',
              label: pRule.label,
              placeholder: token,
            });
            return `${q1}${key}${sep}${token}${q2}`;
          }
        );
      } else {
        line = line.replace(
          pRule.pattern,
          (full: string, val: string, offset: number, source: string) => {
            if (
              ALREADY_MASKED_VALUE_REGEX.test(val) ||
              (source[offset - 1] === '[' &&
                source[offset + full.length] === ']' &&
                /^(?:TRACE|REQ)_\d{3,}$/.test(val))
            ) {
              return full;
            }
            const token = getPseudonym(pRule.kind, val);
            byCategory.sensitive_id += 1;
            lineHits.push({
              category: 'sensitive_id',
              label: pRule.label,
              placeholder: token,
            });
            return token;
          }
        );
      }
    }

    // Pass 3: Detect prompt-injection patterns on the already-redacted line
    for (const piRule of PROMPT_INJECTION_RULES) {
      if (piRule.pattern.test(line)) {
        if (promptInjectionFindings.length < 50) {
          promptInjectionFindings.push({
            lineNumber: i + 1,
            patternLabel: piRule.label,
            safeSnippet: createSafeSnippet(line),
          });
        }
      }
    }

    // Neutralize fence-break tags without stripping diagnostic evidence
    line = neutralizePromptFenceTags(line);
    redactedLines.push(line);

    for (const hit of lineHits) {
      if (findings.length < 250) {
        findings.push({
          id: `red-${i + 1}-${hit.category}-${findings.length + 1}`,
          category: hit.category,
          label: hit.label,
          lineNumber: i + 1,
          placeholder: hit.placeholder,
          safeSnippet: createSafeSnippet(line),
        });
      }
    }
  }

  const totalRedactions = Object.values(byCategory).reduce((sum, n) => sum + n, 0);

  return {
    redactedText: redactedLines.join('\n'),
    totalRedactions,
    byCategory,
    pseudonymizedCounts: {
      user: pseudonymMaps.user.size,
      session: pseudonymMaps.session.size,
      trace: pseudonymMaps.trace.size,
      request: pseudonymMaps.request.size,
    },
    findings,
    promptInjectionFindings,
  };
}
