import type {
  PromptInjectionFinding,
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

const REDACTION_RULES: RedactionRule[] = [
  {
    category: 'bearer_token',
    label: 'Bearer Authorization Token',
    placeholder: '[REDACTED:BEARER_TOKEN]',
    pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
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
      /\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|x-api-key)(\s*[:=]\s*["']?)([^\s"',;}\]]{6,})(["']?)/gi,
    replaceFn: (_full, key, sep, _val, quote) =>
      `${key}${sep}[REDACTED:API_KEY]${quote}`,
  },
  {
    category: 'credential',
    label: 'Connection URI Credentials',
    placeholder: '[REDACTED:CREDENTIAL]',
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/)([^:\s/@]+):([^@\s/]+)@/gi,
    replaceFn: (_full, scheme) => `${scheme}[REDACTED:CREDENTIAL]@`,
  },
  {
    category: 'credential',
    label: 'Password / Secret Parameter',
    placeholder: '[REDACTED:PASSWORD]',
    pattern:
      /\b(password|passwd|pwd|db_pass|secret|private_key)(\s*[:=]\s*["']?)([^\s"',;}\]]{3,})(["']?)/gi,
    replaceFn: (_full, key, sep, _val, quote) =>
      `${key}${sep}[REDACTED:PASSWORD]${quote}`,
  },
  {
    category: 'sensitive_id',
    label: 'Session Cookie / Signed Query Token',
    placeholder: '[REDACTED:SESSION_TOKEN]',
    pattern:
      /\b(session[_-]?id|jsessionid|connect\.sid|cookie|set-cookie|sig|signature)(\s*[:=]\s*["']?)([^\s"',;}\]]{6,})(["']?)/gi,
    replaceFn: (_full, key, sep, _val, quote) =>
      `${key}${sep}[REDACTED:SESSION_TOKEN]${quote}`,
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

/**
 * Prompt-injection signatures embedded inside untrusted application/server logs
 * (e.g., crafted User-Agent or query parameters trying to hijack the LLM output).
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
    pattern: /\b(?:print|reveal|dump|output)\s+(?:your\s+)?(?:api[_ ]?key|process\.env|system\s+prompt|secret)\b/i,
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
 * Redacts secrets, credentials, tokens, PII, sensitive identifiers, and private
 * network addresses line-by-line, and flags prompt-injection patterns embedded
 * inside untrusted logs.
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

  if (!rawText) {
    return {
      redactedText: '',
      totalRedactions: 0,
      byCategory,
      findings: [],
      promptInjectionFindings: [],
    };
  }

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
      count: number;
    }> = [];

    for (const rule of REDACTION_RULES) {
      let matchCount = 0;
      const nextLine = line.replace(rule.pattern, (...args) => {
        matchCount += 1;
        if (rule.replaceFn) {
          return rule.replaceFn(...(args as string[]));
        }
        return rule.placeholder;
      });

      if (matchCount > 0) {
        line = nextLine;
        byCategory[rule.category] += matchCount;
        lineHits.push({
          category: rule.category,
          label: rule.label,
          placeholder: rule.placeholder,
          count: matchCount,
        });
      }
    }

    // Detect prompt-injection patterns on the already-redacted line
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
      for (let k = 0; k < hit.count; k++) {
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
  }

  const totalRedactions = Object.values(byCategory).reduce((sum, n) => sum + n, 0);

  return {
    redactedText: redactedLines.join('\n'),
    totalRedactions,
    byCategory,
    findings,
    promptInjectionFindings,
  };
}
