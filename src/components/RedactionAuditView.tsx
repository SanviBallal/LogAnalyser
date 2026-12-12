import { ShieldAlert, ShieldCheck } from 'lucide-react';
import type { RedactionCategory, RedactionReport } from '../types/incident.ts';

interface RedactionAuditViewProps {
  redaction: RedactionReport;
  serverRedactionsApplied: number | null;
  serverPromptInjectionsFlagged: number | null;
}

const CATEGORY_LABELS: Record<RedactionCategory, string> = {
  api_key: 'API Keys',
  bearer_token: 'Bearer / JWT',
  credential: 'DB & Passwords',
  pii_email: 'Emails (PII)',
  sensitive_id: 'Sensitive IDs',
  internal_network: 'Internal URLs & IPs',
};

export function RedactionAuditView({
  redaction,
  serverRedactionsApplied,
  serverPromptInjectionsFlagged,
}: RedactionAuditViewProps) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Security, Privacy &amp; Prompt-Injection Audit
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Two-layer redaction scrubs API keys, Bearer/JWT tokens, DB credentials, emails,
          session IDs, SSNs/card/phone numbers, and internal IPs/URLs on client ingress
          and again on the Express server prior to any Gemini call. Untrusted log data is
          also scanned for prompt-injection attempts and fenced inside{' '}
          <code className="font-mono">&lt;UNTRUSTED_LOG_DATA&gt;</code> tags.
        </p>
      </div>

      {/* 6-Category Breakdown */}
      <section
        aria-label="Redaction counts by category"
        className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 border border-slate-200 dark:border-slate-800/90 rounded-lg bg-white dark:bg-[#0E1525] divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800/90"
      >
        {(Object.keys(CATEGORY_LABELS) as RedactionCategory[]).map((cat) => (
          <div key={cat} className="p-4">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {CATEGORY_LABELS[cat]}
            </div>
            <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {redaction.byCategory[cat].toLocaleString()}
            </div>
          </div>
        ))}
      </section>

      {/* Pipeline Verification Note */}
      <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0E1525] space-y-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
            <ShieldCheck
              className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0"
              aria-hidden="true"
            />
            <span>
              API credentials stay exclusively in server-side{' '}
              <code className="font-mono">process.env.GEMINI_API_KEY</code> via{' '}
              <code className="font-mono">/api/analyze</code>.
            </span>
          </div>
          <div className="font-mono tabular-nums text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-3">
            <span>Client masks: {redaction.totalRedactions}</span>
            <span aria-hidden="true">·</span>
            <span>
              Server masks:{' '}
              {serverRedactionsApplied === null ? 'Awaiting run' : serverRedactionsApplied}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Prompt-injection flags:{' '}
              {Math.max(
                redaction.promptInjectionFindings.length,
                serverPromptInjectionsFlagged ?? 0
              )}
            </span>
          </div>
        </div>

        <div className="pt-2 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
          <span>
            Consistent correlation-preserving pseudonymization (ephemeral mapping never
            exposed):
          </span>
          <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
            Users: {redaction.pseudonymizedCounts.user} · Sessions:{' '}
            {redaction.pseudonymizedCounts.session} · Traces:{' '}
            {redaction.pseudonymizedCounts.trace} · Requests:{' '}
            {redaction.pseudonymizedCounts.request}
          </span>
        </div>
      </div>

      {/* Prompt-Injection Findings Table */}
      <section className="border border-slate-200 dark:border-slate-800/90 rounded-lg bg-white dark:bg-[#0E1525] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800/90 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <ShieldAlert
              className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0"
              aria-hidden="true"
            />
            <span>Prompt-Injection Defense Log</span>
          </h2>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {redaction.promptInjectionFindings.length} patterns flagged
          </span>
        </div>

        {redaction.promptInjectionFindings.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
            No prompt-injection attempts detected in the current log buffer. All log lines
            remain fenced as untrusted data when sent to Gemini.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-slate-50 dark:bg-[#090E1A] border-b border-slate-200 dark:border-slate-800/90 text-xs font-medium text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2.5 px-4 whitespace-nowrap">Line</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Pattern Detected</th>
                  <th className="py-2.5 px-4">Neutralized Context Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
                {redaction.promptInjectionFindings.map((finding, idx) => (
                  <tr key={`${finding.lineNumber}-${idx}`}>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      L{finding.lineNumber}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap">
                      {finding.patternLabel}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                      {finding.safeSnippet}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Audit Findings Table */}
      <section className="border border-slate-200 dark:border-slate-800/90 rounded-lg bg-white dark:bg-[#0E1525] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800/90 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Masked Occurrences Log
          </h2>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {redaction.findings.length} entries recorded
          </span>
        </div>

        {redaction.findings.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No sensitive tokens, credentials, identifiers, emails, or internal network
            addresses detected in the current log buffer.
          </div>
        ) : (
          <div className="overflow-x-auto max-h-[460px] overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-slate-50 dark:bg-[#090E1A] border-b border-slate-200 dark:border-slate-800/90 text-xs font-medium text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2.5 px-4 whitespace-nowrap">Line</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Rule Triggered</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Replacement Token</th>
                  <th className="py-2.5 px-4">Masked Context Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
                {redaction.findings.map((finding) => (
                  <tr key={finding.id}>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      L{finding.lineNumber}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                      {finding.label}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                      {finding.placeholder}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 break-all">
                      {finding.safeSnippet}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
