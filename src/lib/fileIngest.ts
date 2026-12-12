export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB hard browser guard

const ALLOWED_EXTENSION_REGEX = /\.(log|txt|json|ndjson|out)$/i;

export interface LogSourceMeta {
  kind: 'fixture' | 'file' | 'paste';
  label: string;
  sizeBytes: number;
}

export interface FileIngestResult {
  ok: true;
  content: string;
  meta: LogSourceMeta;
  lineCount: number;
}

export interface FileIngestError {
  ok: false;
  error: string;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Detects likely binary/unreadable payloads (null bytes or high control-char ratio)
 * so accidentally dropped images, archives, or PDFs never corrupt the log view.
 */
function looksLikeBinaryContent(sample: string): boolean {
  if (sample.includes('\u0000')) return true;
  const slice = sample.slice(0, 4096);
  if (!slice.length) return false;
  const controlChars = (slice.match(/[\x00-\x08\x0E-\x1F\x7F]/g) ?? []).length;
  return controlChars / slice.length > 0.15;
}

/**
 * Safely validates and reads an uploaded or drag-and-dropped log file in the browser.
 * Enforces extension/MIME, size limit, empty-file check, and binary content detection.
 */
export async function ingestLogFile(
  file: File
): Promise<FileIngestResult | FileIngestError> {
  const hasAllowedExtension = ALLOWED_EXTENSION_REGEX.test(file.name);
  const hasTextMime =
    file.type.startsWith('text/') ||
    file.type === 'application/json' ||
    file.type === '';

  if (!hasAllowedExtension && !hasTextMime) {
    return {
      ok: false,
      error: `Unsupported file "${file.name}". Upload a plain-text .log, .txt, .json, .ndjson, or .out file.`,
    };
  }

  if (file.size === 0) {
    return {
      ok: false,
      error: `File "${file.name}" is empty (0 B). Select a log file containing incident output.`,
    };
  }

  if (file.size > MAX_UPLOAD_BYTES) {
    return {
      ok: false,
      error: `File "${file.name}" (${formatBytes(file.size)}) exceeds the 2 MB browser safety limit. Narrow the log time window and retry.`,
    };
  }

  try {
    const content = await file.text();
    if (!content.trim()) {
      return {
        ok: false,
        error: `File "${file.name}" contains only whitespace.`,
      };
    }

    if (looksLikeBinaryContent(content)) {
      return {
        ok: false,
        error: `File "${file.name}" appears to be binary or unreadable text. Please upload UTF-8 application or server logs.`,
      };
    }

    const lineCount = content.split(/\r?\n/).length;
    return {
      ok: true,
      content,
      lineCount,
      meta: {
        kind: 'file',
        label: file.name,
        sizeBytes: file.size,
      },
    };
  } catch {
    return {
      ok: false,
      error: `Could not read "${file.name}". Check file permissions and try again.`,
    };
  }
}
