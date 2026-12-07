// Structured error codes and credential redaction helpers.

export type CoreErrorCode =
  | "signIn"
  | "twoFactorRequired"
  | "deviceLimitReached"
  | "sessionExpired"
  | "subscriptionRequired"
  | "regionUnavailable"
  | "rateLimited"
  | "setup"
  | "unavailable"
  | "unsupported"
  | "crypto"
  | "network"
  | "internal";

export class CoreError extends Error {
  readonly code: CoreErrorCode;
  readonly op: string;
  readonly failureType?: string;
  readonly status?: number;
  readonly retryable: boolean;

  constructor(
    code: CoreErrorCode,
    op: string,
    message: string,
    opts?: { failureType?: string; status?: number; retryable?: boolean; cause?: unknown },
  ) {
    super(message, opts?.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = "CoreError";
    this.code = code;
    this.op = op;
    this.failureType = opts?.failureType;
    this.status = opts?.status;
    this.retryable = opts?.retryable ?? false;
  }
}

const SENSITIVE_HEADER_RE = /^(?:authorization|media-user-token|cookie|set-cookie|x-token|x-apple-amd|x-apple-amd-m|x-apple-actionsignature)$/i;

export function redactToken(val: string, keep = 4): string {
  const s = val.trim();
  if (!s) return "";
  if (s.length <= keep * 2) return "***";
  return `${s.slice(0, keep)}…${s.slice(-keep)}`;
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = SENSITIVE_HEADER_RE.test(k) ? `[redacted:${v.length}]` : v;
  }
  return out;
}

export interface Logger {
  debug?(msg: string, fields?: Record<string, unknown>): void;
  info?(msg: string, fields?: Record<string, unknown>): void;
  warn?(msg: string, fields?: Record<string, unknown>): void;
  error?(msg: string, fields?: Record<string, unknown>): void;
}
