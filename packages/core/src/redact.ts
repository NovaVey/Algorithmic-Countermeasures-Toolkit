import type { Signal } from "@novavey/cm-contracts";

/** Keys whose string/object values are never kept. Numbers and booleans pass (a `tokens: 3` count is not a secret). */
const SECRET_KEY =
  /password|passwd|passphrase|secret|token|authori[sz]ation|api[-_]?key|private[-_]?key|credential|bearer|session[-_]?(?:id|key)|(?:^|[-_.\s])(?:pass|pwd|otp|csrf|cookie)(?:$|[-_.\s])/i;

/** Secret-shaped substrings inside otherwise innocent strings. */
const SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{20,}/g,
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /(?<=\/\/)[^/\s:@]+:[^/\s@]+(?=@)/g, // user:password@ in URLs
];

export const REDACTED = "[REDACTED]";
const TRUNCATED_SUFFIX = "…[truncated]";

export interface RedactLimits {
  maxDepth: number;
  maxKeys: number;
  maxItems: number;
  maxString: number;
}

export const DEFAULT_REDACT_LIMITS: RedactLimits = { maxDepth: 6, maxKeys: 40, maxItems: 20, maxString: 256 };

function redactString(value: string, limits: RedactLimits): string {
  let out = value;
  for (const pattern of SECRET_PATTERNS) out = out.replace(pattern, REDACTED);
  if (out.length > limits.maxString) {
    // Result is exactly maxString long, so redacting twice changes nothing.
    out = out.slice(0, limits.maxString - TRUNCATED_SUFFIX.length) + TRUNCATED_SUFFIX;
  }
  return out;
}

function redactValue(value: unknown, depth: number, limits: RedactLimits): unknown {
  switch (typeof value) {
    case "string":
      return redactString(value, limits);
    case "number":
      return Number.isFinite(value) ? value : String(value);
    case "boolean":
      return value;
    case "bigint":
      return value.toString();
    case "undefined":
      return undefined;
    case "function":
      return "[function]";
    case "symbol":
      return "[symbol]";
    default:
      break;
  }
  if (value === null) return null;
  if (depth >= limits.maxDepth) return "[max-depth]";
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? "[invalid-date]" : value.toISOString();
  if (value instanceof Error) return { name: value.name, message: redactString(value.message, limits) };
  if (ArrayBuffer.isView(value)) return `[bytes:${value.byteLength}]`;
  if (Array.isArray(value)) {
    const items = value.slice(0, limits.maxItems).map((item) => redactValue(item, depth + 1, limits) ?? null);
    if (value.length > limits.maxItems) items.push(`[+${value.length - limits.maxItems} more]`);
    return items;
  }
  const record = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const keys = Object.keys(record);
  for (const key of keys.slice(0, limits.maxKeys)) {
    const item = record[key];
    if (SECRET_KEY.test(key) && (typeof item === "string" || (typeof item === "object" && item !== null))) {
      out[key] = REDACTED;
      continue;
    }
    const redacted = redactValue(item, depth + 1, limits);
    if (redacted !== undefined) out[key] = redacted;
  }
  if (keys.length > limits.maxKeys) out["…"] = `[+${keys.length - limits.maxKeys} more keys]`;
  return out;
}

/**
 * Make evidence safe to store: secrets masked, sizes bounded, only JSON-safe
 * values left. Idempotent. Evidence can contain attacker-controlled text (a
 * regex, a header), so bounding it also protects the log from the attacker.
 */
export function redactEvidence(
  evidence: Record<string, unknown>,
  limits: RedactLimits = DEFAULT_REDACT_LIMITS,
): Record<string, unknown> {
  return redactValue(evidence, 0, limits) as Record<string, unknown>;
}

export function redactSignal(signal: Signal, limits: RedactLimits = DEFAULT_REDACT_LIMITS): Signal {
  return { ...signal, evidence: redactEvidence(signal.evidence, limits) };
}
