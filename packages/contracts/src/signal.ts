import { z } from "zod";

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export const Severity = z.enum(SEVERITIES);
export type Severity = z.infer<typeof Severity>;

/** 0 (info) .. 4 (critical). For ordering only. */
export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

export const SubjectType = z.enum(["ip", "session", "principal", "agent", "input", "model"]);
export type SubjectType = z.infer<typeof SubjectType>;

/** Who or what a signal is about. */
export const Subject = z.object({
  type: SubjectType,
  id: z.string(),
});
export type Subject = z.infer<typeof Subject>;

/**
 * A detector's observation. Modules emit signals; they never decide.
 *
 * `evidence` must be redacted by the emitting module: no raw secrets, no raw
 * request bodies. The core's registry redacts again when it accepts a signal,
 * before the policy or the audit log sees it, but that is a second line of
 * defence, not a licence to be careless.
 */
export const Signal = z.object({
  id: z.string().uuid(),
  module: z.string().min(1), // "abuse", "complexity", "agent", ...
  kind: z.string().min(1), // "rate_exceeded", "regex_timeout", ...
  subject: Subject,
  score: z.number().min(0).max(1), // the module's confidence
  severity: Severity,
  evidence: z.record(z.string(), z.unknown()).default({}),
  ts: z.string().datetime(),
});
export type Signal = z.infer<typeof Signal>;

export interface SignalInit {
  module: string;
  kind: string;
  subject: Subject;
  score: number;
  severity: Severity;
  evidence?: Record<string, unknown>;
  /** Defaults to a random UUID. Tests pass fixed ids. */
  id?: string;
  /** Defaults to now. Accepts an ISO string, epoch milliseconds or a Date. */
  ts?: string | number | Date;
}

/**
 * Build a validated signal. Throws (ZodError) on out-of-range input, so a
 * buggy module fails loudly inside its own `inspect` and the registry turns
 * that into a `module_error` signal instead of letting a bad score through.
 */
export function makeSignal(init: SignalInit): Signal {
  const ts = init.ts ?? new Date();
  return Signal.parse({
    id: init.id ?? globalThis.crypto.randomUUID(),
    module: init.module,
    kind: init.kind,
    subject: init.subject,
    score: init.score,
    severity: init.severity,
    evidence: init.evidence ?? {},
    ts: typeof ts === "string" ? ts : new Date(ts).toISOString(),
  });
}
