import { z } from "zod";

const UNIT_MS = { ms: 1, s: 1_000, m: 60_000, h: 3_600_000 } as const;

/** `30s`, `5m`, `1h`, `250ms` to milliseconds. */
export function parseDurationMs(text: string): number {
  const match = /^(\d+)(ms|s|m|h)$/.exec(text);
  if (!match) throw new RangeError(`not a duration: "${text}" (expected something like 30s, 5m or 1h)`);
  return Number(match[1]) * UNIT_MS[match[2] as keyof typeof UNIT_MS];
}

const Duration = z.string().refine(
  (text) => {
    try {
      return parseDurationMs(text) >= 1_000;
    } catch {
      return false;
    }
  },
  "expected a duration of at least one second, such as 30s or 5m",
);

const Key = z.enum(["ip", "session", "principal"]);

const Bucket = z
  .object({
    key: Key,
    /** The burst a client may send at once. */
    capacity: z.number().positive().max(1_000_000),
    /** What it may sustain. */
    refillPerSec: z.number().positive().max(1_000_000),
  })
  .strict();

/**
 * Every default is finite and safe to leave alone, and every table is bounded:
 * the keys are chosen by clients.
 */
export const AbuseConfig = z
  .object({
    /** One bucket per key; a request is refused if any of them is empty. */
    buckets: z
      .array(Bucket)
      .min(1)
      .max(3)
      .refine((list) => new Set(list.map((bucket) => bucket.key)).size === list.length, "at most one bucket per key")
      .default([{ key: "ip", capacity: 120, refillPerSec: 2 }]),
    anomaly: z
      .object({
        /** How far back the baseline looks. */
        window: Duration.default("5m"),
        method: z.enum(["ewma-zscore"]).default("ewma-zscore"),
        /** How many standard deviations above its own baseline a burst must be. */
        zThreshold: z.number().positive().default(3.5),
        // Beyond the spec'd keys:
        /** Whose baseline is kept. */
        key: Key.default("ip"),
        /** Slots a subject must have been seen for before it can be called anomalous. */
        warmupSlots: z.number().int().min(1).default(6),
        /** A slot with fewer requests than this is never a burst, however quiet the subject usually is. */
        minRequests: z.number().int().min(1).default(10),
      })
      .strict()
      .prefault({}),
    pow: z
      .object({
        /** Leading zero bits the solution must have: 2^bits hashes of work, on average. */
        difficultyBits: z.number().int().min(1).max(32).default(18),
        /** How long a challenge may be answered. */
        ttlSeconds: z.number().int().positive().default(120),
        // Beyond the spec'd keys:
        /** Requests one solved challenge buys past an empty bucket. */
        creditPerSolve: z.number().int().positive().default(50),
        /** The most credit a subject may hold. */
        maxCredit: z.number().int().positive().default(500),
        /** How long unspent credit lasts. */
        creditTtlSeconds: z.number().int().positive().default(600),
        /** The challenge endpoint is rate limited too: this many at once, refilled at the rate below. */
        issueCapacity: z.number().positive().default(5),
        issueRefillPerSec: z.number().positive().default(0.05),
      })
      .strict()
      .prefault({}),
    /** Thresholds are randomised by up to this fraction per subject, so the exact limit cannot be probed out. */
    jitter: z.number().min(0).max(0.5).default(0.1),
    /** How quickly a client's recent refusals are forgotten. */
    denialHalfLifeSeconds: z.number().positive().default(30),
    /** Most subjects tracked per table. Past it the least recently active are forgotten. */
    maxTrackedSubjects: z.number().int().positive().default(100_000),
    /** Most solved challenges remembered, to refuse a second use. */
    maxReplayEntries: z.number().int().positive().default(100_000),
  })
  .strict();

export type AbuseConfig = z.output<typeof AbuseConfig>;
export type AbuseConfigInput = z.input<typeof AbuseConfig>;
