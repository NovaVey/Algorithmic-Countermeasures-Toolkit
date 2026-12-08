import { z } from "zod";

/**
 * Limits for one request. Every default is deliberately finite: a limit left
 * unset is a limit an attacker gets to choose.
 */
export const ComplexityConfig = z
  .object({
    /** Largest body, in bytes, the module lets through. */
    maxBodyBytes: z.number().int().positive().default(1_000_000),
    /** Deepest container nesting. `[[[]]]` is depth 3. */
    maxJsonDepth: z.number().int().positive().default(32),
    /** Most elements in one array. */
    maxArrayLength: z.number().int().positive().default(10_000),
    /** Longest a regex may run in the sandbox before its worker is killed. */
    regexTimeoutMs: z.number().positive().default(50),
    /**
     * Where the key for `SeededHasher` comes from. Only a fresh random key per
     * process exists: a key that is configured is a key that can be learned.
     */
    hashSeed: z.enum(["per-process-random"]).default("per-process-random"),
    /**
     * The most CPU one request may use, in milliseconds. It bounds both what
     * the host reports for the request and what this module spends analysing it.
     */
    cpuBudgetMs: z.number().positive().default(200),

    // Beyond the spec'd keys: the sandbox needs bounds of its own.
    /** Most members in one object (the same attack as a long array, aimed at hash tables). */
    maxObjectKeys: z.number().int().positive().default(10_000),
    /** Worker threads in the regex sandbox. */
    regexWorkers: z.number().int().min(1).max(16).default(2),
    /** Regex jobs allowed to wait for a worker. A job that finds the queue full is refused, not run. */
    maxRegexQueue: z.number().int().min(0).default(32),
    /** Regex executions one request may ask to have vetted. */
    maxRegexJobs: z.number().int().min(1).default(8),
    /** Longest regex input the sandbox will take, in characters. */
    maxRegexInput: z.number().int().positive().default(100_000),
    /** Longest regex pattern the sandbox will compile, in characters. */
    maxPatternLength: z.number().int().positive().default(1_000),
  })
  .strict()
  .refine((config) => config.regexTimeoutMs <= config.cpuBudgetMs, {
    path: ["regexTimeoutMs"],
    message: "must not exceed cpuBudgetMs: one regex could use more than the whole request's budget",
  });

export type ComplexityConfig = z.output<typeof ComplexityConfig>;
export type ComplexityConfigInput = z.input<typeof ComplexityConfig>;
