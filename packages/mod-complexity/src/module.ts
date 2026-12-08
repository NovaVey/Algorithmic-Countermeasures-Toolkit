import { makeSignal, type CounterMeasureModule, type Decision, type Severity, type Signal, type Subject } from "@novavey/cm-contracts";
import { ResourceBudget } from "./budget";
import { ComplexityConfig, type ComplexityConfigInput } from "./config";
import { SeededHasher } from "./hasher";
import { scanJson } from "./json-scan";
import { RegexSandbox, type RegexJob, type RegexOutcome, type SandboxStats } from "./sandbox";

/** What the host tells the module about one request. */
export interface ComplexityCtx {
  /** Milliseconds since the epoch. Signals carry it, so replaying a request gives the same signals. */
  now: number;
  /** Who the request is from. */
  subject: Subject;
  /** The body exactly as received, unparsed. */
  rawBody?: string | Uint8Array;
  /** The Content-Length the client claimed. It may lie in either direction. */
  declaredLength?: number;
  /** Regular expressions the host is about to run on request data. They are run here first, in the sandbox. */
  regexes?: readonly RegexJob[];
  /** CPU time the host has measured for this request so far. */
  cpuMs?: number;
  /** Aborts the request in flight. Called by `mitigate` for an enforced block. */
  abort?: () => void;
}

export interface ComplexityModuleOptions {
  /** A fixed key for `hasher`. For tests only: in production the key must be random and secret. */
  hashKey?: Uint8Array;
}

// A limit that was broken is a fact, not a guess, hence the high scores. Severity is what the policy keys on.
const LIMIT_SCORE = 0.9;
const TIMEOUT_SCORE = 0.95;
const UNVETTED_SCORE = 0.8;

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

/** Bytes in the body. A string longer than `limit` is over it whatever its encoding, so it is not counted exactly. */
function sizeOf(body: string | Uint8Array, limit: number): { bytes: number; exact: boolean } {
  if (typeof body !== "string") return { bytes: body.byteLength, exact: true };
  if (body.length > limit) return { bytes: body.length, exact: false };
  return { bytes: Buffer.byteLength(body, "utf8"), exact: true };
}

/** Structural characters are ASCII, and no byte of a multi-byte UTF-8 sequence is, so Latin-1 keeps what the scan needs. */
function textOf(body: string | Uint8Array): string {
  return typeof body === "string" ? body : Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString("latin1");
}

/** A pattern's structure without its content: `(a+)+$` -> `(x+)+$`. Enough to see the attack, nothing a user typed. */
function shapeOf(pattern: string): string {
  return pattern.slice(0, 64).replace(/\p{L}/gu, "x").replace(/\p{N}/gu, "0");
}

type Emit = (kind: string, severity: Severity, score: number, evidence: Record<string, unknown>) => void;

/**
 * Detects algorithmic-complexity and resource-exhaustion attacks: inputs that
 * cost the server far more to handle than they cost the attacker to send.
 *
 * Every check is bounded by something the operator configured, and every
 * check stops at the first violation, so rejecting a hostile request costs
 * about the limit, not about the request.
 *
 * Detects only (`inspect`); the one local action is aborting an in-flight
 * request on an enforced block (`mitigate`). `hasher` is the module's
 * preventive half: a keyed hash for tables built from attacker-chosen keys.
 *
 * Owns worker threads: `await ready()` at startup, `await close()` at shutdown.
 */
export class ComplexityModule implements CounterMeasureModule<ComplexityCtx> {
  readonly name = "complexity";
  readonly version = "0.1.0";
  readonly config: ComplexityConfig;
  readonly hasher: SeededHasher;
  private readonly sandbox: RegexSandbox;

  constructor(config: ComplexityConfigInput = {}, options: ComplexityModuleOptions = {}) {
    this.config = ComplexityConfig.parse(config);
    this.hasher = options.hashKey ? new SeededHasher(options.hashKey) : SeededHasher.random();
    this.sandbox = new RegexSandbox({
      workers: this.config.regexWorkers,
      timeoutMs: this.config.regexTimeoutMs,
      maxQueue: this.config.maxRegexQueue,
    });
  }

  /** Resolves once the regex workers are up. Start serving after it: a cold worker costs tens of milliseconds. */
  ready(): Promise<void> {
    return this.sandbox.ready();
  }

  async inspect(ctx: ComplexityCtx): Promise<Signal[]> {
    const budget = new ResourceBudget(this.config.cpuBudgetMs);
    const found: Signal[] = [];
    const emit: Emit = (kind, severity, score, evidence) => {
      found.push(makeSignal({ module: this.name, kind, subject: ctx.subject, score, severity, evidence, ts: ctx.now }));
    };

    const brokeALimit = this.checkBody(ctx, emit);
    this.checkCpu(ctx, emit);
    // A request already over a hard limit will be refused; it is not worth a sandbox slot.
    if (!brokeALimit) await this.checkRegexes(ctx, budget, emit);
    return found;
  }

  async mitigate(ctx: ComplexityCtx, decision: Decision): Promise<void> {
    if (decision.enforced && decision.action === "block") ctx.abort?.();
  }

  async health(): Promise<{ ok: boolean; detail?: string }> {
    const s = this.sandbox.stats();
    return {
      ok: !s.closed && !s.degraded && s.ready > 0,
      detail: `regex workers ${s.ready}/${s.workers} ready, ${s.busy} busy, ${s.queued} queued, ${s.timeouts} timeouts, ${s.respawns} respawns`,
    };
  }

  stats(): SandboxStats {
    return this.sandbox.stats();
  }

  /** Stop the regex workers. Requests inspected afterwards report that their regexes could not be vetted. */
  close(): Promise<void> {
    return this.sandbox.close();
  }

  /** Body size and shape. True when a hard limit was broken. */
  private checkBody(ctx: ComplexityCtx, emit: Emit): boolean {
    const cfg = this.config;
    const body = ctx.rawBody;
    const declared = ctx.declaredLength;

    if (body !== undefined) {
      const size = sizeOf(body, cfg.maxBodyBytes);
      if (size.bytes > cfg.maxBodyBytes) {
        emit("input_too_large", "high", LIMIT_SCORE, {
          dimension: "bytes",
          bytes: size.bytes,
          ...(size.exact ? {} : { atLeast: true }),
          limit: cfg.maxBodyBytes,
          ...(declared !== undefined ? { declared } : {}),
        });
        return true;
      }
    }
    if (declared !== undefined && declared > cfg.maxBodyBytes) {
      // The host can refuse on the header alone, without reading the body.
      emit("input_too_large", "high", LIMIT_SCORE, { dimension: "declared_bytes", bytes: declared, limit: cfg.maxBodyBytes });
      return true;
    }

    if (body === undefined || (typeof body === "string" ? body.length : body.byteLength) === 0) return false;
    const { violation } = scanJson(textOf(body), {
      maxDepth: cfg.maxJsonDepth,
      maxArrayLength: cfg.maxArrayLength,
      maxObjectKeys: cfg.maxObjectKeys,
    });
    if (!violation) return false;
    if (violation.kind === "depth") {
      emit("depth_exceeded", "high", LIMIT_SCORE, { depth: violation.depth, limit: cfg.maxJsonDepth, offset: violation.offset });
    } else {
      emit("input_too_large", "high", LIMIT_SCORE, {
        dimension: violation.kind,
        length: violation.length,
        limit: violation.kind === "array_length" ? cfg.maxArrayLength : cfg.maxObjectKeys,
        offset: violation.offset,
      });
    }
    return true;
  }

  /** The host measured the request's own CPU; compare it with the allowance. */
  private checkCpu(ctx: ComplexityCtx, emit: Emit): void {
    const { cpuMs } = ctx;
    const allowance = this.config.cpuBudgetMs;
    if (cpuMs === undefined || !(cpuMs > allowance)) return; // also false for NaN
    const ratio = cpuMs / allowance;
    emit("budget_exceeded", ratio >= 2 ? "high" : "medium", Math.min(1, 0.6 + 0.4 * (ratio - 1)), {
      reason: "cpu",
      cpuMs: round1(cpuMs),
      budgetMs: allowance,
    });
  }

  /**
   * Run the regexes the host is about to run, in the sandbox, and report the
   * ones that did not finish. A regex that could not be vetted at all (the
   * sandbox is full or gone) is reported at the same severity as one that
   * hung: failing open here would let an attacker bypass the check by
   * crowding the sandbox first, and then the host would run the regex for real.
   */
  private async checkRegexes(ctx: ComplexityCtx, budget: ResourceBudget, emit: Emit): Promise<void> {
    const jobs = ctx.regexes ?? [];
    if (jobs.length === 0) return;
    const cfg = this.config;

    const vetted: RegexJob[] = [];
    let oversize: { dimension: string; length: number; limit: number } | undefined;
    for (const job of jobs.slice(0, cfg.maxRegexJobs)) {
      if (job.pattern.length > cfg.maxPatternLength) {
        oversize ??= { dimension: "regex_pattern", length: job.pattern.length, limit: cfg.maxPatternLength };
      } else if (job.input.length > cfg.maxRegexInput) {
        oversize ??= { dimension: "regex_input", length: job.input.length, limit: cfg.maxRegexInput };
      } else {
        vetted.push(job);
      }
    }
    if (oversize) emit("input_too_large", "high", LIMIT_SCORE, oversize);
    if (jobs.length > cfg.maxRegexJobs) {
      emit("budget_exceeded", "high", UNVETTED_SCORE, { reason: "regex_jobs", jobs: jobs.length, limit: cfg.maxRegexJobs });
    }

    // Whatever is left of the allowance, less the time a job may itself run, is how long it may wait for a worker.
    const maxWaitMs = budget.remaining() - cfg.regexTimeoutMs;
    const outcomes = await Promise.all(vetted.map((job) => this.sandbox.test(job, { maxWaitMs })));

    const hung: Array<{ job: RegexJob; outcome: Extract<RegexOutcome, { status: "timeout" | "crashed" }> }> = [];
    const refused = new Map<string, number>();
    for (const [index, outcome] of outcomes.entries()) {
      const job = vetted[index];
      if (!job) continue;
      if (outcome.status === "timeout" || outcome.status === "crashed") hung.push({ job, outcome });
      else if (outcome.status === "rejected") refused.set(outcome.reason, (refused.get(outcome.reason) ?? 0) + 1);
      // "ok" is fine, and "error" is an invalid pattern: the host will refuse that itself.
    }

    const first = hung[0];
    if (first) {
      const { job, outcome } = first;
      emit("regex_timeout", "high", TIMEOUT_SCORE, {
        outcome: outcome.status,
        timeoutMs: cfg.regexTimeoutMs,
        elapsedMs: round1(outcome.ms),
        patternLength: job.pattern.length,
        patternId: this.hasher.fingerprint(`${job.flags ?? ""}/${job.pattern}`),
        patternShape: shapeOf(job.pattern),
        inputLength: job.input.length,
        jobs: hung.length,
      });
    }
    for (const [reason, count] of refused) {
      emit("budget_exceeded", "high", UNVETTED_SCORE, {
        reason: reason === "queue_full" || reason === "queue_timeout" ? "sandbox_saturated" : "sandbox_unavailable",
        detail: reason,
        jobs: count,
      });
    }
  }
}

export function createComplexityModule(config: ComplexityConfigInput = {}, options: ComplexityModuleOptions = {}): ComplexityModule {
  return new ComplexityModule(config, options);
}
