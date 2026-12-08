import { Signal, makeSignal, type CounterMeasureModule, type Decision } from "@novavey/cm-contracts";
import { redactEvidence } from "./redact";

export interface Registration<Req, Ctx> {
  module: CounterMeasureModule<Ctx>;
  /** Map the pipeline request to this module's context. Return undefined to skip the module for this request. */
  toCtx(req: Req): Ctx | undefined;
  /** Latency budget for `inspect` (ms). A module that overruns is skipped for this request. Default 250. */
  budgetMs?: number;
}

export interface ModuleMetrics {
  calls: number;
  errors: number;
  timeouts: number;
  invalidSignals: number;
  mitigationErrors: number;
  totalMs: number;
  maxMs: number;
}

interface Entry<Req> {
  name: string;
  module: CounterMeasureModule<unknown>;
  toCtx: (req: Req) => unknown;
  budgetMs: number;
  metrics: ModuleMetrics;
}

export interface InspectAllResult {
  signals: Signal[];
  /** Context each module was given, for `mitigate`. */
  contexts: Map<string, unknown>;
}

const TIMED_OUT = Symbol("timed-out");
const DEFAULT_BUDGET_MS = 250;
const HEALTH_TIMEOUT_MS = 1_000;

function describeError(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

/** Resolve with the promise's value, or TIMED_OUT after `ms`. The losing side is left to finish and discarded. */
async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T | typeof TIMED_OUT> {
  promise.catch(() => {}); // a late rejection after we gave up must not become an unhandled rejection
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<typeof TIMED_OUT>((resolve) => {
        timer = setTimeout(() => resolve(TIMED_OUT), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Holds the modules and runs them for one request, isolating failures: a
 * module that throws, hangs or returns garbage is reported as a low-severity,
 * zero-score signal (`module_error`, `module_timeout`) and the request goes on
 * (fail open). Add a policy rule on those kinds to fail closed instead.
 */
export class ModuleRegistry<Req> {
  private readonly entries = new Map<string, Entry<Req>>();

  register<Ctx>(registration: Registration<Req, Ctx>): void {
    const { module } = registration;
    if (this.entries.has(module.name)) throw new Error(`module "${module.name}" is already registered`);
    this.entries.set(module.name, {
      name: module.name,
      module: module as CounterMeasureModule<unknown>,
      toCtx: registration.toCtx as (req: Req) => unknown,
      budgetMs: registration.budgetMs ?? DEFAULT_BUDGET_MS,
      metrics: { calls: 0, errors: 0, timeouts: 0, invalidSignals: 0, mitigationErrors: 0, totalMs: 0, maxMs: 0 },
    });
  }

  unregister(name: string): boolean {
    return this.entries.delete(name);
  }

  names(): string[] {
    return [...this.entries.keys()];
  }

  metrics(): Record<string, ModuleMetrics> {
    return Object.fromEntries([...this.entries].map(([name, entry]) => [name, { ...entry.metrics }]));
  }

  async health(): Promise<Record<string, { ok: boolean; detail?: string }>> {
    const results = await Promise.all(
      [...this.entries.values()].map(async (entry) => {
        try {
          const result = await withTimeout(entry.module.health(), HEALTH_TIMEOUT_MS);
          return [entry.name, result === TIMED_OUT ? { ok: false, detail: "health check timed out" } : result] as const;
        } catch (error) {
          return [entry.name, { ok: false, detail: describeError(error) }] as const;
        }
      }),
    );
    return Object.fromEntries(results);
  }

  async inspectAll(req: Req, now: Date): Promise<InspectAllResult> {
    const contexts = new Map<string, unknown>();
    const perModule = await Promise.all([...this.entries.values()].map((entry) => this.inspectOne(entry, req, now, contexts)));
    return { signals: perModule.flat(), contexts };
  }

  async mitigateAll(contexts: ReadonlyMap<string, unknown>, decision: Decision): Promise<void> {
    await Promise.all(
      [...this.entries.values()].map(async (entry) => {
        if (!entry.module.mitigate || !contexts.has(entry.name)) return;
        try {
          await withTimeout(entry.module.mitigate(contexts.get(entry.name), decision), entry.budgetMs);
        } catch {
          entry.metrics.mitigationErrors += 1;
        }
      }),
    );
  }

  private synthetic(entry: Entry<Req>, kind: string, now: Date, evidence: Record<string, unknown>): Signal {
    return makeSignal({
      module: entry.name,
      kind,
      subject: { type: "input", id: "registry" },
      score: 0,
      severity: "low",
      evidence,
      ts: now,
    });
  }

  private async inspectOne(entry: Entry<Req>, req: Req, now: Date, contexts: Map<string, unknown>): Promise<Signal[]> {
    let ctx: unknown;
    try {
      ctx = entry.toCtx(req);
    } catch (error) {
      entry.metrics.errors += 1;
      return [this.synthetic(entry, "module_error", now, { phase: "toCtx", error: describeError(error) })];
    }
    if (ctx === undefined) return [];
    contexts.set(entry.name, ctx);

    const started = performance.now();
    entry.metrics.calls += 1;
    try {
      const result = await withTimeout(Promise.resolve().then(() => entry.module.inspect(ctx)), entry.budgetMs);
      if (result === TIMED_OUT) {
        entry.metrics.timeouts += 1;
        return [this.synthetic(entry, "module_timeout", now, { budgetMs: entry.budgetMs })];
      }
      return this.validate(entry, result, now);
    } catch (error) {
      entry.metrics.errors += 1;
      return [this.synthetic(entry, "module_error", now, { phase: "inspect", error: describeError(error) })];
    } finally {
      const elapsed = performance.now() - started;
      entry.metrics.totalMs += elapsed;
      entry.metrics.maxMs = Math.max(entry.metrics.maxMs, elapsed);
    }
  }

  /** Keep only well-formed signals that really belong to this module, with redacted evidence. */
  private validate(entry: Entry<Req>, raw: unknown, now: Date): Signal[] {
    if (!Array.isArray(raw)) {
      entry.metrics.invalidSignals += 1;
      return [this.synthetic(entry, "module_error", now, { phase: "inspect", error: "inspect() did not return an array" })];
    }
    const accepted: Signal[] = [];
    let rejected = 0;
    for (const candidate of raw) {
      const parsed = Signal.safeParse(candidate);
      // A module may not speak for another one: that would borrow its policy weight.
      if (!parsed.success || parsed.data.module !== entry.name) {
        rejected += 1;
        continue;
      }
      accepted.push({ ...parsed.data, evidence: redactEvidence(parsed.data.evidence) });
    }
    if (rejected > 0) {
      entry.metrics.invalidSignals += rejected;
      accepted.push(this.synthetic(entry, "module_error", now, { phase: "inspect", error: "invalid signals dropped", rejected }));
    }
    return accepted;
  }
}
