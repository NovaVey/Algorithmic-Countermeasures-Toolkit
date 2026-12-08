import { Engine, MemoryAuditSink, type EngineResult, type Policy, type Registration } from "@novavey/cm-core";
import { workFor, type Work } from "./endpoints";
import type { PowMode } from "./scenario";

/** Every scenario starts at the same virtual instant, so reports never depend on the wall clock. */
export const RANGE_START_MS = Date.UTC(2026, 0, 1);

/**
 * One request as the pipeline sees it. Modules never receive this directly:
 * each registration maps it to the module's own context with `toCtx`.
 */
export interface RangeRequest {
  /** Virtual arrival time. Modules must take "now" from here, never from the wall clock. */
  at: Date;
  from: string;
  session?: string | undefined;
  principal?: string | undefined;
  path: string;
  /** The JSON value, when the scenario gave one inline. Absent for raw and generated bodies. */
  body?: unknown;
  /** The body as sent on the wire. */
  rawBody: string;
  /** The Content-Length the client claimed. May lie. */
  declaredLength: number;
  /** CPU time the host measured for this request, if it reports one. */
  cpuMs?: number | undefined;
  /** A proof of work the client sent with the request. */
  pow?: Proof | undefined;
  /** What the endpoint will do with this request, for modules that vet work before it runs. */
  work: Work;
  /** A module's `mitigate` aborts the request through this when it blocks. */
  abort: AbortController;
}

/** What a client sends back for a proof-of-work challenge. Anything: the module must not trust its shape. */
export interface Proof {
  challenge: unknown;
  nonce: unknown;
}

/** A client about to send a request, and what it should present as proof of work. */
export interface ProofRequest {
  from: string;
  /** The virtual time of the request. */
  at: Date;
  mode: PowMode;
}

/** A module under test, together with how to wire and tear it down. */
export interface RangeModule {
  registration: Registration<RangeRequest, unknown>;
  /**
   * Plays the client's side of a proof-of-work exchange for modules that have
   * one: gets a challenge from the module's own endpoint and answers it as
   * `mode` says. Undefined when the endpoint turned the client away, and so
   * there is nothing to present.
   */
  prove?(request: ProofRequest): Proof | undefined;
  /**
   * Start workers and the like. The first request is not sent until this
   * resolves: a module that is still warming up would make the scenario measure
   * its start-up time instead of its behaviour, as a service that starts
   * serving before its workers are up would.
   */
  ready?(): Promise<void> | void;
  /** Release workers, timers and the like. Called once the scenario is over. */
  dispose?(): Promise<void> | void;
}

export interface SendInit {
  path: string;
  from: string;
  session?: string | undefined;
  principal?: string | undefined;
  body?: unknown;
  rawBody: string;
  declaredLength?: number | undefined;
  cpuMs?: number | undefined;
  pow?: Proof | undefined;
}

export interface Observation {
  request: RangeRequest;
  result: EngineResult;
  /** Wall-clock time the engine took to inspect, decide, audit and mitigate. */
  latencyMs: number;
  /** True when a module's mitigation aborted the request. */
  aborted: boolean;
}

/**
 * A fresh engine, audit log and set of modules for one scenario, driven by a
 * virtual clock. The policy always runs in `enforce` mode: the range measures
 * what the countermeasures do once promoted, not what shadow mode logs. A rule
 * that sets `mode: shadow` itself stays shadow, and shows up as a partial result.
 */
export class RangeTarget {
  readonly engine: Engine<RangeRequest>;
  readonly audit = new MemoryAuditSink();
  readonly policy: Policy;
  private nowMs: number;
  private readonly modules: readonly RangeModule[];

  constructor(options: { policy: Policy; modules: readonly RangeModule[]; startMs?: number }) {
    this.nowMs = options.startMs ?? RANGE_START_MS;
    this.modules = [...options.modules];
    this.policy = { ...options.policy, mode: "enforce" };
    this.engine = new Engine<RangeRequest>({ policy: this.policy, sink: this.audit, clock: () => new Date(this.nowMs) });
    for (const module of this.modules) this.engine.register(module.registration);
  }

  get now(): Date {
    return new Date(this.nowMs);
  }

  advance(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) throw new RangeError(`cannot advance the clock by ${ms} ms`);
    this.nowMs += ms;
  }

  /** Names of the modules wired into this target. */
  registered(): string[] {
    return this.engine.registry.names();
  }

  /** Whether any module can play the client of a proof-of-work exchange. */
  get canProve(): boolean {
    return this.modules.some((module) => module.prove !== undefined);
  }

  /** The proof a client would present, from the first module that can produce one. */
  prove(request: ProofRequest): Proof | undefined {
    for (const module of this.modules) {
      const proof = module.prove?.(request);
      if (proof !== undefined) return proof;
    }
    return undefined;
  }

  /** Wait for every module to be ready to serve. Rejects if any cannot start. */
  async ready(): Promise<void> {
    await Promise.all(this.modules.map(async (module) => module.ready?.()));
  }

  async send(init: SendInit): Promise<Observation> {
    const abort = new AbortController();
    const request: RangeRequest = {
      at: new Date(this.nowMs),
      from: init.from,
      session: init.session,
      principal: init.principal,
      path: init.path,
      body: init.body,
      rawBody: init.rawBody,
      declaredLength: init.declaredLength ?? Buffer.byteLength(init.rawBody),
      cpuMs: init.cpuMs,
      pow: init.pow,
      work: workFor(init.path, init.body),
      abort,
    };
    const started = performance.now();
    const result = await this.engine.evaluate(request);
    const latencyMs = performance.now() - started;
    return { request, result, latencyMs, aborted: abort.signal.aborted };
  }

  /** Dispose every module, even if some fail, then report all failures together. */
  async close(): Promise<void> {
    await disposeAll(this.modules);
  }
}

export async function disposeAll(modules: readonly RangeModule[]): Promise<void> {
  const settled = await Promise.allSettled(modules.map(async (module) => module.dispose?.()));
  const errors = settled.flatMap((outcome) => (outcome.status === "rejected" ? [outcome.reason as unknown] : []));
  if (errors.length > 0) throw new AggregateError(errors, "failed to dispose modules");
}
